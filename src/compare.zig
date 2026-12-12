//! A target's image against the original's, item by item of its address table (addrs.zig), by our link's /MAP and
//! our objects.
//!
//! An item is placed in our image at its map address; a static datum (a VC6 map lists none) through its object
//! section's placement: the map address of a listed symbol of that section less the symbol's offset in it, else the
//! value of a DIR32 field of placed code pointing into the section (a section so placed may place others). Its extent
//! is the object's: a function's (`coff.Obj.extent`: up to the next named symbol, a switch's `$L` tables included), a
//! datum's up to the next named symbol of its section (a `$SG` string's too) or the section's end, a common's its
//! size (the largest of our objects' tentative definitions).
//!
//! The item is `byte` when, over our extent at the table's address in the original:
//! - every byte no relocation of ours rewrites is equal;
//! - every relocated field (DIR32, REL32, DIR32NB) refers to the same thing: our target T lies in our item S (the
//!   item of any map symbol of the relocation's symbol's name, else the placed item holding T: an alias such as
//!   OLDNAMES' `_stricmp` of `__strcmpi`) at offset d, and the original's field refers to table(S) + d. An import's
//!   address table slot refers to the original's slot of the same import. A target in no item (a string literal, a
//!   function's static, a COMDAT literal or function another object's copy of which the link took, a library
//!   member's internal helper) translates through the nearest placed item at or before it in its object section (of
//!   ours or of an archive member we read); without one it is unnamed (up to the next symbol of its section): the
//!   original's field must refer to bytes equal by these same rules (its own fields followed a few levels deep),
//!   which then count as covered (`literal`). Library code no item, object or member gives: T itself. Else the
//!   reference is unresolved, the field a difference;
//! - with base relocations in the original (a DLL): each field of ours has one exactly where the original has one;
//! - no item outgrows its room in the original (up to its next item); a function's original ends
//!   where ours does: the bytes after ours up to the function alignment are fill (a contribution may start there,
//!   unnamed library data for one: the uncovered ranges show what follows).
//! Else it is `draft`: the bytes not shown equal (a wrong field: the bytes in which the value it must hold differs
//! from the original's; all of them when that value is unknown), the first of them, the size difference. `missing`:
//! no symbol of our link (a function when its address is in a code section of the original's); `unplaced`: in our
//! link, not placed by the rules above.
//!
//! Library code (a map symbol of an archive member, `LIBC:memmove.obj`, an import's `kernel32:KERNEL32.dll`) is not
//! in the tables: assumed at the original's address, compared there byte for byte up to the next symbol of the map.
//! Coverage: per section of the original, the bytes items, library code and unnamed data cover; the rest are gaps,
//! classed by what the bytes are: linker-made tables (a data directory of the image, the import lookup tables and
//! names), fill (int3 / nop runs), zeros, other.
//!
//! The work per object and the comparison of the items run in parallel (the shared state is read-only there; each
//! task has its own arena and caches).

const std = @import("std");
const pe = @import("pe.zig");
const coff = @import("coff.zig");
const map = @import("map.zig");
const addrs = @import("addrs.zig");

pub const none = std.math.maxInt(u32);

/// The parallel tasks of a phase (each a run of objects or items).
const tasks = 24;

/// VC6's: CL aligns its functions to it, LINK its COMDAT contributions (an object section's own alignment rules
/// where it has one: MASM's code is 4-aligned).
const function_alignment = 16;

/// One of our objects or a member of a library archive the link used: the map's name for it (the file's name,
/// `bio.c.obj`, `memmove.obj`), its unit (the name's stem), the archive (the map's `LIBC` of `LIBC:memmove.obj`).
pub const Object = struct { name: []const u8, unit: []const u8, obj: coff.Obj, lib: ?[]const u8 = null };

pub const Inputs = struct {
    original: pe.Image,
    ours: pe.Image,
    map: map.Map,
    table: []const addrs.Entry,
    objects: []const Object,
    keep: bool = false, // keep the context for `detail`, `one` and the trials (trial.zig): Result.ctx
    items: bool = true, // compare every item (else none: `one` compares one)
    summary: bool = true, // library code compared, the coverage (Result.sections, Result.gaps)
    index: ?Index = null, // the map's (`indexMap`), when made already
    names: ?map.Names = null, // the map's, when made already
    archives: []const []const u8 = &.{}, // the archives the members of `objects` come from (the result cache's)
};

/// The map's symbols by decorated name: the first of each, the next one of the same name (none: the last).
pub const Index = struct { first: std.StringHashMapUnmanaged(u32), next: []u32 };

pub fn indexMap(arena: std.mem.Allocator, m: map.Map) !Index {
    var x: Index = .{ .first = .empty, .next = try arena.alloc(u32, m.symbols.len) };
    try x.first.ensureTotalCapacity(arena, @intCast(m.symbols.len));
    var k = m.symbols.len;
    while (k > 0) {
        k -= 1;
        const g = x.first.getOrPutAssumeCapacity(m.symbols[k].name);
        x.next[k] = if (g.found_existing) g.value_ptr.* else none;
        g.value_ptr.* = @intCast(k);
    }
    return x;
}

pub const State = enum { byte, draft, missing, unplaced };

pub const Item = struct {
    addr: u32, // the original's (the table's)
    name: []const u8, // the table's
    state: State = .missing,
    function: bool = false,
    unit: ?[]const u8 = null,
    ours: u32 = 0,
    size: u32 = 0, // our extent
    room: u32 = 0, // the original's: up to its next item, or its section's end
    diff: u32 = 0, // the bytes not shown equal
    first: u32 = none, // the first of them (an offset)
    grow: i64 = 0, // our size less the original's (0: it fits)
    placed: bool = false,
    library: bool = false, // a library symbol of our map: compared as library code
    // the object symbol (obj none: a common or library code)
    obj: u32 = none,
    sym: u32 = 0,
    sec: u16 = 0,
    off: u32 = 0,
};

/// Library code: one address of the map's library symbols (the first name there).
pub const Lib = struct { va: u32, size: u32, name: []const u8, object: []const u8, diff: u32 = 0 };

pub const Kind = enum { item, library, literal, directory, fill, zero, other };

pub const Gap = struct { lo: u32, hi: u32, kind: Kind, dir: u8 = 0 };

/// A section of the original: its bytes by what covers them (gaps by their class).
pub const Section = struct { name: []const u8, va: u32, size: u32, bytes: [@typeInfo(Kind).@"enum".field_names.len]u32 = @splat(0) };

pub const Result = struct {
    items: []Item,
    libs: []Lib,
    sections: []Section,
    gaps: []Gap, // in address order; `item`, `library`, `literal` never
    ctx: ?*const Ctx = null, // with Inputs.keep
};

pub const directory_names = [16][]const u8{ "export", "import", "resource", "exception", "security", "basereloc", "debug", "copyright", "globalptr", "tls", "loadconfig", "boundimport", "iat", "delayimport", "com", "reserved" };

const MapKind = enum(u8) { ours, common, library, absolute };
const Res = union(enum) { unknown, item: u32, library, absolute, section: struct { obj: u32, sec: u16 }, none };
const Iv = struct { lo: u32, hi: u32, kind: Kind };
const Span = struct { lo: u32, hi: u32, item: u32 };
const SecKey = struct { key: u64, item: u32 };

/// What the work per object finds (its own arena's).
const Prep = struct {
    arena: std.heap.ArenaAllocator,
    marks: coff.Marks = .{ .list = &.{} },
    bases: []u32 = &.{}, // per section number: our address, none: unplaced
    relocs: [][]const coff.Reloc = &.{}, // per section number: those that rewrite bytes, by offset
    pairs: std.ArrayList([2]u32) = .empty, // (map symbol, symbol index): our symbols the map lists
    commons: std.ArrayList(coff.Symbol) = .empty,
    statics: std.ArrayList(u32) = .empty, // the named static symbols (no `$` label)
    absolutes: std.ArrayList(coff.Symbol) = .empty, // the external absolute symbols (`__except_list`)
    err: ?anyerror = null,
};

/// A task of the comparison: its items, its arena and caches, the unnamed data it found equal.
const Worker = struct {
    arena: std.heap.ArenaAllocator,
    lo: usize,
    hi: usize,
    res: []?[]Res = &.{}, // per object, per symbol index: what a relocation against it refers to (made on first use)
    verified: std.AutoHashMapUnmanaged(u64, bool) = .empty, // unnamed data compared: (ours << 32 | original's)
    literals: std.ArrayList(Iv) = .empty,
    err: ?anyerror = null,
};

pub const Ctx = struct {
    in: Inputs,
    items: []Item,
    kind: []MapKind, // per map symbol
    first: std.StringHashMapUnmanaged(u32), // decorated name -> its first map symbol (Index)
    absolutes: std.StringHashMapUnmanaged(u32) = .empty, // the objects' external absolute symbols, their values
    next: []const u32, // the next map symbol of the same name
    msym: [][2]u32, // per map symbol of ours: its object and symbol index (none: not found)
    item_of_map: []u32,
    sym_item: std.AutoHashMapUnmanaged(u64, u32) = .empty, // (object << 32 | symbol index) -> placed item
    preps: []Prep,
    spans: []Span = &.{}, // placed items by our address
    by_sec: []SecKey = &.{}, // placed items of an object section, by object, section, offset
    libs: []Lib = &.{},
    starts: []u32 = &.{}, // our map's symbols and placed items, by our address
    by_va: []const u64 = &.{}, // our map's symbols by address (va << 32 | index)
    our_imports: std.AutoHashMapUnmanaged(u32, pe.Import) = .empty, // by address table slot
    orig_imports: std.AutoHashMapUnmanaged(u32, pe.Import) = .empty,
    orig_slots: std.StringHashMapUnmanaged(u32) = .empty, // the original's slot of an import, by importKey
    orig_sites: []u32 = &.{}, // the original's base relocations (sorted), empty without
    our_sites: []u32 = &.{},
};

pub fn run(arena: std.mem.Allocator, io: std.Io, in: Inputs) !Result {
    const m = in.map;
    const ix = in.index orelse try indexMap(arena, m);
    var c: Ctx = .{
        .first = ix.first,
        .next = ix.next,
        .in = in,
        .items = try arena.alloc(Item, in.table.len),
        .kind = try arena.alloc(MapKind, m.symbols.len),
        .msym = try arena.alloc([2]u32, m.symbols.len),
        .item_of_map = try arena.alloc(u32, m.symbols.len),
        .preps = try arena.alloc(Prep, in.objects.len),
    };
    @memset(c.msym, .{ none, 0 });
    @memset(c.item_of_map, none);
    for (c.preps) |*p| p.* = .{ .arena = .init(std.heap.smp_allocator) };
    defer if (!in.keep) for (c.preps) |*p| p.arena.deinit();

    // the map's symbols: whose
    var by_obj: std.StringHashMapUnmanaged(void) = .empty;
    for (in.objects) |o| if (o.lib == null) try by_obj.put(arena, o.name, {});
    for (m.symbols, c.kind) |s, *k| k.* = if (s.section == 0) .absolute else if (std.mem.eql(u8, s.object, "<common>")) .common else if (by_obj.contains(s.object)) .ours else .library;

    // the objects, in parallel; meanwhile the table's names: a map symbol, else a static of an object
    var group: std.Io.Group = .init;
    const nprep = @min(c.preps.len, tasks);
    for (0..nprep) |t| group.async(io, prepare, .{ &c, c.preps.len * t / nprep, c.preps.len * (t + 1) / nprep });
    const names = in.names orelse try map.Names.init(arena, m);
    var want: std.StringHashMapUnmanaged(std.ArrayList(u32)) = .empty;
    for (in.table, c.items, 0..) |e, *it, i| {
        it.* = .{ .addr = e.addr, .name = e.name };
        const k = names.index(e.symbol(), e.unit()) orelse {
            const g = try want.getOrPut(arena, e.symbol());
            if (!g.found_existing) g.value_ptr.* = .empty;
            try g.value_ptr.append(arena, @intCast(i));
            continue;
        };
        const s = m.symbols[k];
        c.item_of_map[k] = @intCast(i);
        it.state = .unplaced;
        it.function = s.function;
        it.ours = s.va;
        switch (c.kind[k]) {
            .library => it.library = true,
            .common => it.unit = "<common>",
            .ours, .absolute => {},
        }
    }
    try group.await(io);
    for (c.preps) |p| if (p.err) |e| return e;

    // the objects' findings: their symbols in the map, commons' sizes, the static data the table names
    var commons: std.StringHashMapUnmanaged(struct { size: u32, ours: bool }) = .empty; // the largest; one of ours
    for (c.preps, in.objects, 0..) |p, o, k| {
        for (p.pairs.items) |x| if (c.msym[x[0]][0] == none) {
            c.msym[x[0]] = .{ @intCast(k), x[1] };
        };
        for (p.absolutes.items) |s| try c.absolutes.put(arena, s.name, s.value);
        for (p.commons.items) |s| {
            const g = try commons.getOrPut(arena, s.name);
            if (!g.found_existing) g.value_ptr.* = .{ .size = 0, .ours = false };
            g.value_ptr.size = @max(g.value_ptr.size, s.value);
            g.value_ptr.ours = g.value_ptr.ours or o.lib == null;
        }
        if (want.count() > 0) for (p.statics.items) |index| {
            const s = o.obj.symbol(index);
            const l = want.get(coff.undecorate(s.name)) orelse continue;
            for (l.items) |i| {
                if (c.items[i].obj != none) continue;
                if (in.table[i].unit()) |u| if (!std.ascii.eqlIgnoreCase(u, o.unit)) continue;
                c.items[i].obj = @intCast(k);
                c.items[i].sym = index;
                c.items[i].state = .unplaced;
                break;
            }
        };
    }

    // the items' placement and extent
    c.by_va = try byVa(arena, m);
    for (m.symbols, 0..) |s, k| {
        const i = c.item_of_map[k];
        if (i == none) continue;
        const it = &c.items[i];
        switch (c.kind[k]) {
            .ours => {
                // an /OPT:ICF fold's name the map gives the survivor's object (which does not define it): through a
                // symbol of that object at its address, the survivor
                var ms = c.msym[k];
                if (ms[0] == none) ms = alias(&c, m, s);
                if (ms[0] == none) continue; // its object or symbol not among ours: unplaced
                it.obj = ms[0];
                it.sym = ms[1];
            },
            .common => {
                const x = commons.get(s.name) orelse continue;
                it.size = x.size;
                it.library = !x.ours; // only library members define it
                it.placed = true;
            },
            .library => {
                // a symbol of an archive member: placed and compared as ours; an alias the member does not define
                // (OLDNAMES' `_stricmp` for `__stricmp`) through a symbol of the same member at its address
                var ms = c.msym[k];
                if (ms[0] == none) ms = alias(&c, m, s);
                if (ms[0] != none) {
                    it.obj = ms[0];
                    it.sym = ms[1];
                }
            },
            .absolute => {},
        }
    }
    for (c.items, 0..) |*it, i| {
        if (it.obj == none) continue;
        const o = &in.objects[it.obj];
        const s = o.obj.symbol(it.sym);
        const sec = o.obj.section(@intCast(s.secnum));
        const base = c.preps[it.obj].bases[sec.number];
        if (base == none) continue;
        it.unit = o.unit;
        it.sec = sec.number;
        it.off = s.value;
        it.ours = base +% s.value;
        it.function = it.function or sec.code();
        const marks = c.preps[it.obj].marks;
        it.size = if (it.function) marks.extent(sec.number, sec.size, s.value).end - s.value else marks.dataEnd(sec.number, sec.size, s.value) - s.value;
        it.placed = true;
        try c.sym_item.put(arena, (@as(u64, it.obj) << 32) | it.sym, @intCast(i));
    }

    // library code: each address of the map's library symbols up to the next symbol of the map or placed item
    var starts: std.ArrayList(u32) = .empty;
    for (m.symbols, c.kind) |s, k| if (k != .absolute) try starts.append(arena, s.va);
    for (c.items) |it| if (it.placed) try starts.append(arena, it.ours);
    std.mem.sortUnstable(u32, starts.items, {}, std.sort.asc(u32));
    c.starts = starts.items;
    var libs: std.ArrayList(Lib) = .empty;
    for (m.symbols, c.kind, c.item_of_map) |s, k, i| {
        // a common no object of ours or archive member we read defines (its member holds nothing else of the
        // link): a library's, up to the next symbol
        const lone_common = k == .common and i != none and !c.items[i].placed;
        if (k != .library and !lone_common) continue;
        const size = libSize(&c, starts.items, s);
        if (i != none) {
            if (c.items[i].obj != none) continue;
            c.items[i].size = size;
            c.items[i].placed = true;
            c.items[i].library = true;
            continue;
        }
        try libs.append(arena, .{ .va = s.va, .size = size, .name = s.name, .object = s.object });
    }
    std.mem.sort(Lib, libs.items, {}, struct {
        fn lt(_: void, a: Lib, b: Lib) bool {
            return a.va < b.va;
        }
    }.lt);
    var nl: usize = 0;
    for (libs.items) |l| {
        if (nl > 0 and libs.items[nl - 1].va == l.va) continue;
        libs.items[nl] = l;
        nl += 1;
    }
    c.libs = libs.items[0..nl];

    // the placed items by our address, and by object section
    var spans: std.ArrayList(Span) = .empty;
    var by_sec: std.ArrayList(SecKey) = .empty;
    for (c.items, 0..) |it, i| if (it.placed) {
        try spans.append(arena, .{ .lo = it.ours, .hi = it.ours +| it.size, .item = @intCast(i) });
        if (it.obj != none) try by_sec.append(arena, .{ .key = secKey(it.obj, it.sec, it.off), .item = @intCast(i) });
    };
    std.mem.sortUnstable(Span, spans.items, {}, struct {
        fn lt(_: void, a: Span, b: Span) bool {
            return a.lo < b.lo;
        }
    }.lt);
    std.mem.sortUnstable(SecKey, by_sec.items, {}, struct {
        fn lt(_: void, a: SecKey, b: SecKey) bool {
            return a.key < b.key;
        }
    }.lt);
    c.spans = spans.items;
    c.by_sec = by_sec.items;

    // the imports by slot
    for ([_]*std.AutoHashMapUnmanaged(u32, pe.Import){ &c.our_imports, &c.orig_imports }, [_]*const pe.Image{ &in.ours, &in.original }) |h, img| {
        var it = img.imports();
        while (it.next()) |x| try h.put(arena, x.slot, x);
    }
    var oi = c.orig_imports.valueIterator();
    while (oi.next()) |x| try c.orig_slots.put(arena, try importKey(arena, x.*), x.slot);

    // the base relocations, when the original has them
    if (in.original.directory(pe.dir.basereloc) != null) {
        c.orig_sites = try sites(arena, in.original);
        c.our_sites = try sites(arena, in.ours);
    }

    // the original's room of each item: up to the next table item. Unnamed library code does not bound it: its
    // address is ours, the original's only once the layout is (an item grown over it differs there anyway). A
    // missing item's kind: its section's in the original.
    for (c.items, 0..) |*it, i| {
        const s = in.original.sectionOf(it.addr) orelse continue;
        if (it.state == .missing) it.function = s.code();
        var end = s.va + sectionSize(s);
        if (i + 1 < c.items.len) end = @min(end, c.items[i + 1].addr);
        it.room = end - it.addr;
    }

    // the items, in parallel (each task a run of them: mostly one object's)
    const ntasks = if (in.items) @min(c.items.len / 64 + 1, tasks) else 0;
    const workers = try arena.alloc(Worker, ntasks);
    for (workers, 0..) |*w, k| w.* = .{ .arena = .init(std.heap.smp_allocator), .lo = c.items.len * k / ntasks, .hi = c.items.len * (k + 1) / ntasks };
    defer for (workers) |*w| w.arena.deinit();
    group = .init;
    for (workers) |*w| group.async(io, compareItems, .{ &c, w });
    try group.await(io);
    var literals: std.ArrayList(Iv) = .empty;
    for (workers) |w| {
        if (w.err) |e| return e;
        try literals.appendSlice(arena, w.literals.items);
    }

    var r: Result = .{ .items = c.items, .libs = c.libs, .sections = &.{}, .gaps = &.{} };
    if (in.summary) {
        for (c.libs) |*l| {
            var d: Diffs = .{};
            try rawDiff(&c, arena, l.va, l.va, l.size, &d);
            l.diff = d.n;
        }
        const cov = try coverage(&c, arena, literals.items);
        r.sections = cov.sections;
        r.gaps = cov.gaps;
    }
    if (in.keep) {
        const kept = try arena.create(Ctx);
        kept.* = c;
        r.ctx = kept;
    }
    return r;
}

/// Item i compared (the result of a run with Inputs.keep and without Inputs.items).
pub fn one(r: Result, arena: std.mem.Allocator, i: usize) !void {
    const c = r.ctx.?;
    if (!c.items[i].placed) return;
    var w: Worker = .{ .arena = .init(arena), .lo = i, .hi = i + 1 };
    try compareRun(c, &w);
}

// ------------------------------------------------------------------------------------------------ an object

/// The objects lo..hi.
fn prepare(c: *const Ctx, lo: usize, hi: usize) void {
    for (c.preps[lo..hi], lo..) |*p, k| prepareObject(c, k, p) catch |e| {
        p.err = e;
    };
}

/// An object's marks, the sections its map-listed symbols place, those DIR32 fields of placed sections place, its
/// relocations by offset, its commons and named statics.
fn prepareObject(c: *const Ctx, k: usize, p: *Prep) !void {
    const a = p.arena.allocator();
    const o = &c.in.objects[k];
    const obj = &o.obj;
    p.marks = try coff.Marks.init(a, obj);
    const n = @as(usize, obj.nsections) + 1;
    p.bases = try a.alloc(u32, n);
    @memset(p.bases, none);
    var it = obj.symbols();
    while (it.next()) |s| {
        if (s.common()) {
            try p.commons.append(a, s);
            continue;
        }
        if (s.secnum == -1 and s.external()) try p.absolutes.append(a, s);
        if (s.secnum <= 0 or !s.named()) continue;
        if (s.cls == coff.sym_class.static and s.name.len > 0 and s.name[0] != '$') try p.statics.append(a, s.index);
        var j = c.first.get(s.name) orelse none;
        while (j != none) : (j = c.next[j]) {
            const ms = c.in.map.symbols[j];
            const mine = if (o.lib) |l|
                c.kind[j] == .library and ms.lib != null and std.ascii.eqlIgnoreCase(ms.lib.?, l) and std.ascii.eqlIgnoreCase(ms.object, o.name)
            else
                c.kind[j] == .ours and std.mem.eql(u8, ms.object, o.name);
            if (!mine) continue;
            try p.pairs.append(a, .{ j, s.index });
            const sec: u16 = @intCast(s.secnum);
            if (p.bases[sec] == none) p.bases[sec] = ms.va -% s.value;
            break;
        }
    }
    // the sections no listed symbol places, by DIR32 fields of placed ones (a section so placed may place others)
    var open = false;
    for (1..n) |x| {
        const sec = obj.section(x);
        if (p.bases[x] == none and !sec.discard() and sec.chars & 0x0200_0000 == 0) open = true; // not discardable
    }
    var changed = open;
    while (changed) {
        changed = false;
        for (1..n) |x| {
            if (p.bases[x] == none) continue;
            const sec = obj.section(x);
            for (0..sec.nrelocs) |j| {
                const r = sec.reloc(j);
                if (r.typ != coff.rel.dir32) continue;
                const t = obj.symbol(r.symbol);
                if (t.secnum <= 0 or p.bases[@intCast(t.secnum)] != none) continue;
                p.bases[@intCast(t.secnum)] = c.in.ours.u32At(p.bases[x] +% r.offset) -% sec.addend(r) -% t.value;
                changed = true;
            }
        }
    }
    // the relocations that rewrite bytes, by offset
    p.relocs = try a.alloc([]const coff.Reloc, n);
    p.relocs[0] = &.{};
    for (1..n) |x| {
        const sec = obj.section(x);
        var l: std.ArrayList(coff.Reloc) = .empty;
        if (!sec.discard() and sec.chars & 0x0200_0000 == 0) {
            try l.ensureTotalCapacity(a, sec.nrelocs);
            for (0..sec.nrelocs) |j| {
                const r = sec.reloc(j);
                if (r.width() > 0) l.appendAssumeCapacity(r);
            }
            std.mem.sortUnstable(coff.Reloc, l.items, {}, struct {
                fn lt(_: void, u: coff.Reloc, v: coff.Reloc) bool {
                    return u.offset < v.offset;
                }
            }.lt);
        }
        p.relocs[x] = l.items;
    }
}

// ------------------------------------------------------------------------------------------------ the items

fn compareItems(c: *const Ctx, w: *Worker) void {
    compareRun(c, w) catch |e| {
        w.err = e;
    };
}

fn compareRun(c: *const Ctx, w: *Worker) !void {
    w.res = try w.arena.allocator().alloc(?[]Res, c.in.objects.len);
    @memset(w.res, null);
    for (c.items[w.lo..w.hi], w.lo..) |*it, i| if (it.placed) try compareItem(c, w, it, @intCast(i));
}

fn compareItem(c: *const Ctx, w: *Worker, it: *Item, self: u32) !void {
    const a = w.arena.allocator();
    const n = it.size;
    var d: Diffs = .{};
    if (it.obj == none) {
        try linkerMade(c, a, it, &d);
    } else {
        try compareRange(c, w, it.obj, it.sec, it.off, n, it.ours, it.addr, self, 0, &d);
        // a DLL's base relocations: where the original has them (a field already differing counts once)
        if (c.orig_sites.len > 0) {
            var p = lowerBound(c.our_sites, it.ours);
            var q = lowerBound(c.orig_sites, it.addr);
            while (true) {
                const x = if (p < c.our_sites.len and c.our_sites[p] -% it.ours < n) c.our_sites[p] - it.ours else none;
                const y = if (q < c.orig_sites.len and c.orig_sites[q] -% it.addr < n) c.orig_sites[q] - it.addr else none;
                if (x == none and y == none) break;
                const z = @min(x, y);
                if (x == y) {
                    p += 1;
                    q += 1;
                    continue;
                }
                if (x < y) p += 1 else q += 1;
                if (std.mem.indexOfScalar(u32, d.fields.items, z) == null) d.add(z, 4);
            }
        }
    }
    it.diff = d.n;
    it.first = d.first;
    if (it.function or n > it.room) {
        const al = if (it.obj == none) function_alignment else alignment(c.in.objects[it.obj].obj.section(it.sec).chars);
        it.grow = try growth(c, a, it, n, it.function, al);
    }
    if (it.grow != 0) it.first = @min(it.first, @min(n, it.room));
    it.state = if (it.diff == 0 and it.grow == 0) .byte else .draft;
}

/// An item of no object (a common, library code of no archive member, what LINK makes for an import): byte for
/// byte, but an import's address table slot (`__imp__Sleep@4`) is equal when both name the same import, and its
/// thunk (`_Sleep@4`: `jmp dword ptr [slot]`) when its slot is the original's of the same import.
fn linkerMade(c: *const Ctx, a: std.mem.Allocator, it: *const Item, d: *Diffs) !void {
    if (it.library and it.size == 4) if (c.our_imports.get(it.ours)) |x| {
        const y = c.orig_imports.get(it.addr) orelse return d.add(0, 4);
        const same = std.ascii.eqlIgnoreCase(x.dll, y.dll) and x.ordinal == y.ordinal and x.hint == y.hint and
            (x.name == null) == (y.name == null) and (x.name == null or std.mem.eql(u8, x.name.?, y.name.?));
        if (!same) d.add(0, 4);
        return;
    };
    if (it.library and it.function and it.size >= 6) if (c.in.ours.bytes(it.ours, 6)) |x| if (std.mem.startsWith(u8, x, "\xff\x25")) {
        const slot = std.mem.readInt(u32, x[2..6], .little);
        if (c.our_imports.contains(slot)) {
            const y = (try view(a, &c.in.original, it.addr, 6)) orelse return d.add(0, 6);
            for (0..2) |k| if (x[k] != y[k]) d.add(@intCast(k), 1);
            const e = importOrig(c, a, slot) orelse slot;
            const n = differing(std.mem.readInt(u32, y[2..6], .little), e);
            if (n > 0) d.add(2, n);
            var rest: Diffs = .{};
            try rawDiff(c, a, it.ours + 6, it.addr + 6, it.size - 6, &rest);
            if (rest.n > 0) d.add(rest.first + 6, rest.n);
            return;
        }
    };
    try rawDiff(c, a, it.ours, it.addr, it.size, d);
}

/// The differences of a range: the bytes not shown equal, the first of them, the relocated fields among them; for
/// `detail` the differing bytes marked and the relocated fields named.
const Diffs = struct {
    n: u32 = 0,
    first: u32 = none,
    fields: std.ArrayList(u32) = .empty,
    mask: ?[]bool = null,
    named: ?*std.ArrayList(Field) = null,

    fn add(d: *Diffs, k: u32, n: u32) void {
        d.n += n;
        d.first = @min(d.first, k);
        d.mark(k, @max(n, 1));
    }

    fn mark(d: *Diffs, k: u32, n: u32) void {
        const m = d.mask orelse return;
        for (k..@min(k + n, m.len)) |j| m[j] = true;
    }
};

/// Our n bytes at `ours` against the original's at `orig`, byte for byte.
fn rawDiff(c: *const Ctx, a: std.mem.Allocator, ours: u32, orig: u32, n: u32, d: *Diffs) !void {
    const x = try view(a, &c.in.ours, ours, n);
    const y = try view(a, &c.in.original, orig, n);
    if (x == null and y == null) return;
    if (x != null and y != null and std.mem.eql(u8, x.?, y.?)) return;
    for (0..n) |k| if (at(x, k) != at(y, k)) d.add(@intCast(k), 1);
}

/// n bytes of an object section from `off`, ours placed at `ours`, against the original's at `orig`: the bytes no
/// relocation rewrites equal, each relocated field referring to the same thing (unnamed data it refers to compared
/// the same way, `depth` levels deep). `self`: the item the range is (none for unnamed data).
fn compareRange(c: *const Ctx, w: *Worker, k_obj: u32, sec_n: u16, off: u32, n: u32, ours: u32, orig: u32, self: u32, depth: u8, d: *Diffs) error{OutOfMemory}!void {
    const a = w.arena.allocator();
    const x = try view(a, &c.in.ours, ours, n);
    const y = try view(a, &c.in.original, orig, n);
    // the relocated fields of the range, in offset order
    const all = c.preps[k_obj].relocs[sec_n];
    var lo: usize = 0;
    var hi: usize = all.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (all[mid].offset < off) lo = mid + 1 else hi = mid;
    }
    hi = lo;
    while (hi < all.len and all[hi].offset + all[hi].width() <= off + n) hi += 1;
    const fields = all[lo..hi];
    // the bytes no field covers
    const same = (x == null and y == null) or (x != null and y != null and std.mem.eql(u8, x.?, y.?));
    if (!same) {
        var f: usize = 0;
        var k: u32 = 0;
        while (k < n) : (k += 1) {
            while (f < fields.len and fields[f].offset - off + fields[f].width() <= k) f += 1;
            if (f < fields.len and fields[f].offset - off <= k) continue;
            if (at(x, k) != at(y, k)) d.add(k, 1);
        }
    }
    // the fields: the same thing on both sides
    for (fields) |r| {
        const k = r.offset - off;
        const v = rd32(x, k);
        const u = rd32(y, k);
        const t, const target = switch (r.typ) {
            coff.rel.dir32 => .{ v, u },
            coff.rel.rel32 => .{ ours +% k +% 4 +% v, orig +% k +% 4 +% u },
            coff.rel.dir32nb => .{ v +% c.in.ours.base, u +% c.in.original.base },
            else => continue, // SECTION / SECREL: debug information
        };
        // a wrong field counts the bytes in which the value it must hold differs from the original's (unknown: all)
        const n_diff: u32 = switch (try expect(c, w, k_obj, r, t, self)) {
            .addr => |e| differing(u, u +% (e -% target)),
            .unnamed => |un| if (depth < 4 and try unnamed(c, w, un, t, target, depth + 1)) 0 else r.width(),
            .none => r.width(),
        };
        if (n_diff > 0) {
            d.add(k, n_diff);
            d.mark(k, r.width());
            try d.fields.append(a, k);
        }
        if (d.named) |l| {
            // the names: what the original's field refers to; ours the same when equal, else what ours refers to
            const theirs = try origName(c, a, target);
            const mine = if (n_diff == 0) theirs else try ourName(c, a, t);
            try l.append(a, .{ .off = k, .width = r.width(), .equal = n_diff == 0, .ours = mine, .orig = theirs, .ours_value = t, .orig_value = target });
        }
    }
}

/// A relocated field of an item (`detail`): what it refers to on each side, by name.
pub const Field = struct { off: u32, width: u8, equal: bool, ours: []const u8, orig: []const u8, ours_value: u32, orig_value: u32 };

/// An item's bytes on both sides, the differing ones marked (a field: all its bytes), its relocated fields named
/// (an item of no object: none).
pub const Detail = struct { ours: []const u8, orig: []const u8, differs: []bool, fields: []const Field };

/// The comparison of item i again, in detail (the result of a run with Inputs.keep).
pub fn detail(r: Result, arena: std.mem.Allocator, i: usize) !Detail {
    const c = r.ctx.?;
    const it = c.items[i];
    var w: Worker = .{ .arena = .init(arena), .lo = 0, .hi = 0 };
    w.res = try arena.alloc(?[]Res, c.in.objects.len);
    @memset(w.res, null);
    const n = it.size;
    var named: std.ArrayList(Field) = .empty;
    var d: Diffs = .{ .mask = try arena.alloc(bool, n), .named = &named };
    @memset(d.mask.?, false);
    if (it.obj == none) try linkerMade(c, arena, &it, &d) else try compareRange(c, &w, it.obj, it.sec, it.off, n, it.ours, it.addr, @intCast(i), 0, &d);
    const x = try arena.alloc(u8, n);
    const y = try arena.alloc(u8, n);
    c.in.ours.read(it.ours, x);
    c.in.original.read(it.addr, y);
    return .{ .ours = x, .orig = y, .differs = d.mask.?, .fields = named.items };
}

/// An address of the original by name: an import's address table slot, an item or library code holding it
/// (`name`, `name+0x10`), a string (`"text"`), else after an item (`name+0x2c`: unnamed data) or `0x...`.
pub fn origName(c: *const Ctx, a: std.mem.Allocator, v: u32) ![]const u8 {
    if (c.orig_imports.get(v)) |x| return importName(a, x);
    var lo: usize = 0;
    var hi: usize = c.items.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (c.items[mid].addr <= v) lo = mid + 1 else hi = mid;
    }
    const prev: ?*const Item = if (lo > 0) &c.items[lo - 1] else null;
    if (prev) |p| if (v - p.addr < @max(p.size, 1)) return plus(a, p.name, v - p.addr);
    const l = firstLibAfter(c.libs, v);
    if (l > 0 and v - c.libs[l - 1].va < c.libs[l - 1].size) return plus(a, coff.undecorate(c.libs[l - 1].name), v - c.libs[l - 1].va);
    if (try stringAt(a, &c.in.original, v)) |s| return s;
    if (prev) |p| if (c.in.original.sectionOf(v)) |s| if (s.va <= p.addr) return plus(a, p.name, v - p.addr);
    return std.fmt.allocPrint(a, "0x{x}", .{v});
}

/// An address of our image by name: an import's slot, a placed item or library code holding it, a string, a
/// symbol of our map at it (the survivor of an /OPT:ICF fold no entry names: its first name).
pub fn ourName(c: *const Ctx, a: std.mem.Allocator, v: u32) ![]const u8 {
    if (c.our_imports.get(v)) |x| return importName(a, x);
    if (itemAt(c, v)) |i| return plus(a, c.items[i].name, v - c.items[i].ours);
    const l = firstLibAfter(c.libs, v);
    if (l > 0 and v - c.libs[l - 1].va < c.libs[l - 1].size) return plus(a, coff.undecorate(c.libs[l - 1].name), v - c.libs[l - 1].va);
    if (try stringAt(a, &c.in.ours, v)) |s| return s;
    const j = lowerBound64(c.by_va, @as(u64, v) << 32);
    if (j < c.by_va.len and c.by_va[j] >> 32 == v) return coff.undecorate(c.in.map.symbols[@as(u32, @truncate(c.by_va[j]))].name);
    return std.fmt.allocPrint(a, "0x{x}", .{v});
}

fn importName(a: std.mem.Allocator, x: pe.Import) ![]const u8 {
    if (x.name) |n| return std.fmt.allocPrint(a, "imp:{s}", .{n});
    return std.fmt.allocPrint(a, "imp:{s}#{d}", .{ x.dll, x.ordinal });
}

fn plus(a: std.mem.Allocator, name: []const u8, d: u32) ![]const u8 {
    return if (d == 0) name else std.fmt.allocPrint(a, "{s}+0x{x}", .{ name, d });
}

/// A C string at va (printable, 1..64 bytes, NUL-terminated) quoted, `\r`, `\n`, `\t` escaped.
fn stringAt(a: std.mem.Allocator, img: *const pe.Image, va: u32) !?[]const u8 {
    const b = img.fileBytes(va) orelse return null;
    const e = std.mem.indexOfScalar(u8, b[0..@min(b.len, 65)], 0) orelse return null;
    if (e == 0) return null;
    var out: std.ArrayList(u8) = .empty;
    try out.append(a, '"');
    for (b[0..e]) |ch| switch (ch) {
        '\r' => try out.appendSlice(a, "\\r"),
        '\n' => try out.appendSlice(a, "\\n"),
        '\t' => try out.appendSlice(a, "\\t"),
        '"' => try out.appendSlice(a, "\\\""),
        0x20...0x21, 0x23...0x7e => try out.append(a, ch),
        else => return null,
    };
    try out.append(a, '"');
    return out.items;
}

const Unnamed = struct { obj: u32, sec: u16, off: u32, len: u32, at: u32 = 0 }; // the field points `at` bytes into it
const Expect = union(enum) { addr: u32, unnamed: Unnamed, none };

/// The original's address a relocation against `r.symbol` of object `k` must refer to, ours referring to `t` (from
/// item `self`, none from unnamed data); or the unnamed data (a string literal, a function's static) it refers to.
fn expect(c: *const Ctx, w: *Worker, k: u32, r: coff.Reloc, t: u32, self: u32) !Expect {
    const res = try resolve(c, w, k, r.symbol);
    switch (res) {
        .item => |i| return .{ .addr = translate(c, i, t) },
        .absolute => return .{ .addr = t },
        else => {},
    }
    if (c.our_imports.contains(t)) return if (importOrig(c, w.arena.allocator(), t)) |s| .{ .addr = s } else .none;
    if (self != none and t -% c.items[self].ours < c.items[self].size) return .{ .addr = translate(c, self, t) };
    if (itemAt(c, t)) |i| return .{ .addr = translate(c, i, t) };
    if (res == .section) if (try inSection(c, res.section, t)) |e| return e;
    // library code no item holds and no object of ours or member we read defines: at its own address
    const l = firstLibAfter(c.libs, t);
    if (l > 0 and t - c.libs[l - 1].va < c.libs[l - 1].size) return .{ .addr = t };
    if (res == .library) return .{ .addr = t };
    return .none;
}

/// A target in an object section (of ours or of a library member): through the placed item at or before it there,
/// else unnamed (up to the next symbol of its section), compared by its bytes.
fn inSection(c: *const Ctx, os: anytype, t: u32) !?Expect {
    const base = c.preps[os.obj].bases[os.sec];
    if (base == none) return null;
    const off = t -% base;
    if (preceding(c, os.obj, os.sec, off)) |i| return .{ .addr = c.items[i].addr +% (off - c.items[i].off) };
    // unnamed: up to the next symbol of its section
    const sec = c.in.objects[os.obj].obj.section(os.sec);
    if (off == sec.size and off > 0) {
        // one past the section's last datum (a table's end): that datum, ending where the field points
        const start = c.preps[os.obj].marks.before(os.sec, off);
        return .{ .unnamed = .{ .obj = os.obj, .sec = os.sec, .off = start, .len = off - start, .at = off - start } };
    }
    if (off >= sec.size) return null;
    return .{ .unnamed = .{ .obj = os.obj, .sec = os.sec, .off = off, .len = c.preps[os.obj].marks.dataEnd(os.sec, sec.size, off) - off } };
}

/// What a relocation against a symbol of an object refers to: an item, library code, an object section.
fn resolve(c: *const Ctx, w: *Worker, k: u32, index: u32) !Res {
    if (c.sym_item.get((@as(u64, k) << 32) | index)) |i| return .{ .item = i };
    const cache = w.res[k] orelse blk: {
        const r = try w.arena.allocator().alloc(Res, c.in.objects[k].obj.nsym);
        @memset(r, .unknown);
        w.res[k] = r;
        break :blk r;
    };
    if (cache[index] != .unknown) return cache[index];
    const s = c.in.objects[k].obj.symbol(index);
    var r: Res = .none;
    // a symbol of this object, unless an external one of a section the link dropped (another object's COMDAT won)
    if (s.secnum > 0 and (!s.external() or c.preps[k].bases[@intCast(s.secnum)] != none)) {
        r = .{ .section = .{ .obj = k, .sec = @intCast(s.secnum) } };
    } else if (s.secnum == -1 or c.absolutes.contains(s.name)) {
        r = .absolute; // its value
    } else if (c.first.get(s.name)) |j0| {
        // the name's map symbols: one with an item, else the first defined by an object of ours or a member we read
        // (its section), else library code, a common, an absolute symbol at its own address. A name with no item of
        // its own may be an alias of an item's address (OLDNAMES' `_stricmp` of `__strcmpi`): expect() finds the
        // item holding the address.
        var j = j0;
        r = if (c.kind[j0] == .absolute) .absolute else .library;
        while (j != none) : (j = c.next[j]) {
            const i = c.item_of_map[j];
            if (i != none and c.items[i].placed) {
                r = .{ .item = i };
                break;
            }
        } else {
            j = j0;
            while (j != none) : (j = c.next[j]) if (c.msym[j][0] != none) {
                const o = c.msym[j][0];
                r = .{ .section = .{ .obj = o, .sec = @intCast(c.in.objects[o].obj.symbol(c.msym[j][1]).secnum) } };
                break;
            };
            if (r != .section and c.kind[j0] == .ours) r = .none;
        }
    }
    cache[index] = r;
    return r;
}

/// The original's import address table slot of the import whose slot of ours is `t` (null: none, or the original
/// imports it not).
pub fn importOrig(c: *const Ctx, a: std.mem.Allocator, t: u32) ?u32 {
    const x = c.our_imports.get(t) orelse return null;
    return c.orig_slots.get(importKey(a, x) catch return null);
}

/// An import's identity: its DLL (any case) and its name or ordinal.
fn importKey(a: std.mem.Allocator, x: pe.Import) ![]const u8 {
    const dll = try std.ascii.allocLowerString(a, x.dll);
    return if (x.name) |n| std.fmt.allocPrint(a, "{s}:{s}", .{ dll, n }) else std.fmt.allocPrint(a, "{s}#{d}", .{ dll, x.ordinal });
}

/// The original's address of a name of our map through the items: one of the name's map symbols with an item, else
/// the item holding the name's address (an alias, OLDNAMES' `_stricmp` of `__strcmpi`). Null: no item.
pub fn itemOrig(c: *const Ctx, name: []const u8) ?u32 {
    const j0 = c.first.get(name) orelse return null;
    var j = j0;
    while (j != none) : (j = c.next[j]) {
        const i = c.item_of_map[j];
        if (i != none and c.items[i].placed) return c.items[i].addr;
    }
    if (c.kind[j0] == .absolute) return null;
    const va = c.in.map.symbols[j0].va;
    const i = itemAt(c, va) orelse return null;
    return translate(c, i, va);
}

fn translate(c: *const Ctx, i: u32, t: u32) u32 {
    return c.items[i].addr +% (t -% c.items[i].ours);
}

/// The placed item holding our address t.
fn itemAt(c: *const Ctx, t: u32) ?u32 {
    var lo: usize = 0;
    var hi: usize = c.spans.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (c.spans[mid].lo <= t) lo = mid + 1 else hi = mid;
    }
    if (lo == 0 or t >= c.spans[lo - 1].hi) return null;
    return c.spans[lo - 1].item;
}

/// The placed item of an object section at or before an offset in it.
fn preceding(c: *const Ctx, obj: u32, sec: u16, off: u32) ?u32 {
    const key = secKey(obj, sec, off);
    var lo: usize = 0;
    var hi: usize = c.by_sec.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (c.by_sec[mid].key <= key) lo = mid + 1 else hi = mid;
    }
    if (lo == 0 or c.by_sec[lo - 1].key >> 32 != key >> 32) return null;
    return c.by_sec[lo - 1].item;
}

/// An object section and an offset in it, ordered.
fn secKey(obj: u32, sec: u16, off: u32) u64 {
    return (@as(u64, obj) << 48) | (@as(u64, sec) << 32) | off;
}

/// The bytes in which the original's field value `u` and the expected one differ. (The field holds the address less
/// a constant per relocation type: the expected value is the original's plus the expected address less its target.)
fn differing(u: u32, expected: u32) u32 {
    const x = u ^ expected;
    var n: u32 = 0;
    for (0..4) |k| n += @intFromBool((x >> @intCast(8 * k)) & 0xff != 0);
    return n;
}

/// Unnamed data of ours at `t` against the original's at `target`: when equal, its bytes are covered.
fn unnamed(c: *const Ctx, w: *Worker, u: Unnamed, t: u32, target: u32, depth: u8) error{OutOfMemory}!bool {
    const key = (@as(u64, t -% u.at) << 32) | (target -% u.at);
    if (w.verified.get(key)) |ok| return ok;
    var d: Diffs = .{};
    try compareRange(c, w, u.obj, u.sec, u.off, u.len, t -% u.at, target -% u.at, none, depth, &d);
    const a = w.arena.allocator();
    if (d.n == 0) try w.literals.append(a, .{ .lo = target -% u.at, .hi = (target -% u.at) +| u.len, .kind = .literal });
    try w.verified.put(a, key, d.n == 0);
    return d.n == 0;
}

/// An object section's alignment (IMAGE_SCN_ALIGN_*; none given: 16).
pub fn alignment(chars: u32) u32 {
    const k = (chars >> 20) & 0xf;
    return if (k == 0) 16 else @as(u32, 1) << @intCast(k - 1);
}

/// VC6's fill between functions: int3 and nop runs, and CL's two- and three-byte alignment forms.
pub fn isFill(b: []const u8) bool {
    var k: usize = 0;
    while (k < b.len) {
        if (b[k] == 0xcc or b[k] == 0x90) {
            k += 1;
        } else if (std.mem.startsWith(u8, b[k..], "\x8b\xff")) {
            k += 2;
        } else if (std.mem.startsWith(u8, b[k..], "\x8d\x49\x00")) {
            k += 3;
        } else return false;
    }
    return true;
}

// ------------------------------------------------------------------------------------------------ helpers

/// n bytes of an image at va: a slice of the file, else read; null when they are all the loader's zeros.
fn view(a: std.mem.Allocator, img: *const pe.Image, va: u32, n: u32) !?[]const u8 {
    if (n == 0) return "";
    if (img.bytes(va, n)) |b| return b;
    if (img.unbacked(va, n)) return null;
    const buf = try a.alloc(u8, n);
    img.read(va, buf);
    return buf;
}

fn at(b: ?[]const u8, k: usize) u8 {
    return if (b) |x| x[k] else 0;
}

fn rd32(b: ?[]const u8, k: usize) u32 {
    const x = b orelse return 0;
    return std.mem.readInt(u32, x[k..][0..4], .little);
}

/// A section's size in memory (its virtual size, else its raw size).
fn sectionSize(s: pe.Section) u32 {
    return if (s.vsize != 0) s.vsize else s.raw_size;
}

/// The extent of library code at a map symbol: up to the next start, within the map's section contribution.
fn libSize(c: *const Ctx, starts: []const u32, s: map.Symbol) u32 {
    var end = nextStart(starts, s.va);
    if (s.section >= 1 and s.section <= c.in.ours.nsections) {
        const sva = c.in.ours.section(s.section - 1).va;
        for (c.in.map.sections) |g| if (g.index == s.section and g.start <= s.offset and s.offset < g.start + g.length) {
            end = @min(end, sva + g.start + g.length);
        };
    }
    return if (end != none and end > s.va) end - s.va else 0;
}

/// The size of item `it` at `n` bytes against the original's: no item outgrows its room; a function's original ends
/// where ours does, in fill up to the alignment `al` of its contribution or up to where our next symbol starts (a
/// contribution of lesser alignment may follow at once). The bytes grown (negative: the original's are longer).
pub fn growth(c: *const Ctx, a: std.mem.Allocator, it: *const Item, n: u32, function: bool, al: u32) !i64 {
    if (n > it.room) return @as(i64, n) - it.room;
    if (!function or n == it.room) return 0;
    const end = @min(@min(it.room, std.mem.alignForward(u32, it.addr + n, al) - it.addr), @max(n, nextStart(c.starts, it.ours) -% it.ours));
    const x = (try view(a, &c.in.original, it.addr + n, end - n)) orelse return 0;
    if (isFill(x)) return 0;
    var e = x.len;
    while (e > 0 and (x[e - 1] == 0xcc or x[e - 1] == 0x90)) e -= 1;
    return -@as(i64, @intCast(e));
}

/// The first of `starts` after `va` (none when there is none).
fn nextStart(starts: []const u32, va: u32) u32 {
    var lo: usize = 0;
    var hi: usize = starts.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (starts[mid] <= va) lo = mid + 1 else hi = mid;
    }
    return if (lo < starts.len) starts[lo] else none;
}

fn firstLibAfter(libs: []const Lib, va: u32) usize {
    var lo: usize = 0;
    var hi: usize = libs.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (libs[mid].va <= va) lo = mid + 1 else hi = mid;
    }
    return lo;
}

fn sites(arena: std.mem.Allocator, img: pe.Image) ![]u32 {
    var l: std.ArrayList(u32) = .empty;
    var it = img.relocations();
    while (it.next()) |s| try l.append(arena, s.va);
    std.mem.sortUnstable(u32, l.items, {}, std.sort.asc(u32));
    return l.items;
}

/// The map's symbols by address: `va << 32 | index`, sorted.
/// The object symbol of another map symbol of s's object at s's address (an alias the object does not define).
fn alias(c: *const Ctx, m: map.Map, s: map.Symbol) [2]u32 {
    var j = lowerBound64(c.by_va, @as(u64, s.va) << 32);
    while (j < c.by_va.len and c.by_va[j] >> 32 == s.va) : (j += 1) {
        const x: u32 = @truncate(c.by_va[j]);
        if (c.msym[x][0] != none and std.mem.eql(u8, m.symbols[x].object, s.object)) return c.msym[x];
    }
    return .{ none, 0 };
}

fn byVa(arena: std.mem.Allocator, m: map.Map) ![]const u64 {
    const l = try arena.alloc(u64, m.symbols.len);
    for (m.symbols, l, 0..) |s, *x, k| x.* = (@as(u64, s.va) << 32) | k;
    std.mem.sortUnstable(u64, l, {}, std.sort.asc(u64));
    return l;
}

fn lowerBound64(xs: []const u64, v: u64) usize {
    var lo: usize = 0;
    var hi: usize = xs.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (xs[mid] < v) lo = mid + 1 else hi = mid;
    }
    return lo;
}

fn lowerBound(xs: []const u32, v: u32) usize {
    var lo: usize = 0;
    var hi: usize = xs.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (xs[mid] < v) lo = mid + 1 else hi = mid;
    }
    return lo;
}

// ------------------------------------------------------------------------------------------------ coverage

fn coverage(c: *const Ctx, arena: std.mem.Allocator, literals: []const Iv) !struct { sections: []Section, gaps: []Gap } {
    const img = &c.in.original;
    var ivs: std.ArrayList(Iv) = .empty;
    for (c.items) |it| if (it.placed) try ivs.append(arena, .{ .lo = it.addr, .hi = it.addr +| it.size, .kind = .item });
    for (c.libs) |l| try ivs.append(arena, .{ .lo = l.va, .hi = l.va +| l.size, .kind = .library });
    try ivs.appendSlice(arena, literals);
    std.mem.sortUnstable(Iv, ivs.items, {}, struct {
        fn lt(_: void, a: Iv, b: Iv) bool {
            return a.lo < b.lo or (a.lo == b.lo and @backingInt(a.kind) < @backingInt(b.kind));
        }
    }.lt);
    var dirs: std.ArrayList(Gap) = .empty;
    for (0..16) |k| if (img.directory(k)) |d| if (d.va != 0 and d.size > 0)
        try dirs.append(arena, .{ .lo = d.va, .hi = d.va +| d.size, .kind = .directory, .dir = @intCast(k) });
    try importTables(img, arena, &dirs);
    std.mem.sortUnstable(Gap, dirs.items, {}, struct {
        fn lt(_: void, a: Gap, b: Gap) bool {
            return a.lo < b.lo;
        }
    }.lt);

    var sections = try arena.alloc(Section, img.nsections);
    var gaps: std.ArrayList(Gap) = .empty;
    var j: usize = 0;
    for (0..img.nsections) |k| {
        const s = img.section(k);
        const lo = s.va;
        const hi = s.va + sectionSize(s);
        var sec: Section = .{ .name = s.name, .va = lo, .size = hi - lo };
        var cur = lo;
        while (j < ivs.items.len and ivs.items[j].hi <= lo) j += 1;
        var i = j;
        while (i < ivs.items.len and ivs.items[i].lo < hi) : (i += 1) {
            const v = ivs.items[i];
            const start = @max(v.lo, cur);
            const end = @min(v.hi, hi);
            if (end <= start) continue;
            if (start > cur) try gap(img, arena, &gaps, &sec, dirs.items, cur, start);
            sec.bytes[@backingInt(v.kind)] += end - start;
            cur = end;
        }
        if (cur < hi) try gap(img, arena, &gaps, &sec, dirs.items, cur, hi);
        sections[k] = sec;
    }
    return .{ .sections = sections, .gaps = gaps.items };
}

/// The import machinery outside the import directory's descriptors: per descriptor its lookup table, its DLL's
/// name, its hint/name entries (each padded to an even length), as the import directory's.
fn importTables(img: *const pe.Image, arena: std.mem.Allocator, dirs: *std.ArrayList(Gap)) !void {
    const d = img.directory(pe.dir.import) orelse return;
    var desc: u32 = d.va;
    while (true) : (desc += 20) {
        const ilt = img.u32At(desc);
        const name = img.u32At(desc + 12);
        const iat = img.u32At(desc + 16);
        if (name == 0 and iat == 0) break;
        const n: u32 = @intCast(img.cstr(img.base +% name).len);
        try dirs.append(arena, .{ .lo = img.base +% name, .hi = img.base +% name +% ((n + 1 + 1) & ~@as(u32, 1)), .kind = .directory, .dir = pe.dir.import });
        if (ilt == 0) continue;
        var k: u32 = 0;
        while (true) : (k += 1) {
            const e = img.u32At(img.base +% ilt +% 4 * k);
            if (e == 0) break;
            if (e & 0x8000_0000 != 0) continue;
            const len: u32 = @intCast(img.cstr(img.base +% e +% 2).len);
            try dirs.append(arena, .{ .lo = img.base +% e, .hi = img.base +% e +% ((2 + len + 1 + 1) & ~@as(u32, 1)), .kind = .directory, .dir = pe.dir.import });
        }
        try dirs.append(arena, .{ .lo = img.base +% ilt, .hi = img.base +% ilt +% 4 * (k + 1), .kind = .directory, .dir = pe.dir.import });
    }
}

/// An uncovered range: the parts in linker-made tables, the rest by its bytes.
fn gap(img: *const pe.Image, arena: std.mem.Allocator, gaps: *std.ArrayList(Gap), sec: *Section, dirs: []const Gap, lo: u32, hi: u32) !void {
    var cur = lo;
    for (dirs) |d| {
        if (d.hi <= cur or d.lo >= hi) continue;
        if (d.lo > cur) try classify(img, arena, gaps, sec, cur, d.lo);
        const start = @max(d.lo, cur);
        const end = @min(d.hi, hi);
        sec.bytes[@backingInt(Kind.directory)] += end - start;
        cur = end;
        if (gaps.items.len > 0) {
            const p = &gaps.items[gaps.items.len - 1];
            if (p.hi == start and p.kind == .directory and p.dir == d.dir) {
                p.hi = end;
                continue;
            }
        }
        try gaps.append(arena, .{ .lo = start, .hi = end, .kind = .directory, .dir = d.dir });
    }
    if (cur < hi) try classify(img, arena, gaps, sec, cur, hi);
}

fn classify(img: *const pe.Image, arena: std.mem.Allocator, gaps: *std.ArrayList(Gap), sec: *Section, lo: u32, hi: u32) !void {
    const b = try view(arena, img, lo, hi - lo);
    const kind: Kind = if (b == null or std.mem.allEqual(u8, b.?, 0)) .zero else if (isFill(b.?)) .fill else .other;
    sec.bytes[@backingInt(kind)] += hi - lo;
    if (gaps.items.len > 0) {
        const p = &gaps.items[gaps.items.len - 1];
        if (p.hi == lo and p.kind == kind) {
            p.hi = hi;
            return;
        }
    }
    try gaps.append(arena, .{ .lo = lo, .hi = hi, .kind = kind });
}

// ------------------------------------------------------------------------------------------------ tests

/// One object `a.c.obj`: f reads x (DIR32) and calls g (REL32), g pushes an unnamed literal (DIR32 to its own
/// section, placed by that field), x and the static st share .data, u is a static of a section nothing places. The
/// map lists f, g, x and the library function memcpy; the table f, g, x, st, a name of no symbol, u.
const tst = struct {
    const pt = pe.testpe;
    const map_text =
        \\ test
        \\
        \\ Timestamp is 3f7a8411 (Wed Oct 01 09:36:49 2003)
        \\
        \\ Preferred load address is 10000000
        \\
        \\ Start         Length     Name                   Class
        \\ 0001:00000000 00000030H .text                   CODE
        \\ 0002:00000000 00000200H .data                   DATA
        \\
        \\  Address         Publics by Value              Rva+Base     Lib:Object
        \\
        \\ 0001:00000000       _f                         10001000 f   a.c.obj
        \\ 0001:00000010       _g                         10001010 f   a.c.obj
        \\ 0001:00000020       _memcpy                    10001020 f   LIBC:memcpy.obj
        \\ 0002:00000180       _x                         10002180     a.c.obj
        \\
        \\ entry point at        0001:00000000
        \\
    ;
    const f_code = [_]u8{ 0xa1, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc };
    const g_code = [_]u8{ 0x68, 0, 0, 0, 0, 0xc3 };
    const table = [_]addrs.Entry{
        .{ .addr = 0x1000_1000, .name = "f", .line = 1 },
        .{ .addr = 0x1000_1010, .name = "g", .line = 2 },
        .{ .addr = 0x1000_2180, .name = "x", .line = 3 },
        .{ .addr = 0x1000_2184, .name = "st", .line = 4 },
        .{ .addr = 0x1000_2190, .name = "nothere", .line = 5 },
        .{ .addr = 0x1000_2194, .name = "u", .line = 6 },
    };

    /// Our image: f, g at 0x10001000; memcpy's 8 bytes at 0x10001020 (its extent: up to the map's contribution end
    /// 0x10001030); a stray byte at 0x10001040; x, st at
    /// 0x10002180, the literal "hi" at 0x100021a0; base relocations at f's and g's DIR32 fields.
    fn ours() [0xa00]u8 {
        var d = pt.build(&(f_code ++ g_code), &.{ 0x3001, 0x3011 });
        pt.put32(&d, 0x401, 0x1000_2180);
        pt.put32(&d, 0x406, 6);
        pt.put32(&d, 0x411, 0x1000_21a0);
        @memset(d[0x416..0x420], 0xcc);
        @memcpy(d[0x420..0x428], "\x55\x8b\xec\x5d\xc3\xcc\xcc\xcc");
        d[0x440] = 0x12;
        pt.put32(&d, 0x780, 0x1122_3344);
        pt.put32(&d, 0x784, 5);
        @memcpy(d[0x7a0..0x7a3], "hi\x00");
        return d;
    }

    fn object(buf: []u8) !coff.Obj {
        const T = coff.testobj;
        const c = coff.sym_class;
        return coff.Obj.parse(T.build(buf, &.{
            .{ .name = ".text", .chars = 0x6030_0020, .data = &(f_code ++ g_code), .relocs = &.{
                .{ .offset = 1, .symbol = 2, .typ = coff.rel.dir32 },
                .{ .offset = 6, .symbol = 1, .typ = coff.rel.rel32 },
                .{ .offset = 17, .symbol = 5, .typ = coff.rel.dir32 },
            } },
            .{ .name = ".data", .chars = 0xc030_0040, .data = "\x44\x33\x22\x11\x05\x00\x00\x00" },
            .{ .name = ".rdata", .chars = 0x4030_0040, .data = "zz\x00\x00" },
            .{ .name = ".rdata", .chars = 0x4030_0040, .data = "hi\x00\x00" },
        }, &.{
            .{ .name = "_f", .secnum = 1, .typ = 0x20, .cls = c.external }, // 0
            .{ .name = "_g", .value = 16, .secnum = 1, .typ = 0x20, .cls = c.external }, // 1
            .{ .name = "_x", .secnum = 2, .cls = c.external }, // 2
            .{ .name = "_st", .value = 4, .secnum = 2, .cls = c.static }, // 3
            .{ .name = "_u", .secnum = 3, .cls = c.static }, // 4
            .{ .name = "$SG10", .secnum = 4, .cls = c.static }, // 5
        }));
    }

    /// The comparison of our image against `original`.
    fn run(arena: std.mem.Allocator, ours_img: []const u8, original: []const u8) !Result {
        const buf = try arena.alloc(u8, 2048);
        const objects = try arena.dupe(Object, &.{.{ .name = "a.c.obj", .unit = "a", .obj = try object(buf) }});
        return compare.run(arena, std.testing.io, .{
            .original = try pe.Image.parse(original),
            .ours = try pe.Image.parse(ours_img),
            .map = try map.parse(arena, map_text),
            .table = &table,
            .objects = objects,
        });
    }

    fn states(r: Result) [table.len]State {
        var s: [table.len]State = undefined;
        for (r.items, &s) |it, *x| x.* = it.state;
        return s;
    }
};
const compare = @This();

test "items: byte, missing, unplaced; library code; unnamed data; coverage" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const ours = tst.ours();
    // the original: the same, but the literal elsewhere (0x100021b0)
    var orig = ours;
    tst.pt.put32(&orig, 0x411, 0x1000_21b0);
    @memset(orig[0x7a0..0x7a3], 0);
    @memcpy(orig[0x7b0..0x7b3], "hi\x00");
    const r = try tst.run(a.allocator(), &ours, &orig);
    try std.testing.expectEqual([_]State{ .byte, .byte, .byte, .byte, .missing, .unplaced }, tst.states(r));
    try std.testing.expect(!r.items[4].function); // missing, its address in the original's data
    try std.testing.expectEqual(@as(u32, 16), r.items[0].size);
    try std.testing.expectEqual(@as(u32, 0x1000_2184), r.items[3].ours); // st: through x's section
    try std.testing.expectEqual(@as(usize, 1), r.libs.len);
    try std.testing.expectEqual(@as(u32, 0x10), r.libs[0].size);
    try std.testing.expectEqual(@as(u32, 0), r.libs[0].diff);
    // .text: items 0x16, library 0x10, fill 0x1016..0x1020, the rest (with the stray byte) one range of other
    const text = r.sections[0];
    try std.testing.expectEqual(@as(u32, 0x16), text.bytes[@backingInt(Kind.item)]);
    try std.testing.expectEqual(@as(u32, 0x10), text.bytes[@backingInt(Kind.library)]);
    try std.testing.expectEqual(@as(u32, 10), text.bytes[@backingInt(Kind.fill)]);
    try std.testing.expectEqual(@as(u32, 0x1d0), text.bytes[@backingInt(Kind.other)]);
    try std.testing.expectEqual(Gap{ .lo = 0x1000_1016, .hi = 0x1000_1020, .kind = .fill }, r.gaps[0]);
    try std.testing.expectEqual(Gap{ .lo = 0x1000_1030, .hi = 0x1000_1200, .kind = .other }, r.gaps[1]);
    // .data: the literal at the original's address covered, the import and export tables directories
    const data = r.sections[1];
    try std.testing.expectEqual(@as(u32, 4), data.bytes[@backingInt(Kind.literal)]);
    try std.testing.expect(data.bytes[@backingInt(Kind.directory)] >= 0x3c + 0x80);
}

test "items: draft by a byte, a reference, a literal, a base relocation, the size" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const ours = tst.ours();
    const cases = [_]struct { off: usize, v: u32, len: u8, item: usize, diff: u32, first: u32 }{
        .{ .off = 0x40a, .v = 0xc2, .len = 1, .item = 0, .diff = 1, .first = 10 }, // f's ret
        .{ .off = 0x401, .v = 0x1000_2184, .len = 4, .item = 0, .diff = 1, .first = 1 }, // f reads st, not x
        .{ .off = 0x406, .v = 7, .len = 4, .item = 0, .diff = 1, .first = 6 }, // f calls g+1
        .{ .off = 0x406, .v = 0xff06, .len = 4, .item = 0, .diff = 1, .first = 6 }, // f calls g+0xff00
        .{ .off = 0x401, .v = 0x1000_2080, .len = 4, .item = 0, .diff = 1, .first = 1 }, // f reads x-0x100
        .{ .off = 0x7a1, .v = 'o', .len = 1, .item = 1, .diff = 4, .first = 1 }, // the literal says "ho"
        .{ .off = 0x784, .v = 6, .len = 1, .item = 3, .diff = 1, .first = 0 }, // st's initializer
        .{ .off = 0x420, .v = 0x56, .len = 1, .item = none, .diff = 1, .first = 0 }, // memcpy
        .{ .off = 0x80a, .v = 0, .len = 2, .item = 1, .diff = 4, .first = 1 }, // no base relocation at g's field
        .{ .off = 0x416, .v = 0x90c3, .len = 2, .item = 1, .diff = 0, .first = 6 }, // the original's g is longer
    };
    for (cases) |cs| {
        var orig = ours;
        switch (cs.len) {
            1 => orig[cs.off] = @intCast(cs.v),
            2 => std.mem.writeInt(u16, orig[cs.off..][0..2], @intCast(cs.v), .little),
            else => tst.pt.put32(&orig, cs.off, cs.v),
        }
        const r = try tst.run(a.allocator(), &ours, &orig);
        if (cs.item == none) {
            try std.testing.expectEqual(cs.diff, r.libs[0].diff);
            continue;
        }
        const it = r.items[cs.item];
        errdefer std.debug.print("case at 0x{x}: {any}\n", .{ cs.off, it });
        try std.testing.expectEqual(State.draft, it.state);
        try std.testing.expectEqual(cs.diff, it.diff);
        try std.testing.expectEqual(cs.first, it.first);
        for (r.items, 0..) |o, k| if (k != cs.item and k < 4) try std.testing.expectEqual(State.byte, o.state);
    }
}
