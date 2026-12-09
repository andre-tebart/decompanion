//! COFF objects (i386, as VC6's CL writes them), read-only over the file's bytes: the sections with their data and
//! relocations, the symbols with their auxiliary records (a section definition's length and COMDAT selection), a
//! function's extent and the mask of its relocated bytes. Nothing is copied or allocated: names are slices of the
//! file. Sections count from 1, as symbols number them.

const std = @import("std");

pub const Error = error{ NotCoff, Truncated };

/// The i386 relocation types VC6 objects use.
pub const rel = struct {
    pub const absolute = 0x00; // no-op
    pub const dir32 = 0x06; // the target's VA
    pub const dir32nb = 0x07; // the target's RVA
    pub const section = 0x0a; // the target's section index (16 bits, debug info)
    pub const secrel = 0x0b; // the offset in the target's section (debug info)
    pub const rel32 = 0x14; // the target relative to the field's end

    pub fn name(typ: u16) []const u8 {
        return switch (typ) {
            absolute => "ABSOLUTE",
            dir32 => "DIR32",
            dir32nb => "DIR32NB",
            section => "SECTION",
            secrel => "SECREL",
            rel32 => "REL32",
            else => "?",
        };
    }

    /// The bytes the relocation rewrites (0 for ABSOLUTE and unknown types).
    pub fn width(typ: u16) u8 {
        return switch (typ) {
            dir32, dir32nb, secrel, rel32 => 4,
            section => 2,
            else => 0,
        };
    }
};

pub const scn = struct {
    pub const code = 0x20;
    pub const initialized = 0x40;
    pub const uninitialized = 0x80;
    pub const lnk_info = 0x200;
    pub const lnk_remove = 0x800;
    pub const lnk_comdat = 0x1000;
    pub const nreloc_ovfl = 0x0100_0000;
};

pub const sym_class = struct {
    pub const external = 2;
    pub const static = 3;
    pub const label = 6;
    pub const function = 101; // .bf / .ef
    pub const file = 103;
};

/// COMDAT selection (a section definition's aux record).
pub const comdat = struct {
    pub const nodup = 1;
    pub const any = 2;
    pub const same_size = 3;
    pub const exact = 4;
    pub const associative = 5;
    pub const largest = 6;
};

pub const Reloc = struct {
    offset: u32, // in the section
    symbol: u32, // the symbol-table index
    typ: u16,

    pub fn width(r: Reloc) u8 {
        return rel.width(r.typ);
    }
};

pub const Section = struct {
    number: u16, // 1-based
    name: []const u8,
    chars: u32,
    size: u32,
    data: ?[]const u8, // null for uninitialized data (.bss)
    relocs: []const u8, // the raw relocation records, 10 bytes each
    nrelocs: u32,

    pub fn code(s: Section) bool {
        return s.chars & scn.code != 0;
    }
    pub fn isComdat(s: Section) bool {
        return s.chars & scn.lnk_comdat != 0;
    }
    /// Linker directives and the like (.drectve, .debug$*), which no image keeps.
    pub fn discard(s: Section) bool {
        return s.chars & (scn.lnk_info | scn.lnk_remove) != 0;
    }

    pub fn reloc(s: Section, k: usize) Reloc {
        const o = 10 * k;
        return .{ .offset = rd32(s.relocs, o), .symbol = rd32(s.relocs, o + 4), .typ = rd16(s.relocs, o + 8) };
    }

    /// The 4 bytes at a relocation's field as the object holds them (the addend), 0 without data or another width.
    pub fn addend(s: Section, r: Reloc) u32 {
        const d = s.data orelse return 0;
        if (r.width() != 4 or @as(usize, r.offset) + 4 > d.len) return 0;
        return rd32(d, r.offset);
    }

    /// Marks in `mask` (the section's bytes from `lo` on, mask.len of them) every byte a relocation rewrites.
    pub fn markRelocs(s: Section, lo: u32, mask: []u8) void {
        for (0..s.nrelocs) |k| {
            const r = s.reloc(k);
            const w = r.width();
            var b = r.offset;
            while (b < r.offset + w) : (b += 1) {
                if (b >= lo and b - lo < mask.len) mask[b - lo] = 1;
            }
        }
    }
};

pub const Symbol = struct {
    index: u32,
    name: []const u8,
    value: u32,
    secnum: i16, // > 0: a section number; 0: undefined (external) or common; -1: absolute; -2: debug
    typ: u16,
    cls: u8,
    aux: []const u8, // the auxiliary records, 18 bytes each

    pub fn defined(s: Symbol) bool {
        return s.secnum > 0;
    }
    pub fn external(s: Symbol) bool {
        return s.cls == sym_class.external;
    }
    /// A function (type 0x20: `DT_FCN`).
    pub fn function(s: Symbol) bool {
        return (s.typ >> 4) == 2;
    }
    /// A named symbol of a section's contents: external or static, not a section definition (static, value 0,
    /// with an aux record).
    pub fn named(s: Symbol) bool {
        return s.cls == sym_class.external or (s.cls == sym_class.static and !s.sectionDefinition());
    }
    pub fn sectionDefinition(s: Symbol) bool {
        return s.cls == sym_class.static and s.value == 0 and s.aux.len >= 18 and s.secnum > 0;
    }
    /// A tentative definition: external, no section, the value is its size.
    pub fn common(s: Symbol) bool {
        return s.cls == sym_class.external and s.secnum == 0 and s.value > 0;
    }
};

/// A section definition's aux record.
pub const SectionAux = struct {
    length: u32,
    nrelocs: u16,
    nlines: u16,
    checksum: u32,
    number: u16, // the associated section of an associative COMDAT
    selection: u8,
};

/// A function's bytes in its section: [start, end), the instructions [start, code_end) (a switch's jump table
/// after the code ends them earlier).
pub const Extent = struct { start: u32, end: u32, code_end: u32 };

pub const Obj = struct {
    data: []const u8,
    nsections: u16,
    table: u32, // the file offset of the section table
    symptr: u32,
    nsym: u32,
    strtab: []const u8,

    pub fn parse(data: []const u8) Error!Obj {
        if (data.len < 20) return error.NotCoff;
        if (rd16(data, 0) != 0x14c) return error.NotCoff;
        const nsections = rd16(data, 2);
        const symptr = rd32(data, 8);
        const nsym = rd32(data, 12);
        const table = 20 + @as(u32, rd16(data, 16));
        if (@as(usize, table) + 40 * @as(usize, nsections) > data.len) return error.Truncated;
        const strtab_at = @as(usize, symptr) + 18 * @as(usize, nsym);
        if (strtab_at > data.len) return error.Truncated;
        var strtab: []const u8 = data[strtab_at..];
        if (strtab.len >= 4) strtab = strtab[0..@min(strtab.len, rd32(strtab, 0))];
        return .{ .data = data, .nsections = nsections, .table = table, .symptr = symptr, .nsym = nsym, .strtab = strtab };
    }

    /// Section `number` (1-based).
    pub fn section(self: *const Obj, number: usize) Section {
        const h = self.table + 40 * (number - 1);
        const d = self.data;
        const raw = d[h..][0..8];
        var name: []const u8 = raw[0 .. std.mem.indexOfScalar(u8, raw, 0) orelse 8];
        if (name.len > 1 and name[0] == '/') {
            if (std.fmt.parseInt(u32, name[1..], 10)) |off| name = self.str(off) else |_| {}
        }
        const chars = rd32(d, h + 36);
        const size = rd32(d, h + 16);
        const rawptr = rd32(d, h + 20);
        const relptr = rd32(d, h + 24);
        var nrel: u32 = rd16(d, h + 32);
        var relstart: usize = @min(relptr, d.len);
        if (chars & scn.nreloc_ovfl != 0 and nrel == 0xffff and relstart + 10 <= d.len) {
            nrel = rd32(d, relstart) -| 1; // the first record holds the count, itself included
            relstart += 10;
        }
        const relend = @min(relstart + 10 * @as(usize, nrel), d.len);
        const data: ?[]const u8 = if (chars & scn.uninitialized != 0) null else d[@min(rawptr, d.len)..@min(@as(usize, rawptr) + size, d.len)];
        return .{
            .number = @intCast(number),
            .name = name,
            .chars = chars,
            .size = size,
            .data = data,
            .relocs = d[relstart..relend],
            .nrelocs = @intCast((relend - relstart) / 10),
        };
    }

    /// The symbol at a symbol-table index (an aux record's index reads as a symbol too: index through `symbols`).
    pub fn symbol(self: *const Obj, index: u32) Symbol {
        const o = self.symptr + 18 * index;
        const d = self.data;
        const raw = d[o..][0..8];
        const name = if (rd32(raw, 0) == 0) self.str(rd32(raw, 4)) else raw[0 .. std.mem.indexOfScalar(u8, raw, 0) orelse 8];
        const naux = @min(d[o + 17], self.nsym - index - 1);
        return .{
            .index = index,
            .name = name,
            .value = rd32(d, o + 8),
            .secnum = @bitCast(rd16(d, o + 12)),
            .typ = rd16(d, o + 14),
            .cls = d[o + 16],
            .aux = d[o + 18 ..][0 .. 18 * @as(usize, naux)],
        };
    }

    /// Every symbol in table order, the aux records skipped.
    pub fn symbols(self: *const Obj) SymbolIterator {
        return .{ .obj = self };
    }

    pub fn sectionAux(s: Symbol) ?SectionAux {
        if (!s.sectionDefinition()) return null;
        const a = s.aux;
        return .{
            .length = rd32(a, 0),
            .nrelocs = rd16(a, 4),
            .nlines = rd16(a, 6),
            .checksum = rd32(a, 8),
            .number = rd16(a, 12),
            .selection = a[14],
        };
    }

    /// A string of the string table at `off`, "" past its end.
    pub fn str(self: *const Obj, off: u32) []const u8 {
        if (off >= self.strtab.len) return "";
        const s = self.strtab[off..];
        return s[0 .. std.mem.indexOfScalar(u8, s, 0) orelse s.len];
    }

    /// The first defined external symbol of this name, null without one.
    pub fn find(self: *const Obj, name: []const u8) ?Symbol {
        var it = self.symbols();
        while (it.next()) |s| if (s.defined() and std.mem.eql(u8, s.name, name)) return s;
        return null;
    }

    /// A defined symbol's extent: from its value to the next named symbol of its section that is no label inside
    /// a function (`inner`; else the section's end); the first such label ends the instructions (VC6 puts a switch's
    /// jump table after the function's code, labelled `$L...`; MASM code a jump table under a data label).
    pub fn extent(self: *const Obj, sym: Symbol) Extent {
        const sec = self.section(@intCast(sym.secnum));
        var e: Extent = .{ .start = sym.value, .end = sec.size, .code_end = sec.size };
        var it = self.symbols();
        while (it.next()) |s| {
            if (s.secnum != sym.secnum or !s.named() or s.value <= sym.value or inner(s, sec)) continue;
            e.end = @min(e.end, s.value);
        }
        e.code_end = e.end;
        it = self.symbols();
        while (it.next()) |s| {
            if (s.secnum != sym.secnum or !s.named() or s.value <= sym.value or s.value >= e.end) continue;
            if (inner(s, sec)) e.code_end = @min(e.code_end, s.value);
        }
        return e;
    }

    /// A label inside a function of section `sec`: a `$` label (`$L12`, `$SG34`), or a symbol of no function type
    /// in a code section (MASM's data labels, `LeadUpVec`).
    pub fn inner(s: Symbol, sec: Section) bool {
        return (s.name.len > 0 and s.name[0] == '$') or (sec.code() and !s.function());
    }
};

/// The named symbols of an object by section and value: `Obj.extent`'s answers (and a datum's end) without a walk
/// over every symbol per question.
pub const Marks = struct {
    list: []const Mark,

    pub const Mark = struct { sec: u16, value: u32, inner: bool };

    pub fn init(arena: std.mem.Allocator, obj: *const Obj) !Marks {
        var l: std.ArrayList(Mark) = .empty;
        var it = obj.symbols();
        while (it.next()) |s| if (s.secnum > 0 and s.named())
            try l.append(arena, .{ .sec = @intCast(s.secnum), .value = s.value, .inner = Obj.inner(s, obj.section(@intCast(s.secnum))) });
        std.mem.sort(Mark, l.items, {}, struct {
            fn lt(_: void, a: Mark, b: Mark) bool {
                return a.sec < b.sec or (a.sec == b.sec and a.value < b.value);
            }
        }.lt);
        return .{ .list = l.items };
    }

    /// The index of the first mark after (sec, value).
    fn after(m: Marks, sec: u16, value: u32) usize {
        var lo: usize = 0;
        var hi: usize = m.list.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            const x = m.list[mid];
            if (x.sec < sec or (x.sec == sec and x.value <= value)) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// `Obj.extent` of a symbol at `value` in section `sec` of `size` bytes.
    pub fn extent(m: Marks, sec: u16, size: u32, value: u32) Extent {
        var e: Extent = .{ .start = value, .end = size, .code_end = size };
        for (m.list[m.after(sec, value)..]) |x| {
            if (x.sec != sec) break;
            if (!x.inner) {
                e.end = x.value;
                break;
            }
            e.code_end = @min(e.code_end, x.value);
        }
        e.code_end = @min(e.code_end, e.end);
        return e;
    }

    /// The last named symbol of a section before `value` (its value), else the section's start.
    pub fn before(m: Marks, sec: u16, value: u32) u32 {
        const k = m.after(sec, value -| 1);
        return if (k > 0 and m.list[k - 1].sec == sec and m.list[k - 1].value < value) m.list[k - 1].value else 0;
    }

    /// A datum's end: the next named symbol of its section (a `$SG` string's too), else the section's end.
    pub fn dataEnd(m: Marks, sec: u16, size: u32, value: u32) u32 {
        const k = m.after(sec, value);
        return if (k < m.list.len and m.list[k].sec == sec) m.list[k].value else size;
    }
};

pub const SymbolIterator = struct {
    obj: *const Obj,
    i: u32 = 0,

    pub fn next(it: *SymbolIterator) ?Symbol {
        if (it.i >= it.obj.nsym) return null;
        const s = it.obj.symbol(it.i);
        it.i += 1 + @as(u32, @intCast(s.aux.len / 18));
        return s;
    }
};

/// `_f` (cdecl) and `_f@12` (stdcall) -> f, `@f@8` (fastcall) -> f; a C++ name (`?f@@YAXXZ`) stays.
pub fn undecorate(name: []const u8) []const u8 {
    if (name.len == 0 or name[0] == '?') return name;
    const s = if (name[0] == '_' or name[0] == '@') name[1..] else name;
    if (std.mem.lastIndexOfScalar(u8, s, '@')) |at| {
        if (at > 0 and at + 1 < s.len) {
            for (s[at + 1 ..]) |c| if (!std.ascii.isDigit(c)) return s;
            return s[0..at];
        }
    }
    return s;
}

fn rd16(d: []const u8, o: usize) u16 {
    return std.mem.readInt(u16, d[o..][0..2], .little);
}

fn rd32(d: []const u8, o: usize) u32 {
    return std.mem.readInt(u32, d[o..][0..4], .little);
}

// ------------------------------------------------------------------------------------------------ tests

/// Builds a COFF object for tests: one section per entry of `sections`, then the symbols (with the given aux
/// records), then the string table.
pub const testobj = struct {
    pub const Sec = struct { name: []const u8, chars: u32, data: []const u8, relocs: []const Reloc = &.{} };
    pub const Sym = struct { name: []const u8, value: u32 = 0, secnum: i16, typ: u16 = 0, cls: u8, aux: []const u8 = &.{} };

    pub fn build(buf: []u8, sections: []const Sec, syms: []const Sym) []const u8 {
        @memset(buf, 0);
        var strtab: [256]u8 = undefined;
        var strlen: u32 = 4;
        put16(buf, 0, 0x14c);
        put16(buf, 2, @intCast(sections.len));
        var at: u32 = 20 + 40 * @as(u32, @intCast(sections.len));
        for (sections, 0..) |s, k| {
            const h = 20 + 40 * k;
            if (s.name.len > 8) {
                const n = std.fmt.bufPrint(buf[h..][0..8], "/{d}", .{strlen}) catch unreachable;
                _ = n;
                @memcpy(strtab[strlen..][0..s.name.len], s.name);
                strtab[strlen + s.name.len] = 0;
                strlen += @intCast(s.name.len + 1);
            } else @memcpy(buf[h..][0..s.name.len], s.name);
            put32(buf, h + 16, @intCast(s.data.len));
            put32(buf, h + 36, s.chars);
            if (s.chars & scn.uninitialized == 0) {
                put32(buf, h + 20, at);
                @memcpy(buf[at..][0..s.data.len], s.data);
                at += @intCast(s.data.len);
            }
            if (s.relocs.len > 0) {
                put32(buf, h + 24, at);
                put16(buf, h + 32, @intCast(s.relocs.len));
                for (s.relocs) |r| {
                    put32(buf, at, r.offset);
                    put32(buf, at + 4, r.symbol);
                    put16(buf, at + 8, r.typ);
                    at += 10;
                }
            }
        }
        put32(buf, 8, at);
        var nsym: u32 = 0;
        for (syms) |s| {
            const o = at + 18 * nsym;
            if (s.name.len > 8) {
                put32(buf, o + 4, strlen);
                @memcpy(strtab[strlen..][0..s.name.len], s.name);
                strtab[strlen + s.name.len] = 0;
                strlen += @intCast(s.name.len + 1);
            } else @memcpy(buf[o..][0..s.name.len], s.name);
            put32(buf, o + 8, s.value);
            put16(buf, o + 12, @bitCast(s.secnum));
            put16(buf, o + 14, s.typ);
            buf[o + 16] = s.cls;
            buf[o + 17] = @intCast(s.aux.len / 18);
            @memcpy(buf[o + 18 ..][0..s.aux.len], s.aux);
            nsym += 1 + @as(u32, @intCast(s.aux.len / 18));
        }
        put32(buf, 12, nsym);
        const st = at + 18 * nsym;
        put32(&strtab, 0, strlen);
        @memcpy(buf[st..][0..strlen], strtab[0..strlen]);
        return buf[0 .. st + strlen];
    }

    /// A section definition's aux record.
    pub fn secAux(length: u32, nrelocs: u16, number: u16, selection: u8) [18]u8 {
        var a = std.mem.zeroes([18]u8);
        put32(&a, 0, length);
        put16(&a, 4, nrelocs);
        put16(&a, 12, number);
        a[14] = selection;
        return a;
    }

    fn put16(d: []u8, o: usize, v: u16) void {
        std.mem.writeInt(u16, d[o..][0..2], v, .little);
    }
    fn put32(d: []u8, o: usize, v: u32) void {
        std.mem.writeInt(u32, d[o..][0..4], v, .little);
    }
};

const t = std.testing;

test "sections, symbols, aux records, relocations" {
    // .text: f calls g (REL32) and reads _x (DIR32); a jump table labelled $L12 after f's code; g after it.
    const code = [_]u8{ 0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0xc3, 0x90, 0x11, 0x11, 0x11, 0x11, 0xc3 };
    const aux_text = testobj.secAux(code.len, 2, 0, 0);
    const aux_comdat = testobj.secAux(4, 0, 0, comdat.any);
    var buf: [1024]u8 = undefined;
    const bytes = testobj.build(&buf, &.{
        .{ .name = ".text", .chars = 0x6030_0020, .data = &code, .relocs = &.{
            .{ .offset = 1, .symbol = 6, .typ = rel.rel32 },
            .{ .offset = 6, .symbol = 7, .typ = rel.dir32 },
        } },
        .{ .name = ".rdata$a_long_name", .chars = 0x4030_1040, .data = "abc\x00" },
        .{ .name = ".bss", .chars = 0xc030_0080, .data = &std.mem.zeroes([8]u8) },
    }, &.{
        .{ .name = ".text", .secnum = 1, .cls = sym_class.static, .aux = &aux_text }, // 0, 1
        .{ .name = ".rdata$a_long_name", .secnum = 2, .cls = sym_class.static, .aux = &aux_comdat }, // 2, 3
        .{ .name = "_f", .secnum = 1, .typ = 0x20, .cls = sym_class.external }, // 4
        .{ .name = "$L12", .value = 12, .secnum = 1, .cls = sym_class.static }, // 5
        .{ .name = "_g@4", .value = 16, .secnum = 1, .typ = 0x20, .cls = sym_class.external }, // 6
        .{ .name = "_x", .secnum = 0, .cls = sym_class.external }, // 7
        .{ .name = "_common_thing", .value = 8, .secnum = 0, .cls = sym_class.external }, // 8
    });
    const obj = try Obj.parse(bytes);
    try t.expectEqual(@as(u16, 3), obj.nsections);
    const text = obj.section(1);
    try t.expectEqualStrings(".text", text.name);
    try t.expect(text.code());
    try t.expectEqualSlices(u8, &code, text.data.?);
    try t.expectEqualStrings(".rdata$a_long_name", obj.section(2).name);
    try t.expect(obj.section(2).isComdat());
    try t.expect(obj.section(3).data == null);
    try t.expectEqual(@as(u32, 8), obj.section(3).size);

    try t.expectEqual(@as(u32, 2), text.nrelocs);
    const r = text.reloc(1);
    try t.expectEqual(Reloc{ .offset = 6, .symbol = 7, .typ = rel.dir32 }, r);
    try t.expectEqualStrings("_x", obj.symbol(r.symbol).name);
    try t.expectEqualStrings("_g@4", obj.symbol(text.reloc(0).symbol).name);
    try t.expectEqual(@as(u32, 0), text.addend(r));

    var mask = std.mem.zeroes([11]u8);
    text.markRelocs(0, &mask);
    try t.expectEqualSlices(u8, &.{ 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 0 }, &mask);

    var it = obj.symbols();
    var n: usize = 0;
    while (it.next()) |_| n += 1;
    try t.expectEqual(@as(usize, 7), n);

    const sd = obj.symbol(2);
    try t.expect(sd.sectionDefinition());
    try t.expect(!sd.named());
    const aux = Obj.sectionAux(sd).?;
    try t.expectEqual(@as(u8, comdat.any), aux.selection);
    try t.expectEqual(@as(u32, 4), aux.length);
    try t.expect(obj.symbol(8).common());

    const f = obj.find("_f").?;
    try t.expect(f.function());
    try t.expectEqual(Extent{ .start = 0, .end = 16, .code_end = 12 }, obj.extent(f));
    try t.expectEqual(Extent{ .start = 16, .end = 17, .code_end = 17 }, obj.extent(obj.find("_g@4").?));
    try t.expect(obj.find("_x") == null);

    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const m = try Marks.init(a.allocator(), &obj);
    try t.expectEqual(obj.extent(f), m.extent(1, text.size, 0));
    try t.expectEqual(obj.extent(obj.find("_g@4").?), m.extent(1, text.size, 16));
    try t.expectEqual(@as(u32, 12), m.dataEnd(1, text.size, 0)); // a `$` label ends a datum
    try t.expectEqual(@as(u32, 4), m.dataEnd(2, 4, 0));
}

test "undecorate" {
    try t.expectEqualStrings("f", undecorate("_f"));
    try t.expectEqualStrings("f", undecorate("_f@12"));
    try t.expectEqualStrings("f", undecorate("@f@8"));
    try t.expectEqualStrings("?f@@YAXXZ", undecorate("?f@@YAXXZ"));
    try t.expectEqualStrings("a@b", undecorate("_a@b"));
}
