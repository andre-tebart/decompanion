//! Opt-in cross-check of the readers against the Rust dcp on a real project, read-only. Skipped unless both
//! DCP_XCHECK_ROOT (a decompanion project whose build has run: its targets' images and our objects) and
//! DCP_XCHECK_DCP (the Rust dcp binary) are set. Per target it compares:
//! - the section table with `dcp why <section>`;
//! - every instruction's text from the start of .text up to the first bytes that do not decode with `dcp disasm`,
//!   and the import names `dcp disasm` puts on IAT slots (`[0x5eb054 <Sleep>]`) with ours;
//! - every base-relocation site in that range against the decoded instructions: each one is the start of a
//!   displacement or immediate field;
//! - the first few of our compiled functions (`dcp disasm --ours`) decoded from our object: text and relocations.
//! And the project's mapping inputs (dcp's own files in the system temp, nothing written to the project):
//! - the /MAP: each symbol of our objects at its section's address in the image;
//! - the address table (addrs/<target>.txt): each entry a symbol of the map at the table's address (the project's
//!   images are the originals'), a static datum (no symbol of a VC6 map) placed there by its object; its functions
//!   those of `dcp functions --json`, its data the Rust dcp's store's `src:` definitions (read with Python's
//!   sqlite3), the store's other names of the sources counted (views);
//! - a replay of a unit's compile, unchanged and with its text pinned: the build's object.
//! And the comparison (compare.zig): the project's images are the originals', so every item of the table is `byte`
//! (an item `unplaced` is printed: no placed code refers to it), no library code differs, the image equal; the
//! uncovered ranges are printed with their class.

const std = @import("std");
const pe = @import("pe.zig");
const coff = @import("coff.zig");
const dis = @import("dis.zig");
const config = @import("config.zig");
const client = @import("client.zig");
const map = @import("map.zig");
const compare = @import("compare.zig");
const main = @import("main.zig");
const addrs = @import("addrs.zig");
const ninja = @import("ninja.zig");
const diff = @import("diff.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;

const Env = struct { root: []u8, dcp: []u8 };

fn env() ?Env {
    const root = std.testing.environ.getAlloc(gpa, "DCP_XCHECK_ROOT") catch return null;
    const dcp = std.testing.environ.getAlloc(gpa, "DCP_XCHECK_DCP") catch {
        gpa.free(root);
        return null;
    };
    return .{ .root = root, .dcp = dcp };
}

/// The Rust dcp's stdout for `args` (with --root and --no-daemon).
fn rust(e: Env, args: []const []const u8) ![]u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.appendSlice(gpa, &.{ e.dcp, "--root", e.root, "--no-daemon" });
    try argv.appendSlice(gpa, args);
    const r = try std.process.run(gpa, io, .{ .argv = argv.items });
    gpa.free(r.stderr);
    return r.stdout;
}

/// `key=value` of a `dcp` output line: the value up to the next space, or a quoted one (`path='C:/a b'`) up to its
/// closing quote.
fn field(line: []const u8, key: []const u8) ?[]const u8 {
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, line, from, key)) |k| {
        from = k + 1;
        const v = k + key.len;
        if ((k > 0 and line[k - 1] != ' ') or v >= line.len or line[v] != '=') continue;
        if (v + 1 < line.len and line[v + 1] == '\'') {
            const end = std.mem.indexOfScalarPos(u8, line, v + 2, '\'') orelse line.len;
            return line[v + 2 .. end];
        }
        return line[v + 1 .. std.mem.indexOfScalarPos(u8, line, v, ' ') orelse line.len];
    }
    return null;
}

fn hex(s: []const u8) !u32 {
    return std.fmt.parseInt(u32, if (std.mem.startsWith(u8, s, "0x")) s[2..] else s, 16);
}

/// A number as `dcp why` prints it: `0x..` hex, else decimal (`vsize=1288`).
fn num(s: []const u8) !u32 {
    return if (std.mem.startsWith(u8, s, "0x")) hex(s) else std.fmt.parseInt(u32, s, 10);
}

/// An instruction line of `dcp disasm` (`   0x00401000  [bytes  ]text[   ; note]`): the address and the text
/// without the `<name>` annotations and the trailing note.
fn insnLine(line: []const u8, with_bytes: bool, out: []u8) ?struct { addr: u32, text: []const u8 } {
    if (!std.mem.startsWith(u8, line, "   0x") or line.len < 15) return null;
    const addr = hex(line[3..13]) catch return null;
    var rest = std.mem.trimStart(u8, line[13..], " ");
    if (rest.len > 0 and rest[0] == '(') return null; // `(N bytes do not decode)`
    if (with_bytes) rest = std.mem.trimStart(u8, rest[(std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len)..], " ");
    if (std.mem.indexOf(u8, rest, "   ;")) |k| rest = rest[0..k];
    var n: usize = 0;
    var i: usize = 0;
    while (i < rest.len) : (i += 1) {
        if (rest[i] == ' ' and i + 1 < rest.len and rest[i + 1] == '<') {
            // `<name>`, or a string `<"..">` (which may hold `>`)
            const quoted = i + 2 < rest.len and rest[i + 2] == '"';
            i = if (quoted)
                (if (std.mem.indexOfPos(u8, rest, i + 3, "\">")) |q| q + 1 else rest.len)
            else
                std.mem.indexOfScalarPos(u8, rest, i, '>') orelse rest.len;
            continue;
        }
        out[n] = rest[i];
        n += 1;
    }
    return .{ .addr = addr, .text = std.mem.trimEnd(u8, out[0..n], " ") };
}

/// Where our text deliberately differs from iced's: a redundant `ds:` prefix shown (`3e 00 10` is not `00 10`),
/// `pushad` / `popad` (MASM's 32-bit names; iced writes `pusha` / `popa`).
fn deliberate(mine: []const u8, rust_text: []const u8) bool {
    var buf: [128]u8 = undefined;
    if (std.mem.indexOf(u8, mine, "ds:[")) |p| {
        const without = std.fmt.bufPrint(&buf, "{s}{s}", .{ mine[0..p], mine[p + 3 ..] }) catch return false;
        return std.mem.eql(u8, without, rust_text);
    }
    return (std.mem.eql(u8, mine, "pushad") and std.mem.eql(u8, rust_text, "pusha")) or
        (std.mem.eql(u8, mine, "popad") and std.mem.eql(u8, rust_text, "popa"));
}

const Stats = struct { insns: usize = 0, mismatches: usize = 0, iat_refs: usize = 0, relocs: usize = 0, table_relocs: usize = 0, functions: usize = 0 };

test "cross-check against the Rust dcp" {
    const e = env() orelse return error.SkipZigTest;
    defer gpa.free(e.root);
    defer gpa.free(e.dcp);
    const targets = try rust(e, &.{ "target", "list" });
    defer gpa.free(targets);
    var lines = std.mem.tokenizeScalar(u8, targets, '\n');
    var checked: usize = 0;
    while (lines.next()) |line| {
        const name = field(line, "target") orelse continue;
        if (std.mem.startsWith(u8, line, "targets=")) continue;
        const path = field(line, "path") orelse continue;
        const data = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited);
        defer gpa.free(data);
        const st = try checkTarget(e, name, try pe.Image.parse(data));
        std.debug.print("xcheck {s}: {d} instructions, {d} IAT references, {d} base relocations at fields (+{d} in jump tables), {d} functions of ours\n", .{ name, st.insns, st.iat_refs, st.relocs, st.table_relocs, st.functions });
        checked += 1;
    }
    try std.testing.expect(checked > 0);
}

fn checkTarget(e: Env, name: []const u8, img: pe.Image) !Stats {
    var st: Stats = .{};
    // the section table
    for (0..img.nsections) |k| {
        const s = img.section(k);
        var a: [16]u8 = undefined;
        const out = try rust(e, &.{ "--target", name, "why", try std.fmt.bufPrint(&a, "0x{x}", .{s.va}) });
        defer gpa.free(out);
        const line = out[(std.mem.indexOf(u8, out, "  section ") orelse return error.NoSectionLine)..];
        try std.testing.expectEqualStrings(s.name, field(line, "name").?);
        try std.testing.expectEqual(s.chars, try num(field(line, "chars").?));
        try std.testing.expectEqual(s.vsize, try num(field(line, "vsize").?));
        try std.testing.expectEqual(s.raw_size, try num(field(line, "rsize").?));
        try std.testing.expectEqual(s.raw_off, try num(field(line, "raw_lo").?));
    }

    // the instructions of .text up to the first bytes that do not decode
    const text = img.sectionNamed(".text").?;
    var a: [16]u8 = undefined;
    var b: [16]u8 = undefined;
    const out = try rust(e, &.{ "--target", name, "disasm", try std.fmt.bufPrint(&a, "0x{x}", .{text.va}), try std.fmt.bufPrint(&b, "0x{x}", .{text.vsize}), "--no-bytes" });
    defer gpa.free(out);
    var ours: std.AutoHashMapUnmanaged(u32, dis.Insn) = .empty;
    defer ours.deinit(gpa);
    const code = img.fileBytes(text.va).?;
    var off: usize = 0;
    while (off < text.vsize) {
        const i = dis.decode(code[off..], text.va + @as(u32, @intCast(off))) orelse break;
        try ours.put(gpa, i.addr, i);
        off += i.len;
    }
    const decoded_end = text.va + @as(u32, @intCast(off));
    var buf: [256]u8 = undefined;
    var tb: [96]u8 = undefined;
    var it = std.mem.tokenizeScalar(u8, out, '\n');
    while (it.next()) |line| {
        const l = insnLine(line, false, &buf) orelse continue;
        const i = ours.get(l.addr) orelse {
            std.debug.print("{s}: 0x{x}: the Rust dcp decodes `{s}`, we have no instruction there\n", .{ name, l.addr, l.text });
            return error.TestUnexpectedResult;
        };
        const mine = i.text(&tb);
        if (!std.mem.eql(u8, mine, l.text) and !deliberate(mine, l.text)) {
            if (st.mismatches < 40) std.debug.print("{s}: 0x{x}: Rust `{s}`, ours `{s}`\n", .{ name, l.addr, l.text, mine });
            st.mismatches += 1;
        }
        st.insns += 1;
        // `[0x5eb054 <Sleep>]`: an IAT slot the Rust dcp names
        if (std.mem.indexOf(u8, line, "[0x")) |p| if (std.mem.indexOfScalarPos(u8, line, p, ' ')) |sp| {
            if (sp + 1 < line.len and line[sp + 1] == '<') {
                const slot = try hex(line[p + 1 .. sp]);
                const label = line[sp + 2 .. std.mem.indexOfScalarPos(u8, line, sp, '>').?];
                var imps = img.imports();
                while (imps.next()) |imp| if (imp.slot == slot) {
                    if (imp.name) |n| try std.testing.expectEqualStrings(label, n);
                    st.iat_refs += 1;
                };
            }
        };
    }
    try std.testing.expect(st.insns > 1000);
    if (st.mismatches > 0) {
        std.debug.print("{s}: {d} of {d} instructions differ\n", .{ name, st.mismatches, st.insns });
        return error.TestUnexpectedResult;
    }

    // every base-relocation site in the decoded range starts a field of its instruction, except in a jump table
    // (data in .text the linear decode reads as instructions: a run of sites 4 bytes apart)
    var sites: std.ArrayList(u32) = .empty;
    defer sites.deinit(gpa);
    var rels = img.relocations();
    while (rels.next()) |r| {
        try std.testing.expect(img.sectionOf(r.va) != null);
        try std.testing.expectEqual(@as(u4, 3), r.typ); // HIGHLOW
        if (sites.items.len > 0) try std.testing.expect(r.va > sites.items[sites.items.len - 1]); // sorted
        try sites.append(gpa, r.va);
    }
    for (sites.items, 0..) |va, k| {
        if (va < text.va or va >= decoded_end) continue;
        const table = (k > 0 and sites.items[k - 1] == va - 4) or (k + 1 < sites.items.len and sites.items[k + 1] == va + 4);
        var at = va;
        const i = while (at > text.va and va - at < 15) : (at -= 1) {
            if (ours.get(at)) |i| if (at + i.len > va) break i;
        } else return error.NoInstructionAtRelocation;
        if (i.fieldAt(@intCast(va - i.addr)) != null) {
            st.relocs += 1;
        } else if (table) {
            st.table_relocs += 1;
        } else {
            std.debug.print("{s}: base relocation 0x{x} is no field of the instruction at 0x{x}\n", .{ name, va, i.addr });
            return error.TestUnexpectedResult;
        }
    }

    // our compiled functions: the first few the Rust dcp heads as `source`
    var heads = std.mem.tokenizeScalar(u8, out, '\n');
    while (heads.next()) |line| {
        if (st.functions == 6) break;
        if (!std.mem.startsWith(u8, line, "-- 0x") or std.mem.indexOf(u8, line, "source") == null) continue;
        var toks = std.mem.tokenizeScalar(u8, line, ' ');
        _ = toks.next();
        _ = toks.next();
        const fname = toks.next().?;
        if (try checkOurs(e, name, fname)) st.functions += 1;
    }
    try std.testing.expect(st.functions > 0);
    return st;
}

/// `dcp disasm --ours NAME` against the function decoded from its unit's object; false when the Rust dcp has no
/// object for it.
fn checkOurs(e: Env, target: []const u8, fname: []const u8) !bool {
    const out = try rust(e, &.{ "--target", target, "disasm", "--ours", fname });
    defer gpa.free(out);
    const head = out[0 .. std.mem.indexOfScalar(u8, out, '\n') orelse out.len];
    const unit = field(head, "unit") orelse return false;
    const at = try hex(field(head, "at").?);
    const size = try std.fmt.parseInt(u32, field(head, "size").?, 10);
    const nrel = try std.fmt.parseInt(u32, field(head, "relocations").?, 10);

    // the unit's object: <root>/build-cmake/CMakeFiles/<target>.dir/**/<unit>.c.obj
    var path_buf: [512]u8 = undefined;
    const dir_path = try std.fmt.bufPrint(&path_buf, "{s}/build-cmake/CMakeFiles/{s}.dir", .{ e.root, target });
    var dir = try std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(gpa);
    defer walker.deinit(io);
    var want: [128]u8 = undefined;
    const file = try std.fmt.bufPrint(&want, "{s}.c.obj", .{unit});
    const data = while (try walker.next(io)) |entry| {
        if (entry.kind == .file and std.mem.eql(u8, entry.basename, file))
            break try entry.dir.readFileAlloc(io, entry.basename, gpa, .unlimited);
    } else return false;
    defer gpa.free(data);
    const obj = try coff.Obj.parse(data);
    var syms = obj.symbols();
    const sym = while (syms.next()) |s| {
        if (s.defined() and s.function() and std.mem.eql(u8, coff.undecorate(s.name), fname)) break s;
    } else return error.NoSuchFunction;
    const ext = obj.extent(sym);
    const sec = obj.section(@intCast(sym.secnum));
    try std.testing.expectEqual(size, ext.code_end - ext.start);
    var n: u32 = 0;
    for (0..sec.nrelocs) |k| {
        const r = sec.reloc(k);
        if (r.offset >= ext.start and r.offset < ext.code_end) n += 1;
    }
    try std.testing.expectEqual(nrel, n);

    const code = sec.data.?[ext.start..ext.code_end];
    var off: usize = 0;
    var buf: [256]u8 = undefined;
    var tb: [96]u8 = undefined;
    var it = std.mem.tokenizeScalar(u8, out, '\n');
    while (it.next()) |line| {
        const l = insnLine(line, true, &buf) orelse continue;
        const i = dis.decode(code[off..], at + @as(u32, @intCast(off))) orelse return error.DoesNotDecode;
        try std.testing.expectEqual(l.addr, i.addr);
        const mine = i.text(&tb);
        // a DIR32 field the Rust dcp shows by its symbol's name (`[vfs_Root]`): the mnemonic and the name agree,
        // and the relocation's offset is a field of the instruction
        const site: u32 = ext.start + @as(u32, @intCast(off));
        const dir32 = for (0..sec.nrelocs) |k| {
            const r = sec.reloc(k);
            if (r.typ == coff.rel.dir32 and r.offset >= site and r.offset < site + i.len) break r;
        } else null;
        const same = std.mem.eql(u8, mine, l.text) or if (dir32) |r| blk: {
            try std.testing.expect(i.fieldAt(@intCast(r.offset - site)) != null);
            const sname = obj.symbol(r.symbol).name;
            const m = i.mnemonic();
            break :blk std.mem.startsWith(u8, l.text, m) and (std.mem.indexOf(u8, l.text, sname) != null or
                std.mem.indexOf(u8, l.text, coff.undecorate(sname)) != null or std.mem.indexOf(u8, l.text, "0x") != null);
        } else false;
        if (!same) {
            std.debug.print("{s} {s}: 0x{x}: Rust `{s}`, ours `{s}`\n", .{ target, fname, l.addr, l.text, mine });
            return error.TestUnexpectedResult;
        }
        off += i.len;
    }
    try std.testing.expectEqual(code.len, off);
    return true;
}

test "cross-check the mapping inputs against the Rust dcp" {
    const e = env() orelse return error.SkipZigTest;
    defer gpa.free(e.root);
    defer gpa.free(e.dcp);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var msg: []const u8 = "";
    const p = try config.load(arena, io, e.root, &msg);
    const tmp = std.testing.environ.getAlloc(arena, "TEMP") catch "C:/Windows/Temp";
    const work = try std.fmt.allocPrint(arena, "{s}/dcp-xcheck", .{tmp});
    var timing: client.Timing = .{};
    const targets = try client.model(arena, io, p, work, &timing, &msg);
    for (p.targets, targets) |pt, t| {
        const es = addrs.load(arena, io, p.root, pt.name, &msg) catch |x| {
            std.debug.print("{s}\n", .{msg});
            return x;
        };
        try std.testing.expect(es.len > 0);

        // the map against the image
        const img = try pe.Image.parse(try std.Io.Dir.cwd().readFileAlloc(io, t.image, arena, .unlimited));
        const map_path = try client.mapFile(arena, io, pt.name, t, work, &msg);
        const m = try map.parse(arena, try std.Io.Dir.cwd().readFileAlloc(io, map_path, arena, .unlimited));
        try std.testing.expectEqual(img.base, m.base);
        try std.testing.expectEqual(img.entry, img.section(m.entry.?.section - 1).va + m.entry.?.offset);
        var ours: usize = 0;
        for (m.symbols) |sym| if (sym.ours() and sym.section > 0) {
            try std.testing.expectEqual(img.section(sym.section - 1).va + sym.offset, sym.va);
            ours += 1;
        };

        // every entry a symbol of ours at its address (the images are the originals'), or a static datum (VC6
        // maps list none) its object places there; the entries by kind as `addr name`
        const names = try map.Names.init(arena, m);
        const objs = try arena.alloc(?coff.Obj, t.units.len);
        for (t.units, objs) |u, *o| o.* = if (std.Io.Dir.cwd().readFileAlloc(io, u.object, arena, .unlimited)) |d| try coff.Obj.parse(d) else |_| null;
        var funcs: std.StringHashMapUnmanaged(void) = .empty;
        var data: std.StringHashMapUnmanaged(void) = .empty;
        var statics: usize = 0;
        var unplaced: usize = 0;
        var unlinked: usize = 0;
        var library: usize = 0;
        var libfuncs: std.StringHashMapUnmanaged(void) = .empty;
        var commons: std.StringHashMapUnmanaged(void) = .empty; // a library's among them: no store definition
        for (es) |x| {
            const key = try std.fmt.allocPrint(arena, "{x} {s}", .{ x.addr, x.symbol() });
            if (names.get(x.symbol(), x.unit())) |s| {
                if (s.lib != null) { // a library symbol's entry (a Rust dcp function when it is a source's, MSS_auto_cleanup)
                    library += 1;
                    if (s.function) try libfuncs.put(arena, key, {});
                    continue;
                }
                if (s.va != x.addr) std.debug.print("{s}: {s} is at 0x{x}, the table says 0x{x}\n", .{ pt.name, x.name, s.va, x.addr });
                try std.testing.expectEqual(x.addr, s.va);
                try (if (s.function) &funcs else &data).put(arena, key, {});
                if (std.mem.eql(u8, s.object, "<common>")) try commons.put(arena, key, {});
                continue;
            }
            const found = units: for (t.units, objs) |u, o| {
                const obj = o orelse continue;
                if (x.unit()) |un| if (!std.ascii.eqlIgnoreCase(ninja.stem(u.file), un)) continue;
                var it = obj.symbols();
                while (it.next()) |s| if (s.cls == coff.sym_class.static and s.secnum > 0 and std.mem.eql(u8, coff.undecorate(s.name), x.symbol()))
                    break :units .{ obj, ninja.stem(u.file), s };
            } else null;
            try data.put(arena, key, {});
            const f = found orelse {
                std.debug.print("{s}: 0x{x} {s}: no symbol of our link (in neither the map nor a static of an object)\n", .{ pt.name, x.addr, x.name });
                unlinked += 1;
                continue;
            };
            if (staticVa(img, names, f[0], f[1], f[2])) |va| {
                if (va != x.addr) std.debug.print("{s}: {s}: its object places it at 0x{x}, the table says 0x{x}\n", .{ pt.name, x.name, va, x.addr });
                try std.testing.expectEqual(x.addr, va);
                statics += 1;
            } else {
                std.debug.print("{s}: {s}: a static datum no placed section of its object refers to\n", .{ pt.name, x.name });
                unplaced += 1;
            }
        }

        // the functions as `dcp functions` lists them
        const out = try rust(e, &.{ "--target", pt.name, "functions", "--json" });
        defer gpa.free(out);
        var nf: usize = 0;
        var lines = std.mem.tokenizeScalar(u8, out, '\n');
        while (lines.next()) |line| : (nf += 1) {
            const F = struct { addr: u32, name: []const u8 };
            const f = try std.json.parseFromSliceLeaky(F, arena, line, .{ .ignore_unknown_fields = true });
            const k = try std.fmt.allocPrint(arena, "{x} {s}", .{ f.addr, f.name });
            if (libfuncs.contains(k)) {
                nf -= 1;
                continue;
            }
            if (!funcs.contains(k)) std.debug.print("{s}: not a function of the table: {s}\n", .{ pt.name, k });
            try std.testing.expect(funcs.contains(k));
        }
        try std.testing.expectEqual(nf, funcs.count());

        // the data as the Rust dcp's store defines them (its `src:` definitions; `functions` above refreshed it), and
        // its names of the sources: the table's but the views'
        const script =
            \\import sqlite3, json, sys
            \\c = sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True)
            \\for lo, k, v in c.execute("select lo, kind, value from claim where by like 'src:%' and kind in ('name', 'source')"):
            \\    v = json.loads(v)
            \\    if k == 'source' and v['what'] == 'data': print('data %x %s' % (lo, v['symbol']))
            \\    if k == 'name': print('%s %x %s' % ('view' if 'view' in v else 'name', lo, v['name']))
        ;
        const store = try std.fmt.allocPrint(arena, "{s}/build/{s}.sqlite", .{ p.root, pt.name });
        const py = try std.process.run(arena, io, .{ .argv = &.{ "python", "-I", "-c", script, store } });
        var nd: usize = 0;
        var nviews: usize = 0;
        var dropped: usize = 0; // the store's definitions the table leaves out on purpose (printed)
        var others: std.StringHashMapUnmanaged(void) = .empty;
        lines = std.mem.tokenizeScalar(u8, py.stdout, '\n');
        while (lines.next()) |raw| {
            const l = std.mem.trimEnd(u8, raw, "\r");
            const k = l[std.mem.indexOfScalar(u8, l, ' ').? + 1 ..];
            if (std.mem.startsWith(u8, l, "data ")) {
                if (!data.contains(k)) std.debug.print("{s}: not a datum of the table: {s}\n", .{ pt.name, k });
                if (data.contains(k)) nd += 1 else dropped += 1;
                _ = commons.remove(k);
            } else if (std.mem.startsWith(u8, l, "view ")) {
                nviews += 1;
            } else if (!funcs.contains(k) and !data.contains(k) and !(try others.getOrPut(arena, k)).found_existing) {
                std.debug.print("{s}: a name of the sources the table does not hold: {s}\n", .{ pt.name, k });
            }
        }
        try std.testing.expectEqual(nd + commons.count(), data.count()); // the rest: the libraries' commons
        library += commons.count();

        // the link replayed with /MAP into our directory: the build's image, the build's map's symbols
        const l = try client.replayLink(arena, io, t, try std.fmt.allocPrint(arena, "{s}/link-x/{s}", .{ work, pt.name }));
        if (!l.ok) std.debug.print("{s}: the replayed link failed:\n{s}\n", .{ pt.name, l.log });
        try std.testing.expect(l.ok);
        const image = try std.Io.Dir.cwd().readFileAlloc(io, l.image, arena, .unlimited);
        try std.testing.expect(std.mem.eql(u8, image, img.data));
        const m2 = try map.parse(arena, try std.Io.Dir.cwd().readFileAlloc(io, l.map, arena, .unlimited));
        try std.testing.expectEqual(m.symbols.len, m2.symbols.len);
        for (m.symbols, m2.symbols) |a, b| {
            try std.testing.expectEqualStrings(a.name, b.name);
            try std.testing.expectEqual(a.va, b.va);
        }

        // a replay of the first unit: unchanged, then with its own text pinned
        const u = t.units[0];
        const built = try std.Io.Dir.cwd().readFileAlloc(io, u.object, arena, .unlimited);
        const text = try std.Io.Dir.cwd().readFileAlloc(io, u.source, arena, .unlimited);
        for ([_]?[]const u8{ null, text }) |x| {
            const r = try client.replayCompile(arena, io, u, x, try std.fmt.allocPrint(arena, "{s}/replay/{s}", .{ work, pt.name }));
            try std.testing.expect(r.ok);
            const obj = try std.Io.Dir.cwd().readFileAlloc(io, r.object, arena, .unlimited);
            try std.testing.expect(client.sameObject(obj, built, x != null));
        }
        std.debug.print("xcheck {s}: table {d} entries, each one placed at its address in our image: {d} functions (= dcp functions), {d} data (= the store's " ++
            "definitions but {d} the table leaves out; {d} library symbols; {d} static data placed by their objects, {d} not placeable, {d} no symbol of our link); the store's " ++
            "names not in the table: {d} views, {d} other; map: {d} symbols of our objects at their image addresses; replay " ++
            "of {s} unchanged and pinned: the build's object\n", .{ pt.name, es.len, funcs.count(), data.count(), dropped, library, statics, unplaced, unlinked, nviews, others.count(), ours, u.file });
    }
}

/// Our address of a static datum of an object (VC6 maps list no static data): its section's placement read from a
/// DIR32 field to that section in a section of the object the map places (by a symbol of it the map lists).
fn staticVa(img: pe.Image, names: map.Names, obj: coff.Obj, unit: []const u8, datum: coff.Symbol) ?u32 {
    for (1..obj.nsections + 1) |k| {
        const sec = obj.section(k);
        if (sec.nrelocs == 0) continue;
        const base = placed: {
            var it = obj.symbols();
            while (it.next()) |s| if (s.secnum == @as(i16, @intCast(k))) if (names.get(coff.undecorate(s.name), unit)) |m| break :placed m.va - s.value;
            continue;
        };
        for (0..sec.nrelocs) |j| {
            const r = sec.reloc(j);
            const s = obj.symbol(r.symbol);
            if (r.typ != coff.rel.dir32 or s.secnum != datum.secnum) continue;
            const at = img.fileBytes(base + r.offset) orelse continue;
            if (at.len < 4) continue;
            return std.mem.readInt(u32, at[0..4], .little) -% sec.addend(r) -% s.value +% datum.value;
        }
    }
    return null;
}

test "cross-check the comparison on the project" {
    const e = env() orelse return error.SkipZigTest;
    defer gpa.free(e.root);
    defer gpa.free(e.dcp);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var msg: []const u8 = "";
    const p = try config.load(arena, io, e.root, &msg);
    const tmp = std.testing.environ.getAlloc(arena, "TEMP") catch "C:/Windows/Temp";
    const work = try std.fmt.allocPrint(arena, "{s}/dcp-xcheck", .{tmp});
    var timing: client.Timing = .{};
    const targets = try client.model(arena, io, p, work, &timing, &msg);
    for (p.targets, targets) |pt, t| {
        const map_path = try client.mapFile(arena, io, pt.name, t, work, &msg);
        var in = main.loadTarget(arena, io, pt, t, p.root, map_path, &msg) catch |x| {
            std.debug.print("{s}\n", .{msg});
            return x;
        };
        in.keep = true;
        try std.testing.expectEqualSlices(u8, in.original.data, in.ours.data);
        const r = try compare.run(arena, io, in);
        var byte: usize = 0;
        for (r.items) |it| switch (it.state) {
            .byte => byte += 1,
            .unplaced => std.debug.print("{s}: unplaced: 0x{x} {s} (no placed code refers to it)\n", .{ pt.name, it.addr, it.name }),
            else => {
                std.debug.print("{s}: {t}: 0x{x} {s} diff={d} first={x} grow={d}\n", .{ pt.name, it.state, it.addr, it.name, it.diff, it.first, it.grow });
                return error.TestUnexpectedResult;
            },
        };
        for (r.libs) |l| try std.testing.expectEqual(0, l.diff);
        for (r.gaps) |g| if (g.kind == .other or g.kind == .fill)
            std.debug.print("{s}: uncovered 0x{x}..0x{x} ({d} bytes) {t}\n", .{ pt.name, g.lo, g.hi, g.hi - g.lo, g.kind });
        var library: usize = 0;
        for (r.items) |it| library += @intFromBool(it.library);
        std.debug.print("xcheck {s}: compare: {d} items ({d} library entries), {d} byte, {d} library symbols equal, {d} uncovered ranges\n", .{ pt.name, r.items.len, library, byte, r.libs.len, r.gaps.len });
        // diff: every 97th item shows no line or row of one side only and no differing field
        var shown: usize = 0;
        var k: usize = 0;
        while (k < r.items.len) : (k += 97) {
            if (r.items[k].state != .byte) continue;
            var out: std.Io.Writer.Allocating = .init(arena);
            try diff.show(arena, &out.writer, r, k, null);
            var lines = std.mem.splitScalar(u8, out.written(), '\n');
            _ = lines.next();
            while (lines.next()) |l| if (l.len > 0 and (l[0] == '-' or l[0] == '+' or l[0] == '!' or std.mem.startsWith(u8, l, "  field"))) {
                std.debug.print("{s}: diff {s}: {s}\n", .{ pt.name, r.items[k].name, l });
                return error.TestUnexpectedResult;
            };
            shown += 1;
        }
        // the guard: written, then passing (in the work directory, not the project's)
        var discard: std.Io.Writer.Discarding = .init(&.{});
        const o: main.cache.Outcome = .{ .facts = main.facts(pt, in), .r = r };
        try std.testing.expectEqual(0, try main.guard(arena, io, &discard.writer, work, pt, o, true));
        try std.testing.expectEqual(0, try main.guard(arena, io, &discard.writer, work, pt, o, false));
        std.debug.print("xcheck {s}: diff of {d} items equal; check --update, then check: ok\n", .{ pt.name, shown });
    }
}
