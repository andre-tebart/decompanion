//! Opt-in cross-check of the readers against the Rust dcp on a real project, read-only. Skipped unless both
//! DCP_XCHECK_ROOT (a decompanion project whose build has run: its targets' images and our objects) and
//! DCP_XCHECK_DCP (the Rust dcp binary) are set. Per target it compares:
//! - the section table with `dcp why <section>`;
//! - every instruction's text from the start of .text up to the first bytes that do not decode with `dcp disasm`,
//!   and the import names `dcp disasm` puts on IAT slots (`[0x5eb054 <Sleep>]`) with ours;
//! - every base-relocation site in that range against the decoded instructions: each one is the start of a
//!   displacement or immediate field;
//! - the first few of our compiled functions (`dcp disasm --ours`) decoded from our object: text and relocations.

const std = @import("std");
const pe = @import("pe.zig");
const coff = @import("coff.zig");
const dis = @import("dis.zig");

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
