//! `dcp diff`: one item of the comparison (compare.zig) shown side by side.
//!
//! A function: our instructions (our image at our placement) against the original's (at the table's address),
//! aligned by a longest common subsequence of their texts. A reference reads as a name on both sides: ours by our
//! relocations (an equal field by the original's name, so it reads the same; a differing one by what it refers to in
//! our image), the original's by its value: an import's slot (`imp:Sleep`), an item or library code (`name`, `name+0x10`),
//! a string literal (`"text"`), unnamed data after an item (`name+0x2c`). The original's fields read so are its
//! 4-byte displacements and immediates whose value lies in the image (a DLL: those at its base relocations) and its
//! branch targets outside the function; a branch inside the function reads `+0x1a` on both sides. An item of no
//! object (library code no archive member gives, LINK's import thunks) reads our fields the same way by our
//! addresses. Lines: `  +ours +orig  text` equal, `- +ours  text` ours only, `+ +orig  text` the original's only. A
//! switch's tables after the code show as data.
//!
//! Data: 16 bytes a row, ours | the original's, the original's equal bytes as `..`, a row with a differing byte
//! marked `!`; the differing relocated fields named after the rows.

const std = @import("std");
const pe = @import("pe.zig");
const coff = @import("coff.zig");
const dis = @import("dis.zig");
const compare = @import("compare.zig");

pub fn show(arena: std.mem.Allocator, w: *std.Io.Writer, r: compare.Result, i: usize, context: ?u32) !void {
    const c = r.ctx.?;
    const it = r.items[i];
    try w.print("{t} 0x{x:0>8} {s}  ours=0x{x:0>8} size={d} room={d} differing={d}", .{ it.state, it.addr, it.name, it.ours, it.size, it.room, it.diff });
    if (it.first != compare.none) try w.print(" first=+0x{x}", .{it.first});
    if (it.grow != 0) try w.print(" grow={s}{d}", .{ if (it.grow > 0) "+" else "", it.grow });
    try w.print(" unit={s}\n", .{it.unit orelse "-"});
    if (it.state != .byte and it.state != .draft) return;
    const d = try compare.detail(r, arena, i);
    // the instructions: ours up to the object's code end (a switch's tables follow), the original's as long, but
    // for what it holds beyond ours
    var code: u32 = 0;
    if (it.function) {
        code = it.size;
        if (it.obj != compare.none) {
            const o = c.in.objects[it.obj].obj;
            const e = coff.Obj.extent(&o, o.symbol(it.sym));
            code = e.code_end - e.start;
        }
    }
    if (code > 0) {
        const extra: u32 = if (it.grow < 0) @intCast(-it.grow) else 0;
        const a = try lines(arena, c, d, it, true, code);
        const b = try lines(arena, c, d, it, false, code + extra);
        try listing(arena, w, a, b, context);
    }
    if (it.size > code) try hex(w, d, code, context orelse (std.math.maxInt(u32) / 2));
    for (d.fields) |f| if (!f.equal) try w.print("  field +0x{x}: ours {s} | the original's {s}\n", .{ f.off, f.ours, f.orig });
}

const Line = struct { off: u32, len: u8, text: []const u8 };

/// One side's instructions over its first n bytes, their references named.
fn lines(arena: std.mem.Allocator, c: *const compare.Ctx, d: compare.Detail, it: compare.Item, ours: bool, n: u32) ![]Line {
    const img = if (ours) &c.in.ours else &c.in.original;
    const base = if (ours) it.ours else it.addr;
    const bytes = try arena.alloc(u8, n);
    img.read(base, bytes);
    var out: std.ArrayList(Line) = .empty;
    var off: u32 = 0;
    var buf: [96]u8 = undefined;
    while (off < n) {
        const insn = dis.decode(bytes[off..], base + off) orelse {
            try out.append(arena, .{ .off = off, .len = 1, .text = try std.fmt.allocPrint(arena, "db 0x{x:0>2}", .{bytes[off]}) });
            off += 1;
            continue;
        };
        var text: []const u8 = try arena.dupe(u8, insn.text(&buf));
        var named = false;
        const relocated = ours and it.obj != compare.none;
        if (relocated) {
            // our relocated fields, by what they must refer to
            for (d.fields) |f| if (f.off >= off and f.off < off + insn.len) {
                // a reference into the function itself reads `+0x1a`, as the original's does
                const name = if (inner(c, ours, base, n, f.ours_value)) try std.fmt.allocPrint(arena, "+0x{x}", .{f.ours_value - base}) else f.ours;
                text = try replaceHex(arena, text, f.ours_value, name);
                named = true;
            };
        }
        if (!named) for ([_]?dis.Field{ insn.disp(), insn.imm(0), insn.imm(1) }) |fo| {
            const fl = fo orelse continue;
            if (fl.size != 4) continue;
            const v: u32 = @truncate(@as(u64, @bitCast(fl.value)));
            // our constant (a field no relocation rewrites) reads as the original's would: the same value, the same text
            const name = if (relocated)
                (if (c.orig_sites.len == 0 and v -% c.in.original.base < c.in.original.image_size) try compare.origName(c, arena, v) else continue)
            else if (inner(c, ours, base, n, v) and reference(c, img, ours, base + off + fl.offset, v))
                try std.fmt.allocPrint(arena, "+0x{x}", .{v - base})
            else if (!reference(c, img, ours, base + off + fl.offset, v))
                continue
            else if (ours) try compare.ourName(c, arena, v) else try compare.origName(c, arena, v);
            text = try replaceHex(arena, text, v, name);
        };
        if (!named) if (insn.target()) |t| {
            const name = if (inner(c, ours, base, n, t)) try std.fmt.allocPrint(arena, "+0x{x}", .{t - base}) else if (ours) try compare.ourName(c, arena, t) else try compare.origName(c, arena, t);
            text = try replaceHex(arena, text, t, name);
        };
        try out.append(arena, .{ .off = off, .len = insn.len, .text = text });
        off += insn.len;
    }
    return out.items;
}

/// An address inside the item's shown bytes (base, n) that no other item (or, in ours, map symbol) starts at: read
/// as an offset into the item.
fn inner(c: *const compare.Ctx, ours: bool, base: u32, n: u32, t: u32) bool {
    if (t -% base >= n) return false;
    if (t == base) return true;
    if (ours) {
        const k = std.sort.lowerBound(u32, c.starts, t, order);
        return k == c.starts.len or c.starts[k] != t;
    }
    const k = std.sort.lowerBound(compare.Item, c.items, t, struct {
        fn f(v: u32, x: compare.Item) std.math.Order {
            return std.math.order(v, x.addr);
        }
    }.f);
    return k == c.items.len or c.items[k].addr != t;
}

fn order(v: u32, x: u32) std.math.Order {
    return std.math.order(v, x);
}

/// A 4-byte field value read as a reference: in a DLL a field at a base relocation, else a value in the image.
fn reference(c: *const compare.Ctx, img: *const pe.Image, ours: bool, field: u32, v: u32) bool {
    const sites = if (ours) c.our_sites else c.orig_sites;
    if (sites.len > 0) {
        var lo: usize = 0;
        var hi: usize = sites.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (sites[mid] < field) lo = mid + 1 else hi = mid;
        }
        return lo < sites.len and sites[lo] == field;
    }
    return v -% img.base < img.image_size;
}

/// The number `0x<v>` of an instruction's text (a whole token) replaced by `name`.
fn replaceHex(arena: std.mem.Allocator, text: []const u8, v: u32, name: []const u8) ![]const u8 {
    var hb: [12]u8 = undefined;
    const h = try std.fmt.bufPrint(&hb, "0x{x}", .{v});
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, text, from, h)) |k| {
        from = k + 1;
        const end = k + h.len;
        if (end < text.len and std.ascii.isHex(text[end])) continue;
        if (k > 0 and (std.ascii.isAlphanumeric(text[k - 1]) or text[k - 1] == '_')) continue;
        return std.mem.concat(arena, u8, &.{ text[0..k], name, text[end..] });
    }
    return text;
}

const Op = enum { same, ours, orig };

/// The two listings aligned: a longest common subsequence of (text, length) after the common head and tail.
fn listing(arena: std.mem.Allocator, w: *std.Io.Writer, a: []const Line, b: []const Line, context: ?u32) !void {
    const ops = try align_(arena, a, b);
    // the lines to show: all, or those within `context` of a difference
    const show_ = try arena.alloc(bool, ops.len);
    @memset(show_, context == null);
    if (context) |n| for (ops, 0..) |o, k| if (o != .same) {
        for (k -| n..@min(ops.len, k + n + 1)) |j| show_[j] = true;
    };
    var i: usize = 0;
    var j: usize = 0;
    var hidden: usize = 0;
    for (ops, show_) |o, s| {
        if (!s) {
            hidden += 1;
        } else {
            if (hidden > 0) try w.print("     ... {d} lines ...\n", .{hidden});
            hidden = 0;
            switch (o) {
                .same => try w.print("  +0x{x:0>4} +0x{x:0>4}  {s}\n", .{ a[i].off, b[j].off, a[i].text }),
                .ours => try w.print("- +0x{x:0>4}          {s}\n", .{ a[i].off, a[i].text }),
                .orig => try w.print("+         +0x{x:0>4}  {s}\n", .{ b[j].off, b[j].text }),
            }
        }
        switch (o) {
            .same => {
                i += 1;
                j += 1;
            },
            .ours => i += 1,
            .orig => j += 1,
        }
    }
    if (hidden > 0) try w.print("     ... {d} lines ...\n", .{hidden});
}

fn eql(x: Line, y: Line) bool {
    return x.len == y.len and std.mem.eql(u8, x.text, y.text);
}

/// The edit script of a and b: equal lines, ours only, the original's only (ours first in a changed run).
fn align_(arena: std.mem.Allocator, a: []const Line, b: []const Line) ![]Op {
    var head: usize = 0;
    while (head < a.len and head < b.len and eql(a[head], b[head])) head += 1;
    var tail: usize = 0;
    while (tail < a.len - head and tail < b.len - head and eql(a[a.len - 1 - tail], b[b.len - 1 - tail])) tail += 1;
    const x = a[head .. a.len - tail];
    const y = b[head .. b.len - tail];
    var ops: std.ArrayList(Op) = .empty;
    try ops.appendNTimes(arena, .same, head);
    const cells = (x.len + 1) * (y.len + 1);
    if (cells > 1 << 24) {
        // too long to align: the middle as it is
        try ops.appendNTimes(arena, .ours, x.len);
        try ops.appendNTimes(arena, .orig, y.len);
    } else {
        // lcs[p][q]: the longest common subsequence of x[p..] and y[q..]
        const m = y.len + 1;
        const lcs = try arena.alloc(u16, cells);
        @memset(lcs, 0);
        var p = x.len;
        while (p > 0) {
            p -= 1;
            var q = y.len;
            while (q > 0) {
                q -= 1;
                lcs[p * m + q] = if (eql(x[p], y[q])) lcs[(p + 1) * m + q + 1] + 1 else @max(lcs[(p + 1) * m + q], lcs[p * m + q + 1]);
            }
        }
        var i: usize = 0;
        var j: usize = 0;
        while (i < x.len or j < y.len) {
            if (i < x.len and j < y.len and eql(x[i], y[j])) {
                try ops.append(arena, .same);
                i += 1;
                j += 1;
            } else if (j == y.len or (i < x.len and lcs[(i + 1) * m + j] >= lcs[i * m + j + 1])) {
                try ops.append(arena, .ours);
                i += 1;
            } else {
                try ops.append(arena, .orig);
                j += 1;
            }
        }
    }
    try ops.appendNTimes(arena, .same, tail);
    return ops.items;
}

/// The bytes from `from` as rows of 16: ours | the original's (its equal bytes `..`), the rows within `context` of
/// a differing one.
fn hex(w: *std.Io.Writer, d: compare.Detail, from: u32, context: u32) !void {
    const n: u32 = @intCast(d.ours.len);
    const rows = (n - from + 15) / 16;
    var hidden: u32 = 0;
    var row: u32 = 0;
    while (row < rows) : (row += 1) {
        const near = blk: {
            var k = row -| context;
            while (k <= row + context and k < rows) : (k += 1) if (rowDiffers(d, from + 16 * k)) break :blk true;
            break :blk false;
        };
        if (!near) {
            hidden += 1;
            continue;
        }
        if (hidden > 0) try w.print("     ... {d} rows ...\n", .{hidden});
        hidden = 0;
        const lo = from + 16 * row;
        const hi = @min(n, lo + 16);
        try w.print("{s} +0x{x:0>4} ", .{ if (rowDiffers(d, lo)) "!" else " ", lo });
        for (lo..lo + 16) |k| if (k < hi) try w.print(" {x:0>2}", .{d.ours[k]}) else try w.writeAll("   ");
        try w.writeAll("  |");
        for (lo..hi) |k| if (d.differs[k]) try w.print(" {x:0>2}", .{d.orig[k]}) else try w.writeAll(" ..");
        try w.writeAll("\n");
    }
    if (hidden > 0) try w.print("     ... {d} rows ...\n", .{hidden});
}

fn rowDiffers(d: compare.Detail, lo: u32) bool {
    if (lo >= d.differs.len) return false;
    return std.mem.indexOfScalar(bool, d.differs[lo..@min(d.differs.len, lo + 16)], true) != null;
}

test "the listings aligned: equal head and tail, a changed middle, a line inserted" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const L = struct {
        fn of(al: std.mem.Allocator, texts: []const []const u8) ![]Line {
            const out = try al.alloc(Line, texts.len);
            for (texts, out, 0..) |t, *l, k| l.* = .{ .off = @intCast(k), .len = 1, .text = t };
            return out;
        }
    };
    const x = try L.of(a, &.{ "push ebp", "mov ecx, 0xc", "lea edi, x", "pop ebp", "ret" });
    const y = try L.of(a, &.{ "push ebp", "mov ecx, 6", "lea edi, x", "nop", "pop ebp", "ret" });
    const ops = try align_(a, x, y);
    try std.testing.expectEqualSlices(Op, &.{ .same, .ours, .orig, .same, .orig, .same, .same }, ops);
    try std.testing.expectEqualStrings("call imp:Sleep", try replaceHex(a, "call 0x5eb054", 0x5eb054, "imp:Sleep"));
    try std.testing.expectEqualStrings("push 0x5eb0541", try replaceHex(a, "push 0x5eb0541", 0x5eb054, "x"));
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try listing(a, &w, x, y, 0);
    try std.testing.expectEqualStrings(
        \\     ... 1 lines ...
        \\- +0x0001          mov ecx, 0xc
        \\+         +0x0001  mov ecx, 6
        \\     ... 1 lines ...
        \\+         +0x0003  nop
        \\     ... 2 lines ...
        \\
    , w.buffered());
}
