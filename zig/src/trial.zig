//! `dcp try`: variants of a function's text, each compiled in a copy of its unit and judged from the object alone.
//!
//! The variants file: sections that each start with a marker line `//-- <label>` (the label optional), each the
//! whole definition of the function as it should stand in the unit (its comment above it stays the unit's); text
//! before the first marker is ignored. The definition in the unit: found by a plain scan of the unit's text for the
//! name followed by a parameter list and a body at brace depth 0 (comments and literals skipped; a prototype, ending
//! in `;`, is none), from the end of what precedes it at depth 0 (a `;`, a `}`, a preprocessor line, a comment) to
//! its closing brace. Two such definitions (an `#if` with two versions) are reported, not guessed.
//!
//! The judgement, without a link: the function's bytes in the new object (its extent as compare.zig's) against
//! the original's at the table's address; the bytes no relocation rewrites equal, each relocated field referring
//! to what it must: a symbol by its name through the table (an item's original address, a library symbol without
//! an entry at its own address, an absolute symbol's value, a static of the unit by `unit:name`), a label inside the
//! function at the same offset of the original's, unnamed data (a string literal) by its bytes where the original's
//! field points; no outgrowing the room, the tail up to the alignment fill. The rows as compare.zig's items.

const std = @import("std");
const coff = @import("coff.zig");
const compare = @import("compare.zig");

pub const Variant = struct { label: []const u8, text: []const u8 };

/// The variants of a file's text.
pub fn variants(arena: std.mem.Allocator, text: []const u8) ![]Variant {
    var out: std.ArrayList(Variant) = .empty;
    var it = std.mem.splitScalar(u8, text, '\n');
    var start: ?usize = null;
    var label: []const u8 = "";
    var pos: usize = 0;
    while (it.next()) |line| {
        const at = pos;
        pos += line.len + 1;
        const l = std.mem.trimEnd(u8, line, "\r");
        if (!std.mem.startsWith(u8, l, "//--")) continue;
        if (start) |s| try out.append(arena, .{ .label = label, .text = std.mem.trim(u8, text[s..at], " \t\r\n") });
        label = std.mem.trim(u8, l[4..], " \t");
        start = @min(pos, text.len);
    }
    if (start) |s| try out.append(arena, .{ .label = label, .text = std.mem.trim(u8, text[s..], " \t\r\n") });
    return out.items;
}

pub const Span = struct { lo: usize, hi: usize };

/// The definition of function `name` in a unit's text: its span (see the module comment); error.NotFound, or
/// error.Ambiguous when the text holds more than one.
pub fn definition(text: []const u8, name: []const u8) !Span {
    var found: ?Span = null;
    var depth: usize = 0;
    var decl: usize = 0; // where the declaration at depth 0 being read starts
    var i: usize = 0;
    while (i < text.len) {
        const ch = text[i];
        if (skip(text, i)) |e| {
            if (depth == 0 and decl == i) decl = e;
            i = e;
            continue;
        }
        if (depth == 0 and (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') and decl == i) {
            decl = i + 1;
            i += 1;
            continue;
        }
        if (ch == '#' and depth == 0 and lineStart(text, i)) {
            i = lineEnd(text, i);
            decl = i;
            continue;
        }
        switch (ch) {
            '{' => depth += 1,
            '}' => {
                depth -|= 1;
                if (depth == 0) decl = i + 1;
            },
            ';' => if (depth == 0) {
                decl = i + 1;
            },
            else => if (depth == 0 and isIdentStart(ch) and (i == 0 or !isIdent(text[i - 1]))) {
                var e = i;
                while (e < text.len and isIdent(text[e])) e += 1;
                if (std.mem.eql(u8, text[i..e], name)) if (body(text, e)) |end| {
                    if (found != null) return error.Ambiguous;
                    found = .{ .lo = decl, .hi = end };
                    i = end;
                    decl = end;
                    continue;
                };
                i = e;
                continue;
            },
        }
        i += 1;
    }
    return found orelse error.NotFound;
}

/// After a name: `( ... )` then the body `{ ... }` (comments between): the end of the body.
fn body(text: []const u8, from: usize) ?usize {
    var i = blank(text, from);
    if (i >= text.len or text[i] != '(') return null;
    var depth: usize = 0;
    while (i < text.len) {
        if (skip(text, i)) |e| {
            i = e;
            continue;
        }
        if (text[i] == '(') depth += 1;
        if (text[i] == ')') {
            depth -= 1;
            if (depth == 0) break;
        }
        i += 1;
    }
    i = blank(text, i + 1);
    if (i >= text.len or text[i] != '{') return null;
    depth = 0;
    while (i < text.len) {
        if (skip(text, i)) |e| {
            i = e;
            continue;
        }
        if (text[i] == '{') depth += 1;
        if (text[i] == '}') {
            depth -= 1;
            if (depth == 0) return i + 1;
        }
        i += 1;
    }
    return null;
}

/// White space and comments from i.
fn blank(text: []const u8, from: usize) usize {
    var i = from;
    while (i < text.len) {
        if (std.ascii.isWhitespace(text[i])) {
            i += 1;
        } else if (skip(text, i)) |e| {
            if (text[i] == '"' or text[i] == '\'') return i;
            i = e;
        } else return i;
    }
    return i;
}

/// The end of a comment or literal starting at i, null for none.
fn skip(text: []const u8, i: usize) ?usize {
    if (std.mem.startsWith(u8, text[i..], "/*")) return if (std.mem.indexOfPos(u8, text, i + 2, "*/")) |e| e + 2 else text.len;
    if (std.mem.startsWith(u8, text[i..], "//")) return lineEnd(text, i);
    if (text[i] == '"' or text[i] == '\'') {
        var k = i + 1;
        while (k < text.len and text[k] != text[i] and text[k] != '\n') : (k += 1) {
            if (text[k] == '\\') k += 1;
        }
        return @min(k + 1, text.len);
    }
    return null;
}

fn lineStart(text: []const u8, i: usize) bool {
    var k = i;
    while (k > 0 and (text[k - 1] == ' ' or text[k - 1] == '\t')) k -= 1;
    return k == 0 or text[k - 1] == '\n';
}

/// The end of a line (its `\` continuations included).
fn lineEnd(text: []const u8, i: usize) usize {
    var k = i;
    while (k < text.len and text[k] != '\n') : (k += 1) {
        if (text[k] == '\\' and k + 1 < text.len and (text[k + 1] == '\n' or (text[k + 1] == '\r' and k + 2 < text.len and text[k + 2] == '\n'))) k += 1;
    }
    return k;
}

fn isIdentStart(ch: u8) bool {
    return std.ascii.isAlphabetic(ch) or ch == '_';
}

fn isIdent(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or ch == '_';
}

/// The unit's text with the definition replaced by `new` (its line ends made the text's).
pub fn replaced(arena: std.mem.Allocator, text: []const u8, d: Span, new: []const u8) ![]const u8 {
    var t = new;
    if (std.mem.indexOf(u8, text, "\r\n") != null and std.mem.indexOf(u8, new, "\r\n") == null)
        t = try std.mem.replaceOwned(u8, arena, new, "\n", "\r\n");
    return std.mem.concat(arena, u8, &.{ text[0..d.lo], t, text[d.hi..] });
}

// ------------------------------------------------------------------------------------------------ the judgement

pub const Outcome = struct { state: compare.State, diff: u32 = 0, first: u32 = compare.none, grow: i64 = 0, size: u32 = 0 };

const Ctx = struct {
    c: *const compare.Ctx,
    arena: std.mem.Allocator,
    obj: *const coff.Obj,
    marks: coff.Marks,
    unit: []const u8,
    fn_sec: u16,
    fn_off: u32,
    fn_len: u32,
    fn_addr: u32,
};

/// Item `it` (a function of the comparison) as `obj` compiles it: its symbol `name` (decorated) there.
pub fn judge(arena: std.mem.Allocator, c: *const compare.Ctx, it: compare.Item, obj: *const coff.Obj, name: []const u8) !Outcome {
    var syms = obj.symbols();
    const sym = while (syms.next()) |s| {
        if (s.secnum > 0 and std.mem.eql(u8, s.name, name)) break s;
    } else return .{ .state = .missing };
    const marks = try coff.Marks.init(arena, obj);
    const sec = obj.section(@intCast(sym.secnum));
    const e = marks.extent(sec.number, sec.size, sym.value);
    const n = e.end - e.start;
    var t: Ctx = .{ .c = c, .arena = arena, .obj = obj, .marks = marks, .unit = it.unit orelse "", .fn_sec = sec.number, .fn_off = e.start, .fn_len = n, .fn_addr = it.addr };
    var o: Outcome = .{ .state = .draft, .size = n };
    try range(&t, sec, e.start, n, it.addr, 0, &o);
    // the size, as compare.zig's
    if (n > it.room) {
        o.grow = @as(i64, n) - it.room;
    } else if (n < it.room) {
        const al = compare.alignment(sec.chars);
        const end = @min(it.room, std.mem.alignForward(u32, it.addr + n, al) - it.addr);
        const x = try arena.alloc(u8, end - n);
        c.in.original.read(it.addr + n, x);
        if (!compare.isFill(x)) {
            var k = x.len;
            while (k > 0 and (x[k - 1] == 0xcc or x[k - 1] == 0x90)) k -= 1;
            o.grow = -@as(i64, @intCast(k));
        }
    }
    if (o.grow != 0) o.first = @min(o.first, @min(n, it.room));
    o.state = if (o.diff == 0 and o.grow == 0) .byte else .draft;
    return o;
}

fn add(o: *Outcome, k: u32, n: u32) void {
    o.diff += n;
    o.first = @min(o.first, k);
}

/// n bytes of section `sec` from `off` against the original's at `orig`.
fn range(t: *Ctx, sec: coff.Section, off: u32, n: u32, orig: u32, depth: u8, o: *Outcome) error{OutOfMemory}!void {
    const y = try t.arena.alloc(u8, n);
    t.c.in.original.read(orig, y);
    const x: []const u8 = if (sec.data) |d| d[off..][0..n] else blk: {
        const z = try t.arena.alloc(u8, n);
        @memset(z, 0);
        break :blk z;
    };
    const covered = try t.arena.alloc(bool, n);
    @memset(covered, false);
    for (0..sec.nrelocs) |j| {
        const r = sec.reloc(j);
        if (r.width() == 0 or r.offset < off or r.offset + r.width() > off + n) continue;
        const k = r.offset - off;
        @memset(covered[k..][0..r.width()], true);
        const a = std.mem.readInt(u32, x[k..][0..4], .little);
        const u = std.mem.readInt(u32, y[k..][0..4], .little);
        const field = orig +% k;
        // the original's target by its field
        const target = switch (r.typ) {
            coff.rel.dir32 => u,
            coff.rel.rel32 => field +% 4 +% u,
            coff.rel.dir32nb => u +% t.c.in.original.base,
            else => continue,
        };
        const exp = try expected(t, r, a, target, depth) orelse {
            add(o, k, r.width());
            continue;
        };
        const want = switch (r.typ) {
            coff.rel.dir32 => exp,
            coff.rel.rel32 => exp -% (field +% 4),
            else => exp -% t.c.in.original.base,
        };
        const diff = @popCount(u ^ want);
        if (diff > 0) {
            var bytes: u32 = 0;
            for (0..4) |b| bytes += @intFromBool(((u ^ want) >> @intCast(8 * b)) & 0xff != 0);
            add(o, k, bytes);
        }
    }
    for (0..n) |k| if (!covered[k] and x[k] != y[k]) add(o, @intCast(k), 1);
}

/// The original address a relocation (addend `a`) must refer to, the original's field referring to `target`; null
/// when that cannot be: a symbol of no item, unnamed data unlike the original's.
fn expected(t: *Ctx, r: coff.Reloc, a: u32, target: u32, depth: u8) !?u32 {
    const s = t.obj.symbol(r.symbol);
    if (s.secnum == -1) return s.value +% a;
    if (s.secnum > 0) {
        const at = s.value +% a;
        // inside the function: the same offset of the original's
        if (s.secnum == t.fn_sec and at -% t.fn_off < t.fn_len) return t.fn_addr +% (at - t.fn_off);
        // a named symbol by its name; one of no item (a string literal) as unnamed data
        if (s.named() and !s.sectionDefinition() and (s.name.len == 0 or s.name[0] != '$')) if (origOf(t, s.name)) |v| return v +% a;
        // a section's or a `$` label's: through the named symbol at or before it, else unnamed data by its bytes
        const sec = t.obj.section(@intCast(s.secnum));
        var syms = t.obj.symbols();
        var best: ?coff.Symbol = null;
        while (syms.next()) |x| {
            if (x.secnum != s.secnum or !x.named() or x.sectionDefinition() or x.value > at) continue;
            if (x.name.len > 0 and x.name[0] == '$') continue;
            if (best == null or x.value > best.?.value) best = x;
        }
        if (best) |b| if (origOf(t, b.name)) |v| return v +% (at - b.value);
        if (at >= sec.size or depth >= 4) return null;
        const len = t.marks.dataEnd(sec.number, sec.size, at) - at;
        var o: Outcome = .{ .state = .draft };
        try range(t, sec, at, len, target, depth + 1, &o);
        return if (o.diff == 0) target else null;
    }
    return if (origOf(t, s.name)) |v| v +% a else null;
}

/// The original address of a symbol of our link by its (decorated) name: an item's (by the map, else a static of
/// the unit), a library symbol's or a common's without an entry (its own), an absolute symbol's value.
fn origOf(t: *Ctx, name: []const u8) ?u32 {
    const c = t.c;
    if (c.absolutes.get(name)) |v| return v;
    if (c.first.get(name)) |j| {
        const i = c.item_of_map[j];
        if (i != compare.none and c.items[i].placed) return c.items[i].addr;
        if (c.kind[j] != .ours) return c.in.map.symbols[j].va;
    }
    const u = coff.undecorate(name);
    for (c.items) |it| {
        const sym = it.name[if (std.mem.indexOfScalar(u8, it.name, ':')) |k| k + 1 else 0..];
        if (std.mem.eql(u8, sym, u) and it.unit != null and std.ascii.eqlIgnoreCase(it.unit.?, t.unit)) return it.addr;
    }
    return null;
}

// ------------------------------------------------------------------------------------------------ tests

test "variants: sections by marker, the text before the first ignored" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const vs = try variants(a.allocator(), "notes\n//-- as is\nint f(void) { return 1; }\r\n//--\nint f(void)\n{\n  return 2;\n}\n");
    try std.testing.expectEqual(@as(usize, 2), vs.len);
    try std.testing.expectEqualStrings("as is", vs[0].label);
    try std.testing.expectEqualStrings("int f(void) { return 1; }", vs[0].text);
    try std.testing.expectEqualStrings("", vs[1].label);
    try std.testing.expectEqualStrings("int f(void)\n{\n  return 2;\n}", vs[1].text);
}

test "the definition: after what precedes it, prototypes and calls skipped, two are ambiguous" {
    const text =
        \\#include "x.h"
        \\static int f(int a);  /* f's prototype */
        \\int g(void) { return f(1); }
        \\/* 0x401000, f's comment: "f(" */
        \\static int
        \\f(int a)
        \\{
        \\  if (a) { return '}'; }
        \\  return 0;
        \\}
        \\int h;
        \\
    ;
    const d = try definition(text, "f");
    try std.testing.expectEqualStrings("static int\nf(int a)\n{\n  if (a) { return '}'; }\n  return 0;\n}", text[d.lo..d.hi]);
    try std.testing.expectError(error.NotFound, definition(text, "h"));
    try std.testing.expectError(error.Ambiguous, definition("#if A\nint f(void) { return 1; }\n#else\nint f(void) { return 2; }\n#endif\n", "f"));
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    try std.testing.expectEqualStrings("a;\r\nint f(void)\r\n{ }\r\nb", try replaced(a.allocator(), "a;\r\nint f(void) { return 1; }\r\nb", try definition("a;\r\nint f(void) { return 1; }\r\nb", "f"), "int f(void)\n{ }"));
}
