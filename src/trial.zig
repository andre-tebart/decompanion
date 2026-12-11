//! `dcp try`: variants of a function's text, each compiled in a copy of its unit and judged from the object alone.
//!
//! The variants file: sections that each start with a marker line `//-- <label>` (the label optional), each the
//! whole definition of the function as it should stand in the unit (its comment above it stays the unit's); text
//! before the first marker is ignored. The definition in the unit: found by a plain scan of the unit's text for the
//! name followed by a parameter list and a body at brace depth 0 (comments and literals skipped; a prototype, ending
//! in `;`, is none), from the end of what precedes it at depth 0 (a `;`, a `}`, a preprocessor line, a comment) to
//! its closing brace. The scan sees what the compile sees: the branches of `#if` / `#ifdef` / `#elif` / `#else` its
//! macros take (CL.EXE's own, the command line's, the unit's own `#define`s; any other name undefined); a condition
//! they do not decide leaves both branches, and two definitions then are reported, not guessed. The conditional
//! lines inside a definition stay after it when it is replaced.
//!
//! The judgement, without a link: the function's bytes in the new object (its extent as compare.zig's) against
//! the original's at the table's address; the bytes no relocation rewrites equal, each relocated field referring
//! to what it must: a symbol by its name through the table (an item's original address, a library symbol without
//! an entry at its own address, an absolute symbol's value, a static of the unit by `unit:name`), a label inside the
//! function at the same offset of the original's, unnamed data (a string literal) by its bytes where the original's
//! field points; the size by compare.growth. The rows as compare.zig's items.

const std = @import("std");
const coff = @import("coff.zig");
const compare = @import("compare.zig");
const ninja = @import("ninja.zig");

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

/// A definition's bytes in the unit, and the conditional lines (`#if` .. `#endif`, each after a line end) inside
/// them, kept after a replacement so the text's conditionals stay whole.
pub const Span = struct { lo: usize, hi: usize, keep: []const u8 = "" };

/// The definition of function `name` in a unit's text, by what the compile sees of it (`defs`, the compile's
/// macros): its span (see the module comment); error.NotFound, or error.Ambiguous when there is more than one.
pub fn definition(arena: std.mem.Allocator, text: []const u8, name: []const u8, defs: []const ninja.Define) !Span {
    const s: Src = .{ .text = text, .hid = try hidden(arena, text, defs) };
    var found: ?Span = null;
    var depth: usize = 0;
    var decl: usize = 0; // where the declaration at depth 0 being read starts
    var i: usize = 0;
    while (i < text.len) {
        const ch = text[i];
        if (s.skip(i)) |e| {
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
                if (std.mem.eql(u8, text[i..e], name)) if (s.body(e)) |end| {
                    if (found != null) return error.Ambiguous;
                    var keep: std.ArrayList(u8) = .empty;
                    for (s.hid) |h| if (h.cond and h.lo >= decl and h.hi <= end) {
                        try keep.append(arena, '\n');
                        try keep.appendSlice(arena, std.mem.trimEnd(u8, text[h.lo..h.hi], "\r"));
                    };
                    found = .{ .lo = decl, .hi = end, .keep = keep.items };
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

/// Text the compile does not see: a conditional's line, or a branch it leaves out.
const Hidden = struct { lo: usize, hi: usize, cond: bool };

/// A unit's text and what of it the compile does not see.
const Src = struct {
    text: []const u8,
    hid: []const Hidden,

    /// The end of a comment, literal or hidden text starting at i (or holding it), null for none.
    fn skip(s: Src, i: usize) ?usize {
        var lo: usize = 0;
        var hi = s.hid.len;
        while (lo < hi) {
            const m = (lo + hi) / 2;
            if (s.hid[m].hi <= i) lo = m + 1 else hi = m;
        }
        if (lo < s.hid.len and s.hid[lo].lo <= i) return s.hid[lo].hi;
        return literal(s.text, i);
    }

    /// After a name: `( ... )` then the body `{ ... }` (comments between): the end of the body.
    fn body(s: Src, from: usize) ?usize {
        var i = s.blank(from);
        if (i >= s.text.len or s.text[i] != '(') return null;
        var depth: usize = 0;
        while (i < s.text.len) {
            if (s.skip(i)) |e| {
                i = e;
                continue;
            }
            if (s.text[i] == '(') depth += 1;
            if (s.text[i] == ')') {
                depth -= 1;
                if (depth == 0) break;
            }
            i += 1;
        }
        i = s.blank(i + 1);
        if (i >= s.text.len or s.text[i] != '{') return null;
        depth = 0;
        while (i < s.text.len) {
            if (s.skip(i)) |e| {
                i = e;
                continue;
            }
            if (s.text[i] == '{') depth += 1;
            if (s.text[i] == '}') {
                depth -= 1;
                if (depth == 0) return i + 1;
            }
            i += 1;
        }
        return null;
    }

    /// White space, comments and hidden text from i.
    fn blank(s: Src, from: usize) usize {
        var i = from;
        while (i < s.text.len) {
            if (std.ascii.isWhitespace(s.text[i])) {
                i += 1;
            } else if (s.skip(i)) |e| {
                if (s.text[i] == '"' or s.text[i] == '\'') return i;
                i = e;
            } else return i;
        }
        return i;
    }
};

/// What of a unit's text the compile does not see, in order: the conditional lines, and the branches the macros
/// (`defs`, then the unit's own `#define` / `#undef`; any other name undefined) leave out. A condition they do not
/// decide (a function-like macro) leaves both branches seen.
fn hidden(arena: std.mem.Allocator, text: []const u8, defs: []const ninja.Define) ![]Hidden {
    var out: std.ArrayList(Hidden) = .empty;
    var conds: std.ArrayList(Cond) = .empty;
    var macros: std.ArrayList(ninja.Define) = .empty;
    try macros.appendSlice(arena, defs);
    var off: ?usize = null; // where the branch left out started
    var i: usize = 0;
    while (i < text.len) {
        const active = for (conds.items) |c| {
            if (c.cur == false) break false;
        } else true;
        if (std.mem.startsWith(u8, text[i..], "/*")) {
            i = if (std.mem.indexOfPos(u8, text, i + 2, "*/")) |e| e + 2 else text.len;
        } else if (std.mem.startsWith(u8, text[i..], "//")) {
            i = lineEnd(text, i);
        } else if (active and (text[i] == '"' or text[i] == '\'')) {
            i = literal(text, i).?;
        } else if (text[i] == '#' and lineStart(text, i)) {
            const e = lineEnd(text, i);
            var line = std.mem.trim(u8, text[i + 1 .. e], " \t\r");
            var k: usize = 0;
            while (k < line.len and isIdent(line[k])) k += 1;
            const d = line[0..k];
            line = line[k..];
            const was = active;
            if (std.mem.eql(u8, d, "if") or std.mem.eql(u8, d, "ifdef") or std.mem.eql(u8, d, "ifndef")) {
                const v: ?bool = if (d.len == 2) truth(line, macros.items) else blk: {
                    const def = macro(macros.items, identAt(line)) != null;
                    break :blk if (d.len == 5) def else !def;
                };
                try conds.append(arena, .{ .cur = v, .taken = v });
            } else if ((std.mem.eql(u8, d, "elif") or std.mem.eql(u8, d, "else")) and conds.items.len > 0) {
                const c = &conds.items[conds.items.len - 1];
                const v: ?bool = if (d[2] == 'i') truth(line, macros.items) else true;
                c.cur = if (c.taken == true) false else if (c.taken == false) v else if (v == false) false else null;
                c.taken = if (c.taken == true or v == true) true else if (c.taken == false and v == false) false else null;
            } else if (std.mem.eql(u8, d, "endif") and conds.items.len > 0) {
                _ = conds.pop();
            } else {
                if (active and (std.mem.eql(u8, d, "define") or std.mem.eql(u8, d, "undef"))) {
                    const m = identAt(line);
                    var n: usize = 0;
                    for (macros.items) |x| {
                        if (std.mem.eql(u8, x.name, m)) continue;
                        macros.items[n] = x;
                        n += 1;
                    }
                    macros.items.len = n;
                    if (d[0] == 'd') try macros.append(arena, .{ .name = m, .value = std.mem.trim(u8, line[std.mem.indexOf(u8, line, m).? + m.len ..], " \t") });
                }
                i = e;
                continue;
            }
            const now = for (conds.items) |c| {
                if (c.cur == false) break false;
            } else true;
            if (!was) try out.append(arena, .{ .lo = off.?, .hi = i, .cond = false });
            try out.append(arena, .{ .lo = i, .hi = e, .cond = true });
            off = if (now) null else e;
            i = e;
        } else i += 1;
    }
    if (off) |o| try out.append(arena, .{ .lo = o, .hi = text.len, .cond = false });
    return out.items;
}

fn identAt(line: []const u8) []const u8 {
    const x = std.mem.trimStart(u8, line, " \t");
    var e: usize = 0;
    while (e < x.len and isIdent(x[e])) e += 1;
    return x[0..e];
}

/// A conditional's state: this branch taken, an earlier one taken (null: not known).
const Cond = struct { cur: ?bool, taken: ?bool };

fn macro(defs: []const ninja.Define, name: []const u8) ?[]const u8 {
    for (defs) |d| if (std.mem.eql(u8, d.name, name)) return d.value;
    return null;
}

/// An `#if` expression by the macros (any other name undefined): defined, !, &&, ||, comparisons, parentheses,
/// numbers; null for anything else.
fn truth(expr: []const u8, defs: []const ninja.Define) ?bool {
    var p: Expr = .{ .s = expr, .defs = defs };
    const v = p.or_() orelse return null;
    p.ws();
    if (p.i < p.s.len and !std.mem.startsWith(u8, p.s[p.i..], "//") and !std.mem.startsWith(u8, p.s[p.i..], "/*")) return null;
    return v != 0;
}

const Expr = struct {
    s: []const u8,
    i: usize = 0,
    defs: []const ninja.Define,

    fn ws(p: *Expr) void {
        while (p.i < p.s.len) {
            if (p.s[p.i] == ' ' or p.s[p.i] == '\t' or p.s[p.i] == '\r') {
                p.i += 1;
            } else if (std.mem.startsWith(u8, p.s[p.i..], "/*")) {
                p.i = if (std.mem.indexOfPos(u8, p.s, p.i + 2, "*/")) |e| e + 2 else p.s.len;
            } else return;
        }
    }
    fn eat(p: *Expr, t: []const u8) bool {
        p.ws();
        if (!std.mem.startsWith(u8, p.s[p.i..], t)) return false;
        p.i += t.len;
        return true;
    }
    fn or_(p: *Expr) ?i64 {
        var v = p.and_() orelse return null;
        while (p.eat("||")) v = @intFromBool(v != 0 or (p.and_() orelse return null) != 0);
        return v;
    }
    fn and_(p: *Expr) ?i64 {
        var v = p.cmp() orelse return null;
        while (p.eat("&&")) v = @intFromBool((p.cmp() orelse return null) != 0 and v != 0);
        return v;
    }
    fn cmp(p: *Expr) ?i64 {
        const v = p.unary() orelse return null;
        inline for (.{ "==", "!=", "<=", ">=", "<", ">" }) |op| if (p.eat(op)) {
            const r = p.unary() orelse return null;
            return @intFromBool(if (comptime std.mem.eql(u8, op, "==")) v == r else if (comptime std.mem.eql(u8, op, "!=")) v != r else if (comptime std.mem.eql(u8, op, "<=")) v <= r else if (comptime std.mem.eql(u8, op, ">=")) v >= r else if (comptime std.mem.eql(u8, op, "<")) v < r else v > r);
        };
        return v;
    }
    fn unary(p: *Expr) ?i64 {
        if (p.eat("!")) return @intFromBool((p.unary() orelse return null) == 0);
        if (p.eat("(")) {
            const v = p.or_() orelse return null;
            return if (p.eat(")")) v else null;
        }
        p.ws();
        const lo = p.i;
        while (p.i < p.s.len and isIdent(p.s[p.i])) p.i += 1;
        const w = p.s[lo..p.i];
        if (w.len == 0) return null;
        if (std.ascii.isDigit(w[0])) return std.fmt.parseInt(i64, std.mem.trimEnd(u8, w, "uUlL"), 0) catch null;
        if (std.mem.eql(u8, w, "defined")) {
            const paren = p.eat("(");
            p.ws();
            const nl = p.i;
            while (p.i < p.s.len and isIdent(p.s[p.i])) p.i += 1;
            const def = macro(p.defs, p.s[nl..p.i]) != null;
            if (paren and !p.eat(")")) return null;
            return @intFromBool(def);
        }
        const v = macro(p.defs, w) orelse return 0;
        return std.fmt.parseInt(i64, v, 0) catch null;
    }
};

/// The end of a comment or literal starting at i, null for none.
fn literal(text: []const u8, i: usize) ?usize {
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

/// The unit's text with the definition replaced by `new`, its line ends made the text's (CRLF when the text's first
/// line ends so).
pub fn replaced(arena: std.mem.Allocator, text: []const u8, d: Span, new: []const u8) ![]const u8 {
    var t = try std.mem.replaceOwned(u8, arena, new, "\r\n", "\n");
    const nl = std.mem.indexOfScalar(u8, text, '\n');
    if (nl != null and nl.? > 0 and text[nl.? - 1] == '\r') t = try std.mem.replaceOwned(u8, arena, t, "\n", "\r\n");
    var keep = d.keep;
    if (keep.len > 0 and t.len > 0 and t[t.len - 1] == '\n') keep = keep[1..];
    if (std.mem.indexOfScalar(u8, t, '\r') != null) keep = try std.mem.replaceOwned(u8, arena, keep, "\n", "\r\n");
    return std.mem.concat(arena, u8, &.{ text[0..d.lo], t, keep, text[d.hi..] });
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
    o.grow = try compare.growth(c, arena, &it, n, true, compare.alignment(sec.chars));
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
        if (s.named() and !s.sectionDefinition() and (s.name.len == 0 or s.name[0] != '$')) if (origOf(t, s.name, false)) |v| return v +% a;
        // a section's or a `$` label's: through the named symbol at or before it, else unnamed data by its bytes
        const sec = t.obj.section(@intCast(s.secnum));
        var syms = t.obj.symbols();
        var best: ?coff.Symbol = null;
        while (syms.next()) |x| {
            if (x.secnum != s.secnum or !x.named() or x.sectionDefinition() or x.value > at) continue;
            if (x.name.len > 0 and x.name[0] == '$') continue;
            if (best == null or x.value > best.?.value) best = x;
        }
        if (best) |b| if (origOf(t, b.name, false)) |v| return v +% (at - b.value);
        if (at >= sec.size or depth >= 4) return null;
        const len = t.marks.dataEnd(sec.number, sec.size, at) - at;
        var o: Outcome = .{ .state = .draft };
        try range(t, sec, at, len, target, depth + 1, &o);
        return if (o.diff == 0) target else null;
    }
    return if (origOf(t, s.name, true)) |v| v +% a else null;
}

/// The original address of a symbol of our link by its (decorated) name: an absolute symbol's value, an item's
/// (compare.itemOrig: by the map, an alias included), a static of the unit's; with `raw`, a library symbol's or a
/// common's without an item at its own address. (Without: a symbol this object defines is then compared by its bytes,
/// as a COMDAT literal another member's copy of which the link took.)
fn origOf(t: *Ctx, name: []const u8, raw: bool) ?u32 {
    const c = t.c;
    if (c.absolutes.get(name)) |v| return v;
    if (compare.itemOrig(c, name)) |v| return v;
    const u = coff.undecorate(name);
    for (c.items) |it| {
        const sym = it.name[if (std.mem.indexOfScalar(u8, it.name, ':')) |k| k + 1 else 0..];
        if (std.mem.eql(u8, sym, u) and it.unit != null and std.ascii.eqlIgnoreCase(it.unit.?, t.unit)) return it.addr;
    }
    if (raw) if (c.first.get(name)) |j| if (c.kind[j] != .ours) {
        const va = c.in.map.symbols[j].va;
        if (c.our_imports.contains(va)) return compare.importOrig(c, t.arena, va); // an import's slot: the original's
        return va;
    };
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

test "the definition: after what precedes it, prototypes and calls skipped, by the compile's branches" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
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
    const d = try definition(a, text, "f", &.{});
    try std.testing.expectEqualStrings("static int\nf(int a)\n{\n  if (a) { return '}'; }\n  return 0;\n}", text[d.lo..d.hi]);
    try std.testing.expectError(error.NotFound, definition(a, text, "h", &.{}));
    const sp = struct {
        fn of(al: std.mem.Allocator, t: []const u8, defs: []const ninja.Define) ![]const u8 {
            const x = try definition(al, t, "f", defs);
            return t[x.lo..x.hi];
        }
    };
    // two versions: the branch the macros take; undecided, both
    const two = "#ifdef T_a\nint f(void) { return 1; }\n#elif defined(T_b) && !T_c\nint f(void) { return 2; }\n#else\nint f(void) { return 3; }\n#endif\n";
    try std.testing.expectEqualStrings("int f(void) { return 1; }", try sp.of(a, two, &.{.{ .name = "T_a", .value = "1" }}));
    try std.testing.expectEqualStrings("int f(void) { return 2; }", try sp.of(a, two, &.{.{ .name = "T_b", .value = "1" }}));
    try std.testing.expectEqualStrings("int f(void) { return 3; }", try sp.of(a, two, &.{ .{ .name = "T_b", .value = "1" }, .{ .name = "T_c", .value = "2" } }));
    try std.testing.expectError(error.Ambiguous, definition(a, "#if A(1)\nint f(void) { return 1; }\n#else\nint f(void) { return 2; }\n#endif\n", "f", &.{}));
    // a head per branch (two `{` in the text), then a function after it; the conditional lines kept
    const heads = "#ifdef T_a\nvoid g(int w) {\n#else\nvoid g(short w) {\n#endif\n  x = w;\n}\n#define T_c 1\n#if T_c\nint f(void) { return '#'; }\n#endif\n";
    try std.testing.expectEqualStrings("int f(void) { return '#'; }", try sp.of(a, heads, &.{}));
    const g = try definition(a, heads, "g", &.{.{ .name = "T_a", .value = "1" }});
    try std.testing.expectEqualStrings("#ifdef T_a\nvoid g(int w) { }\n#else\n#endif\n#define", (try replaced(a, heads, g, "void g(int w) { }"))[0..49]);
    const split = "TSTEXTURE *f(char *name,\n             int fmt);\nint g(void) { return f(0, 1) != 0; }\nTSTEXTURE *f(char *name,\n             int fmt) {\n  return 0;\n}\n";
    try std.testing.expectEqualStrings("TSTEXTURE *f(char *name,\n             int fmt) {\n  return 0;\n}", try sp.of(a, split, &.{}));
    // line ends: the text's
    try std.testing.expectEqualStrings("a;\r\nint f(void)\r\n{ }\r\nb", try replaced(a, "a;\r\nint f(void) { return 1; }\r\nb", try definition(a, "a;\r\nint f(void) { return 1; }\r\nb", "f", &.{}), "int f(void)\n{ }"));
    try std.testing.expectEqualStrings("a;\nint f(void)\n{ }\nb", try replaced(a, "a;\nint f(void) { }\nb", .{ .lo = 3, .hi = 18 }, "int f(void)\r\n{ }"));
}
