//! The address comments of the sources, read as plain text (no C front end): per target, address -> (name, kind,
//! file, line). The convention (the Rust dcp's srcscan.rs):
//!
//! - a function definition of a unit file has its comment directly above it (only white space between, the comment
//!   starts its line): `/* 0x47d9e0, server:0x10001000, what it does */`. The comment starts with the addresses:
//!   `[target:]0x...`, separated by `,` or `/`; one without a prefix is the default target's (the first [[target]]).
//!   `/* unlinked, why */` and `/* removed by /OPT:REF: evidence */` mark a function the image does not hold.
//! - a data declaration at file scope (a definition or an `extern`) has its comment on the statement's first line, right
//!   after its `;`, or directly above it; a statement of n declarators takes n addresses per target, in order.
//! - a view: `#define NAME (*(T *)((char *)&C + N))`, `(*(T *)&C)` or `#define NAME C` with an address comment on
//!   its line names the address of C (a datum with an address) plus N.
//!
//! A target reads a file as its compile sees it: a unit file only when the target's build compiles it (a file no
//! target compiles: every target), a header always; `#if` / `#ifdef` evaluated with the target's /D, the file's own
//! `#define`s and `#undef`s and the compiler's predefined macros. A condition on a macro some other file of the
//! project defines (the headers a unit includes before) cannot be decided from the file alone: both its branches
//! are read.

const std = @import("std");

pub const Kind = enum { function, data, extern_data, view, removed };

/// What a target's address comments say: one name at one address.
pub const Entry = struct {
    addr: u32, // 0 for a removed function
    name: []const u8,
    kind: Kind,
    file: []const u8, // project-relative, `/`
    line: u32, // the definition's or declaration's first line
    comment: u32, // the address comment's line
    static: bool,
    what: []const u8 = "", // a function's comment after its addresses (removed: the whole reason)
};

pub const Addr = struct { target: ?[]const u8, addr: u32 };

/// The addresses a comment starts with (`[target:]0x...` separated by `,` or `/`) and where they end.
pub fn leadAddrs(body: []const u8, out: *[16]Addr) struct { n: usize, end: usize } {
    var i: usize = 0;
    while (i < body.len and isSpace(body[i])) i += 1;
    var n: usize = 0;
    var end: usize = 0;
    var at = i;
    while (n < out.len) {
        var j = at;
        if (n > 0) {
            while (j < body.len and isSpace(body[j])) j += 1;
            if (j >= body.len or (body[j] != ',' and body[j] != '/')) break;
            j += 1;
            while (j < body.len and isSpace(body[j])) j += 1;
        }
        const item = addrItem(body, j) orelse break;
        out[n] = item.a;
        n += 1;
        end = item.end;
        at = item.end;
    }
    return .{ .n = n, .end = end };
}

fn addrItem(s: []const u8, from: usize) ?struct { a: Addr, end: usize } {
    var i = from;
    var target: ?[]const u8 = null;
    if (i < s.len and std.ascii.isAlphabetic(s[i])) {
        var j = i + 1;
        while (j < s.len and (std.ascii.isAlphanumeric(s[j]) or s[j] == '_' or s[j] == '-')) j += 1;
        if (j >= s.len or s[j] != ':') return null;
        target = s[i..j];
        i = j + 1;
    }
    if (i + 2 >= s.len or s[i] != '0' or s[i + 1] != 'x' or !std.ascii.isHex(s[i + 2])) return null;
    var j = i + 2;
    while (j < s.len and std.ascii.isHex(s[j])) j += 1;
    const v = std.fmt.parseInt(u64, s[i + 2 .. j], 16) catch std.math.maxInt(u64);
    return .{ .a = .{ .target = target, .addr = if (v > std.math.maxInt(u32)) 0 else @intCast(v) }, .end = j };
}

/// `unlinked[, why]` or `removed by /OPT:REF...`: the reason (empty for a bare `unlinked`); null for neither.
pub fn unlinked(body: []const u8) ?[]const u8 {
    const t = std.mem.trimStart(u8, body, " \t\r\n\x0b\x0c");
    if (std.mem.startsWith(u8, t, "unlinked") and (t.len == 8 or !isWord(t[8]))) {
        return std.mem.trim(u8, std.mem.trimStart(u8, std.mem.trimStart(u8, t[8..], " \t\r\n"), ","), " \t\r\n");
    }
    if (std.mem.startsWith(u8, t, "removed")) {
        var i: usize = 7;
        const ws0 = i;
        while (i < t.len and isSpace(t[i])) i += 1;
        if (i == ws0 or !std.mem.startsWith(u8, t[i..], "by")) return null;
        i += 2;
        const ws1 = i;
        while (i < t.len and isSpace(t[i])) i += 1;
        if (i == ws1 or !std.mem.startsWith(u8, t[i..], "/OPT:REF")) return null;
        i += 8;
        if (i < t.len and isWord(t[i])) return null;
        return std.mem.trim(u8, t, " \t\r\n");
    }
    return null;
}

fn isSpace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == 0x0b or c == 0x0c or (c >= 0x1c and c <= 0x1f);
}
fn isWord(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}
fn isIdentStart(c: u8) bool {
    return std.ascii.isAlphabetic(c) or c == '_' or c == '$';
}
fn isIdent(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '$';
}

// ------------------------------------------------------------------------------------------------ a file's text

const Comment = struct { start: u32, end: u32, own: bool };
const Directive = struct { start: u32, end: u32 };

/// A file lexed: its comments, its code (comments and literals blanked, newlines kept), its directives and lines.
pub const Source = struct {
    rel: []const u8,
    text: []const u8,
    code: []u8,
    comments: []Comment,
    directives: []Directive,
    lines: []u32, // the offset of each line's start

    pub fn lex(arena: std.mem.Allocator, rel: []const u8, text: []const u8) !Source {
        const code = try arena.dupe(u8, text);
        var comments: std.ArrayList(Comment) = .empty;
        var lines: std.ArrayList(u32) = .empty;
        try lines.append(arena, 0);
        for (text, 0..) |c, k| if (c == '\n') try lines.append(arena, @intCast(k + 1));
        var i: usize = 0;
        const n = text.len;
        while (i < n) {
            const c = text[i];
            if (c == '/' and i + 1 < n and text[i + 1] == '*') {
                const e = if (std.mem.indexOfPos(u8, text, i + 2, "*/")) |k| k + 2 else n;
                try comments.append(arena, .{ .start = @intCast(i), .end = @intCast(e), .own = false });
                blank(code[i..e]);
                i = e;
            } else if (c == '/' and i + 1 < n and text[i + 1] == '/') {
                var e = std.mem.indexOfScalarPos(u8, text, i, '\n') orelse n;
                if (e > i and text[e - 1] == '\r') e -= 1;
                try comments.append(arena, .{ .start = @intCast(i), .end = @intCast(e), .own = false });
                blank(code[i..e]);
                i = e;
            } else if (c == '"' or c == '\'') {
                var e = i + 1;
                while (e < n and text[e] != c and text[e] != '\n') : (e += 1) {
                    if (text[e] == '\\' and e + 1 < n) e += 1;
                }
                if (e < n and text[e] == c) e += 1;
                blank(code[i..e]);
                i = e;
            } else i += 1;
        }
        for (comments.items) |*cm| {
            var b = cm.start;
            while (b > 0 and text[b - 1] != '\n') b -= 1;
            cm.own = for (text[b..cm.start]) |x| {
                if (!isSpace(x)) break false;
            } else true;
        }
        var src: Source = .{ .rel = rel, .text = text, .code = code, .comments = comments.items, .directives = &.{}, .lines = lines.items };
        // the directives: a line whose code starts with `#`, over `\` continuations and comments across lines
        var dirs: std.ArrayList(Directive) = .empty;
        var l: usize = 0;
        while (l < src.lines.len) : (l += 1) {
            var k: usize = src.lines[l];
            while (k < n and (code[k] == ' ' or code[k] == '\t')) k += 1;
            if (k >= n or code[k] != '#') continue;
            const start = k;
            var e = std.mem.indexOfScalarPos(u8, text, k, '\n') orelse n;
            while (e < n) {
                if (src.commentAround(e)) |cm| {
                    e = std.mem.indexOfScalarPos(u8, text, cm.end, '\n') orelse n;
                    continue;
                }
                var b = e;
                if (b > 0 and text[b - 1] == '\r') b -= 1;
                if (b > 0 and text[b - 1] == '\\') {
                    e = std.mem.indexOfScalarPos(u8, text, e + 1, '\n') orelse n;
                    continue;
                }
                break;
            }
            try dirs.append(arena, .{ .start = @intCast(start), .end = @intCast(e) });
            l = src.lineOf(e) - 1; // the loop's next line follows the directive's last
        }
        src.directives = dirs.items;
        return src;
    }

    fn blank(s: []u8) void {
        for (s) |*c| if (c.* != '\n' and c.* != '\r') {
            c.* = ' ';
        };
    }

    /// The comment over an offset (start < off < end).
    fn commentAround(s: *const Source, off: usize) ?Comment {
        const k = std.sort.partitionPoint(Comment, s.comments, off, struct {
            fn f(o: usize, c: Comment) bool {
                return c.end <= o;
            }
        }.f);
        if (k < s.comments.len and s.comments[k].start < off and off < s.comments[k].end) return s.comments[k];
        return null;
    }

    /// The line (from 1) of an offset.
    pub fn lineOf(s: *const Source, off: usize) u32 {
        return @intCast(std.sort.partitionPoint(u32, s.lines, off, struct {
            fn f(o: usize, x: u32) bool {
                return x <= o;
            }
        }.f));
    }

    fn body(s: *const Source, c: Comment) []const u8 {
        const t = s.text[c.start..c.end];
        if (std.mem.startsWith(u8, t, "/*")) return t[2..if (t.len >= 4 and std.mem.endsWith(u8, t, "*/")) t.len - 2 else t.len];
        return t[2..];
    }

    /// The comment that starts its line and ends right before `off` (white space between).
    fn ownAbove(s: *const Source, off: usize) ?Comment {
        var e = off;
        while (e > 0 and isSpace(s.text[e - 1])) e -= 1;
        const k = std.sort.partitionPoint(Comment, s.comments, e, struct {
            fn f(o: usize, c: Comment) bool {
                return c.end < o;
            }
        }.f);
        if (k < s.comments.len and s.comments[k].end == e and s.comments[k].own) return s.comments[k];
        return null;
    }

    /// The first comment starting at or after `off`.
    fn commentFrom(s: *const Source, off: usize) usize {
        return std.sort.partitionPoint(Comment, s.comments, off, struct {
            fn f(o: usize, c: Comment) bool {
                return c.start < o;
            }
        }.f);
    }
};

const DirLine = struct { keyword: []const u8, rest: []const u8 };

fn parseDirective(d: []const u8) DirLine {
    var i: usize = 1; // after '#'
    while (i < d.len and (d[i] == ' ' or d[i] == '\t')) i += 1;
    const k0 = i;
    while (i < d.len and isIdent(d[i])) i += 1;
    return .{ .keyword = d[k0..i], .rest = d[i..] };
}

fn ident(s: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i < s.len and isSpace(s[i])) i += 1;
    if (i >= s.len or !isIdentStart(s[i])) return null;
    const a = i;
    while (i < s.len and isIdent(s[i])) i += 1;
    return s[a..i];
}

// ------------------------------------------------------------------------------------------------ the preprocessor's conditions

/// What a compile knows of the macros: the target's /D (`NAME` or `NAME=VALUE`), the compiler's predefined ones,
/// those the unit and the headers it included so far define (#define / #undef). A macro of a system header is
/// unknown: undefined.
const Macros = struct {
    defines: []const []const u8,
    own: std.StringHashMapUnmanaged(?[]const u8) = .empty, // name -> body; null: #undef

    const predefined = [_][]const u8{ "_MSC_VER=1200", "_WIN32=1", "_M_IX86=500", "_X86_=1", "__STDC__=1" };

    fn isDefined(m: *const Macros, name: []const u8) ?i64 {
        if (m.own.get(name)) |b| return if (b == null) 0 else 1;
        if (m.value(name, m.defines) != null or m.value(name, &predefined) != null) return 1;
        return 0;
    }

    fn value(_: *const Macros, name: []const u8, list: []const []const u8) ?[]const u8 {
        for (list) |d| {
            const eq = std.mem.indexOfScalar(u8, d, '=') orelse d.len;
            if (std.mem.eql(u8, d[0..eq], name)) return if (eq < d.len) d[eq + 1 ..] else "1";
        }
        return null;
    }

    /// The value of a name in `#if`: a number, 0 for an undefined name, null when undecided (a body that is no
    /// number).
    fn valueOf(m: *const Macros, name: []const u8) ?i64 {
        if (m.own.get(name)) |b| return if (b) |body| number(std.mem.trim(u8, body, " \t\r\n")) else 0;
        if (m.value(name, m.defines) orelse m.value(name, &predefined)) |v| return number(v);
        return 0;
    }
};

fn number(s: []const u8) ?i64 {
    const t = std.mem.trimEnd(u8, s, "uUlL");
    if (t.len == 0) return null;
    if (std.mem.startsWith(u8, t, "0x") or std.mem.startsWith(u8, t, "0X")) return std.fmt.parseInt(i64, t[2..], 16) catch null;
    if (t.len > 1 and t[0] == '0') return std.fmt.parseInt(i64, t[1..], 8) catch null;
    return std.fmt.parseInt(i64, t, 10) catch null;
}

/// An `#if` expression: integers, names, `defined`, unary `! - ~`, the binary operators of C but `?:` and `,`.
const Expr = struct {
    s: []const u8,
    i: usize = 0,
    m: *const Macros,
    bad: bool = false,

    fn ws(e: *Expr) void {
        while (e.i < e.s.len and isSpace(e.s[e.i])) e.i += 1;
    }
    fn peek(e: *Expr, op: []const u8) bool {
        e.ws();
        return std.mem.startsWith(u8, e.s[e.i..], op);
    }
    fn eat(e: *Expr, op: []const u8) bool {
        if (!e.peek(op)) return false;
        e.i += op.len;
        return true;
    }

    const levels = [_][]const []const u8{
        &.{"||"}, &.{"&&"}, &.{"|"}, &.{"^"}, &.{"&"}, &.{ "==", "!=" }, &.{ "<=", ">=", "<", ">" }, &.{ "<<", ">>" }, &.{ "+", "-" }, &.{ "*", "/", "%" },
    };

    fn binary(e: *Expr, level: usize) ?i64 {
        if (level == levels.len) return e.unary();
        var a = e.binary(level + 1);
        while (true) {
            const op = for (levels[level]) |o| {
                // `|` is not `||`, `&` is not `&&`, `<` is not `<<`
                if (e.peek(o) and !(o.len == 1 and e.i + 1 < e.s.len and (e.s[e.i + 1] == o[0] or (o[0] == '<' and e.s[e.i + 1] == '=') or (o[0] == '>' and e.s[e.i + 1] == '=')))) break o;
            } else return a;
            e.i += op.len;
            const b = e.binary(level + 1);
            a = apply(op, a, b);
        }
    }

    fn apply(op: []const u8, a: ?i64, b: ?i64) ?i64 {
        if (std.mem.eql(u8, op, "&&")) return if (a == @as(?i64, 0) or b == @as(?i64, 0)) 0 else if (a == null or b == null) null else 1;
        if (std.mem.eql(u8, op, "||")) return if ((a != null and a.? != 0) or (b != null and b.? != 0)) 1 else if (a == null or b == null) null else 0;
        const x = a orelse return null;
        const y = b orelse return null;
        return switch (op[0]) {
            '|' => x | y,
            '^' => x ^ y,
            '&' => x & y,
            '=' => @intFromBool(x == y),
            '!' => @intFromBool(x != y),
            '<' => if (op.len == 2 and op[1] == '=') @intFromBool(x <= y) else if (op.len == 2) x << @intCast(@min(@max(y, 0), 62)) else @intFromBool(x < y),
            '>' => if (op.len == 2 and op[1] == '=') @intFromBool(x >= y) else if (op.len == 2) x >> @intCast(@min(@max(y, 0), 62)) else @intFromBool(x > y),
            '+' => x +% y,
            '-' => x -% y,
            '*' => x *% y,
            '/' => if (y == 0) null else @divTrunc(x, y),
            '%' => if (y == 0) null else @rem(x, y),
            else => null,
        };
    }

    fn unary(e: *Expr) ?i64 {
        if (e.eat("!")) return if (e.unary()) |v| @intFromBool(v == 0) else null;
        if (e.eat("-")) return if (e.unary()) |v| -%v else null;
        if (e.eat("+")) return e.unary();
        if (e.eat("~")) return if (e.unary()) |v| ~v else null;
        if (e.eat("(")) {
            const v = e.binary(0);
            if (!e.eat(")")) e.bad = true;
            return v;
        }
        e.ws();
        if (e.i >= e.s.len) {
            e.bad = true;
            return null;
        }
        if (std.ascii.isDigit(e.s[e.i])) {
            const a = e.i;
            while (e.i < e.s.len and isIdent(e.s[e.i])) e.i += 1;
            return number(e.s[a..e.i]);
        }
        if (e.s[e.i] == '\'') {
            e.bad = true; // a character constant (blanked in the code)
            return null;
        }
        const name = ident(e.s[e.i..]) orelse {
            e.bad = true;
            return null;
        };
        e.i += name.len;
        if (std.mem.eql(u8, name, "defined")) {
            const paren = e.eat("(");
            e.ws();
            const n = ident(e.s[e.i..]) orelse {
                e.bad = true;
                return null;
            };
            e.i += n.len;
            if (paren and !e.eat(")")) e.bad = true;
            return e.m.isDefined(n);
        }
        if (e.peek("(")) {
            e.bad = true; // a function-like macro
            return null;
        }
        return e.m.valueOf(name);
    }
};

fn condition(m: *const Macros, expr: []const u8) ?i64 {
    var e: Expr = .{ .s = expr, .m = m };
    const v = e.binary(0);
    e.ws();
    if (e.bad or e.i < e.s.len) return null;
    return v;
}

// ------------------------------------------------------------------------------------------------ one view of a file

/// A definition or declaration with its comment's addresses, before a target picks its own.
pub const Item = struct {
    name: []const u8,
    kind: Kind,
    line: u32,
    comment: u32,
    static: bool,
    addrs: []const Addr,
    what: []const u8 = "",
    // a view: its container and the offset
    container: []const u8 = "",
    offset: u32 = 0,
};

const Tok = struct { lo: u32, hi: u32, kind: enum { ident, num, punct, braces }, paren: u16 };

const keywords = [_][]const u8{
    "auto",     "break",  "case",      "char",     "const",      "continue",  "default",    "do",     "double",   "else",
    "enum",     "extern", "float",     "for",      "goto",       "if",        "int",        "long",   "register", "return",
    "short",    "signed", "sizeof",    "static",   "struct",     "switch",    "typedef",    "union",  "unsigned", "void",
    "volatile", "while",  "__int8",    "__int16",  "__int32",    "__int64",   "_int64",     "inline", "__inline", "_inline",
    "__cdecl",  "_cdecl", "__stdcall", "_stdcall", "__fastcall", "_fastcall", "__declspec",
};
const call_conv = [_][]const u8{ "__cdecl", "_cdecl", "__stdcall", "_stdcall", "__fastcall", "_fastcall", "WINAPI", "CALLBACK", "APIENTRY", "PASCAL", "far", "__far", "near" };
const inline_words = [_][]const u8{ "inline", "__inline", "_inline", "__forceinline" };

fn among(w: []const u8, list: []const []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, w, x)) return true;
    return false;
}

const Pass = struct {
    arena: std.mem.Allocator,
    src: *const Source,
    functions_ok: bool,
    out: *std.ArrayList(Item),
    toks: std.ArrayList(Tok) = .empty,
    start: ?u32 = null, // the statement's first token
    paren: u16 = 0,
    depth: u32 = 0, // braces
    in_fn: bool = false,

    fn text(p: *const Pass, t: Tok) []const u8 {
        return p.src.code[t.lo..t.hi];
    }
    fn isPunct(p: *const Pass, t: Tok, c: u8) bool {
        return t.kind == .punct and p.src.code[t.lo] == c;
    }

    /// The code of an active region.
    fn feed(p: *Pass, lo: usize, hi: usize) !void {
        const c = p.src.code;
        var i = lo;
        while (i < hi) {
            const ch = c[i];
            if (isSpace(ch)) {
                i += 1;
                continue;
            }
            if (p.depth > 0) {
                if (ch == '{') p.depth += 1;
                if (ch == '}') {
                    p.depth -= 1;
                    if (p.depth == 0) {
                        if (p.in_fn) {
                            try p.function();
                            p.reset();
                        }
                    }
                }
                i += 1;
                continue;
            }
            if (p.start == null) p.start = @intCast(i);
            if (isIdentStart(ch)) {
                var j = i + 1;
                while (j < hi and isIdent(c[j])) j += 1;
                try p.toks.append(p.arena, .{ .lo = @intCast(i), .hi = @intCast(j), .kind = .ident, .paren = p.paren });
                i = j;
                continue;
            }
            if (std.ascii.isDigit(ch)) {
                var j = i + 1;
                while (j < hi and (isIdent(c[j]) or c[j] == '.')) j += 1;
                try p.toks.append(p.arena, .{ .lo = @intCast(i), .hi = @intCast(j), .kind = .num, .paren = p.paren });
                i = j;
                continue;
            }
            switch (ch) {
                '(' => {
                    try p.push(i);
                    p.paren += 1;
                },
                ')' => {
                    if (p.paren > 0) p.paren -= 1;
                    try p.push(i);
                },
                ';' => if (p.paren == 0 and !p.knr()) {
                    try p.data(@intCast(i + 1));
                    p.reset();
                } else try p.push(i),
                '{' => if (p.paren == 0) {
                    const fun = !p.hasEq() and p.toks.items.len > 0 and (p.isPunct(p.toks.getLast(), ')') or (p.isPunct(p.toks.getLast(), ';') and p.knrHead()));
                    p.depth = 1;
                    p.in_fn = fun;
                    if (!fun) try p.toks.append(p.arena, .{ .lo = @intCast(i), .hi = @intCast(i + 1), .kind = .braces, .paren = 0 });
                } else try p.push(i),
                '}' => {}, // unbalanced: ignored
                else => try p.push(i),
            }
            i += 1;
        }
    }

    fn push(p: *Pass, i: usize) !void {
        try p.toks.append(p.arena, .{ .lo = @intCast(i), .hi = @intCast(i + 1), .kind = .punct, .paren = p.paren });
    }

    fn reset(p: *Pass) void {
        p.toks.clearRetainingCapacity();
        p.start = null;
        p.paren = 0;
        p.in_fn = false;
    }

    fn hasEq(p: *const Pass) bool {
        for (p.toks.items) |t| if (t.paren == 0 and p.isPunct(t, '=')) return true;
        return false;
    }

    /// The first parenthesis at the statement's level that is no `__declspec(...)`: its index and its `)`.
    fn firstGroup(p: *const Pass, toks: []const Tok) ?struct { open: usize, close: usize } {
        var k: usize = 0;
        while (k < toks.len) : (k += 1) {
            if (toks[k].paren != 0 or !p.isPunct(toks[k], '(')) continue;
            var close = k + 1;
            while (close < toks.len and !(toks[close].paren == 0 and p.isPunct(toks[close], ')'))) close += 1;
            if (k > 0 and toks[k - 1].kind == .ident and among(p.text(toks[k - 1]), &.{ "__declspec", "__attribute__" })) {
                k = close;
                continue;
            }
            return .{ .open = k, .close = close };
        }
        return null;
    }

    /// A K&R definition's head so far: `name(a, b)` followed by declarations of its parameters.
    fn knrHead(p: *const Pass) bool {
        const t = p.toks.items;
        const g = p.firstGroup(t) orelse return false;
        if (g.close + 1 >= t.len or t[g.close + 1].kind != .ident) return false;
        var idents: usize = 0;
        for (t[g.open + 1 .. g.close]) |x| {
            if (x.kind == .ident) idents += 1 else if (!p.isPunct(x, ',')) return false;
        }
        for (t[0..g.open]) |x| if (p.isPunct(x, '=')) return false;
        return idents > 0;
    }

    /// At a `;`: whether it ends a parameter declaration of a K&R head.
    fn knr(p: *const Pass) bool {
        return p.knrHead();
    }

    fn function(p: *Pass) !void {
        if (!p.functions_ok) return;
        const t = p.toks.items;
        for (t) |x| if (x.kind == .ident and among(p.text(x), &inline_words)) return;
        const g = p.firstGroup(t) orelse return;
        const name = p.declaratorName(t, g.open, g.close) orelse return;
        const s = p.start.?;
        const cm = p.src.ownAbove(s) orelse return; // no address comment: the Rust dcp's L.src error
        const b = p.src.body(cm);
        var buf: [16]Addr = undefined;
        const la = leadAddrs(b, &buf);
        var item: Item = .{ .name = name, .kind = .function, .line = p.src.lineOf(s), .comment = p.src.lineOf(cm.start), .static = p.hasWord(t[0..g.open], "static"), .addrs = &.{} };
        if (la.n > 0) {
            item.addrs = try p.arena.dupe(Addr, buf[0..la.n]);
            item.what = squeeze(p.arena, std.mem.trimStart(u8, std.mem.trim(u8, b[la.end..], " \t\r\n"), ",")) catch "";
        } else if (unlinked(b)) |why| {
            item.kind = .removed;
            item.what = try squeeze(p.arena, why);
        } else return;
        try p.out.append(p.arena, item);
    }

    fn hasWord(p: *const Pass, toks: []const Tok, w: []const u8) bool {
        for (toks) |x| if (x.kind == .ident and std.mem.eql(u8, p.text(x), w)) return true;
        return false;
    }

    /// The name a declarator with a parenthesis at `open` declares: `(*name)(...)`, else the name before it.
    fn declaratorName(p: *const Pass, t: []const Tok, open: usize, close: usize) ?[]const u8 {
        var k = open + 1;
        while (k < close and t[k].kind == .ident and among(p.text(t[k]), &call_conv)) k += 1;
        if (k < close and p.isPunct(t[k], '*')) {
            while (k < close and (p.isPunct(t[k], '*') or (t[k].kind == .ident and among(p.text(t[k]), &.{ "const", "volatile" })))) k += 1;
            if (k < close and t[k].kind == .ident) return p.text(t[k]);
            return null;
        }
        if (open > 0 and t[open - 1].kind == .ident and !among(p.text(t[open - 1]), &keywords)) return p.text(t[open - 1]);
        return null;
    }

    /// Whether the declarator of these tokens is a function's (a prototype): a parenthesis not of `(*name)`.
    /// (`(*f(int))(int)` declares a function returning a pointer.)
    fn isFunctionDeclarator(p: *const Pass, t: []const Tok, open: usize, close: usize) bool {
        var k = open + 1;
        while (k < close and t[k].kind == .ident and among(p.text(t[k]), &call_conv)) k += 1;
        if (!(k < close and p.isPunct(t[k], '*'))) return true;
        while (k < close and (p.isPunct(t[k], '*') or (t[k].kind == .ident and among(p.text(t[k]), &.{ "const", "volatile" })))) k += 1;
        return k + 1 < close and t[k].kind == .ident and p.isPunct(t[k + 1], '(');
    }

    /// A statement at file scope ending at `end` (after its `;`): its data declarators with their addresses.
    fn data(p: *Pass, end: u32) !void {
        const t = p.toks.items;
        if (t.len == 0) return;
        if (p.hasWord(t, "typedef")) return;
        const is_extern = p.hasWord(t, "extern");
        const is_static = p.hasWord(t, "static");
        var names: std.ArrayList(struct { name: []const u8, init: bool }) = .empty;
        var a: usize = 0;
        while (a < t.len) {
            var b = a;
            while (b < t.len and !(t[b].paren == 0 and p.isPunct(t[b], ','))) b += 1;
            const part = t[a..b];
            a = b + 1;
            var eq = part.len;
            for (part, 0..) |x, k| if (x.paren == 0 and p.isPunct(x, '=')) {
                eq = k;
                break;
            };
            const decl = part[0..eq];
            if (p.firstGroup(decl)) |g| {
                if (p.isFunctionDeclarator(decl, g.open, g.close)) continue;
                const n = p.declaratorName(decl, g.open, g.close) orelse continue;
                try names.append(p.arena, .{ .name = n, .init = eq < part.len });
                continue;
            }
            var last: ?usize = null;
            for (decl, 0..) |x, k| {
                if (x.paren == 0 and p.isPunct(x, '[')) break;
                if (x.kind == .ident) last = k;
            }
            const k = last orelse continue;
            const n = p.text(decl[k]);
            if (among(n, &keywords)) continue;
            if (k > 0 and decl[k - 1].kind == .ident and among(p.text(decl[k - 1]), &.{ "struct", "union", "enum" })) continue;
            try names.append(p.arena, .{ .name = n, .init = eq < part.len });
        }
        if (names.items.len == 0) return;
        const s = p.start.?;
        const at = p.attach(s, end);
        const per = try assign(p.arena, at.addrs, names.items.len);
        for (names.items, per) |n, ad| {
            if (ad.len == 0) continue;
            try p.out.append(p.arena, .{
                .name = n.name,
                .kind = if (is_extern and !n.init) .extern_data else .data,
                .line = p.src.lineOf(s),
                .comment = at.line,
                .static = is_static,
                .addrs = ad,
            });
        }
    }

    /// The address comment of a statement s..i: one on its first line or right after its `;` (not behind a later
    /// statement), else one directly above it.
    fn attach(p: *const Pass, s: u32, i: u32) struct { addrs: []const Addr, line: u32 } {
        const src = p.src;
        const eol = std.mem.indexOfScalarPos(u8, src.code, s, '\n');
        var after: usize = i;
        while (after < src.text.len and (src.text[after] == ' ' or src.text[after] == '\t')) after += 1;
        var buf: [16]Addr = undefined;
        var k = src.commentFrom(s);
        while (k < src.comments.len) : (k += 1) {
            const cs = src.comments[k].start;
            const first_line = eol == null or cs < eol.?;
            if (!(first_line or (i <= cs and cs <= after))) {
                if (cs > after) break;
                continue;
            }
            if (cs >= i and std.mem.indexOfScalar(u8, src.code[i..cs], ';') != null) continue;
            const la = leadAddrs(src.body(src.comments[k]), &buf);
            if (la.n > 0) return .{ .addrs = p.arena.dupe(Addr, buf[0..la.n]) catch &.{}, .line = src.lineOf(cs) };
        }
        if (src.ownAbove(s)) |c| {
            const la = leadAddrs(src.body(c), &buf);
            if (la.n > 0) return .{ .addrs = p.arena.dupe(Addr, buf[0..la.n]) catch &.{}, .line = src.lineOf(c.start) };
        }
        return .{ .addrs = &.{}, .line = 0 };
    }

    /// An object-like `#define` of one line with an address comment on its line that is a view.
    fn view(p: *Pass, d: Directive, rest: []const u8) !void {
        const name = ident(rest) orelse return;
        const after = std.mem.indexOf(u8, rest, name).? + name.len;
        if (after < rest.len and rest[after] == '(') return; // function-like
        const b = std.mem.trim(u8, rest[after..], " \t\r\n\x0b\x0c");
        if (b.len == 0 or std.mem.indexOfScalar(u8, b, '\n') != null) return;
        const src = p.src;
        const line_end = std.mem.indexOfScalarPos(u8, src.text, d.start, '\n') orelse src.text.len;
        var buf: [16]Addr = undefined;
        var k = src.commentFrom(d.start);
        const addrs = while (k < src.comments.len and src.comments[k].start < line_end) : (k += 1) {
            const la = leadAddrs(src.body(src.comments[k]), &buf);
            if (la.n > 0) break try p.arena.dupe(Addr, buf[0..la.n]);
        } else return;
        const v = viewOf(b) orelse return;
        try p.out.append(p.arena, .{ .name = name, .kind = .view, .line = src.lineOf(d.start), .comment = src.lineOf(d.start), .static = false, .addrs = addrs, .container = v.container, .offset = v.offset });
    }
};

/// `a  b\n c` -> `a b c`
fn squeeze(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.tokenizeAny(u8, s, " \t\r\n");
    while (it.next()) |w| {
        if (out.items.len > 0) try out.append(arena, ' ');
        try out.appendSlice(arena, w);
    }
    return out.items;
}

/// A comment's addresses over n declarators: one declarator takes them all; else each target's list must hold n.
fn assign(arena: std.mem.Allocator, addrs: []const Addr, n: usize) ![]const []const Addr {
    const out = try arena.alloc([]const Addr, n);
    if (n == 1) {
        out[0] = addrs;
        return out;
    }
    for (out) |*o| o.* = &.{};
    var groups: std.ArrayList(?[]const u8) = .empty;
    for (addrs) |a| if (for (groups.items) |g| {
        if (eqlOpt(g, a.target)) break false;
    } else true) try groups.append(arena, a.target);
    for (groups.items) |g| {
        var c: usize = 0;
        for (addrs) |a| if (eqlOpt(g, a.target)) {
            c += 1;
        };
        if (c != n) return out;
    }
    for (out, 0..) |*o, j| {
        const per = try arena.alloc(Addr, groups.items.len);
        for (groups.items, per) |g, *x| {
            var c: usize = 0;
            for (addrs) |a| if (eqlOpt(g, a.target)) {
                if (c == j) x.* = a;
                c += 1;
            };
        }
        o.* = per;
    }
    return out;
}

fn eqlOpt(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}

/// A view's body: `(*(T)((char *)&C + N))` (also `(unsigned char *)`, without `&`), `(*(T)&C)`, `C`.
fn viewOf(b: []const u8) ?struct { container: []const u8, offset: u32 } {
    var c = Cursor{ .s = b };
    if (c.s.len > 0 and isIdentStart(c.s[0])) {
        const n = ident(c.s).?;
        return if (n.len == c.s.len) .{ .container = n, .offset = 0 } else null;
    }
    if (!c.eat("(") or !c.eat("*") or !c.typeParen()) return null;
    const mark = c.i;
    // (*(T)&C)
    if (c.eat("&")) {
        const n = c.ident() orelse return null;
        if (c.eat(")") and c.end()) return .{ .container = n, .offset = 0 };
        return null;
    }
    c.i = mark;
    // (*(T)((char *)&C + N))
    if (!c.eat("(") or !c.eat("(")) return null;
    _ = c.eat("unsigned") or c.eat("signed");
    if (!c.eat("char") or !c.eat("*") or !c.eat(")")) return null;
    _ = c.eat("&");
    const n = c.ident() orelse return null;
    if (!c.eat("+")) return null;
    c.ws();
    const a = c.i;
    while (c.i < c.s.len and isIdent(c.s[c.i])) c.i += 1;
    const off = number(c.s[a..c.i]) orelse return null;
    if (!c.eat(")") or !c.eat(")") or !c.end()) return null;
    return .{ .container = n, .offset = @intCast(off) };
}

const Cursor = struct {
    s: []const u8,
    i: usize = 0,
    fn ws(c: *Cursor) void {
        while (c.i < c.s.len and isSpace(c.s[c.i])) c.i += 1;
    }
    fn eat(c: *Cursor, w: []const u8) bool {
        c.ws();
        if (!std.mem.startsWith(u8, c.s[c.i..], w)) return false;
        if (isIdentStart(w[0]) and c.i + w.len < c.s.len and isIdent(c.s[c.i + w.len])) return false;
        c.i += w.len;
        return true;
    }
    fn ident(c: *Cursor) ?[]const u8 {
        c.ws();
        const n = identAt(c.s[c.i..]) orelse return null;
        c.i += n.len;
        return n;
    }
    fn end(c: *Cursor) bool {
        c.ws();
        return c.i == c.s.len;
    }
    /// `(type)`: a parenthesis holding at most one level of parentheses.
    fn typeParen(c: *Cursor) bool {
        if (!c.eat("(")) return false;
        var depth: usize = 1;
        while (c.i < c.s.len) : (c.i += 1) {
            if (c.s[c.i] == '(') {
                depth += 1;
                if (depth > 2) return false;
            } else if (c.s[c.i] == ')') {
                depth -= 1;
                if (depth == 0) {
                    c.i += 1;
                    return true;
                }
            }
        }
        return false;
    }
};

pub fn identAt(s: []const u8) ?[]const u8 {
    if (s.len == 0 or !isIdentStart(s[0])) return null;
    var i: usize = 1;
    while (i < s.len and isIdent(s[i])) i += 1;
    return s[0..i];
}

/// A target's compiles of the project's files: the units in name order, each with the headers it includes (`#include
/// "x.h"`: the including file's directory, then include/), each header read where the first unit includes it first,
/// then the headers no unit includes, alone.
const Walk = struct {
    arena: std.mem.Allocator,
    files: *const std.StringHashMapUnmanaged(usize), // rel -> index of sources
    sources: []const Source,
    scanned: []bool, // per source: read for this target
    items: []std.ArrayList(Item), // per source

    fn include(w: *Walk, from: []const u8, rest: []const u8) ?usize {
        const t = std.mem.trim(u8, rest, " \t\r\n");
        if (t.len < 2 or t[0] != '"') return null;
        const name = t[1 .. std.mem.indexOfScalarPos(u8, t, 1, '"') orelse return null];
        const dir = from[0 .. std.mem.lastIndexOfScalar(u8, from, '/') orelse 0];
        for ([_][]const u8{ dir, "include" }) |d| {
            const rel = normalize(w.arena, d, name) catch return null;
            if (w.files.get(rel)) |k| return k;
        }
        return null;
    }

    /// A file's directives and, with `pass`, its code; a header it includes is read the first time with a pass of
    /// its own, after that for its macros only.
    fn file(w: *Walk, k: usize, m: *Macros, pass: ?*Pass, depth: usize) !void {
        const src = &w.sources[k];
        const Level = struct { parent: bool, active: bool, taken: bool };
        var stack: std.ArrayList(Level) = .empty;
        var active = true;
        var pos: usize = 0;
        for (src.directives) |d| {
            if (active) if (pass) |p| try p.feed(pos, d.start);
            pos = d.end;
            const dl = parseDirective(src.code[d.start..d.end]);
            const kw = dl.keyword;
            const rest = try continued(w.arena, dl.rest);
            if (std.mem.eql(u8, kw, "if") or std.mem.eql(u8, kw, "ifdef") or std.mem.eql(u8, kw, "ifndef")) {
                const v: ?i64 = if (!active) 0 else if (std.mem.eql(u8, kw, "if")) condition(m, rest) else blk: {
                    const n = ident(rest) orelse break :blk null;
                    const def = m.isDefined(n);
                    break :blk if (kw.len == 6) (if (def) |x| 1 - x else null) else def;
                };
                try stack.append(w.arena, .{ .parent = active, .active = active and v != @as(?i64, 0), .taken = v != null and v.? != 0 });
                active = stack.getLast().active;
            } else if (std.mem.eql(u8, kw, "elif")) {
                if (stack.items.len == 0) continue;
                const top = &stack.items[stack.items.len - 1];
                const v: ?i64 = if (!top.parent or top.taken) 0 else condition(m, rest);
                top.active = top.parent and !top.taken and v != @as(?i64, 0);
                top.taken = top.taken or (v != null and v.? != 0);
                active = top.active;
            } else if (std.mem.eql(u8, kw, "else")) {
                if (stack.items.len == 0) continue;
                const top = &stack.items[stack.items.len - 1];
                top.active = top.parent and !top.taken;
                top.taken = true;
                active = top.active;
            } else if (std.mem.eql(u8, kw, "endif")) {
                if (stack.items.len == 0) continue;
                active = stack.pop().?.parent;
            } else if (!active) {
                continue;
            } else if (std.mem.eql(u8, kw, "define")) {
                const n = ident(rest) orelse continue;
                const after = std.mem.indexOf(u8, rest, n).? + n.len;
                const fl = after < rest.len and rest[after] == '(';
                try m.own.put(w.arena, n, if (fl) "" else rest[after..]);
                if (pass) |p| if (p.depth == 0) try p.view(d, dl.rest);
            } else if (std.mem.eql(u8, kw, "undef")) {
                if (ident(rest)) |n| try m.own.put(w.arena, n, null);
            } else if (std.mem.eql(u8, kw, "include") and depth < 32) {
                const raw = src.text[d.start..d.end]; // the code blanks the quoted name
                const h = w.include(src.rel, raw[(std.mem.indexOf(u8, raw, "include") orelse continue) + 7 ..]) orelse continue;
                if (w.scanned[h]) {
                    try w.file(h, m, null, depth + 1);
                } else {
                    w.scanned[h] = true;
                    var hp: Pass = .{ .arena = w.arena, .src = &w.sources[h], .functions_ok = false, .out = &w.items[h] };
                    try w.file(h, m, &hp, depth + 1);
                }
            }
        }
        if (active) if (pass) |p| try p.feed(pos, src.code.len);
    }
};

/// `dir/name` with `.` and `..` resolved.
fn normalize(arena: std.mem.Allocator, dir: []const u8, name: []const u8) ![]const u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeAny(u8, dir, "/\\");
    while (it.next()) |c| try parts.append(arena, c);
    it = std.mem.tokenizeAny(u8, name, "/\\");
    while (it.next()) |c| {
        if (std.mem.eql(u8, c, ".")) continue;
        if (std.mem.eql(u8, c, "..") and parts.items.len > 0) {
            _ = parts.pop();
            continue;
        }
        try parts.append(arena, c);
    }
    return std.mem.join(arena, "/", parts.items);
}

/// A directive's text with its `\` line continuations joined.
fn continued(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    if (std.mem.indexOfScalar(u8, s, '\\') == null) return s;
    const out = try arena.dupe(u8, s);
    var i: usize = 0;
    while (i < out.len) : (i += 1) if (out[i] == '\\') {
        var j = i + 1;
        if (j < out.len and out[j] == '\r') j += 1;
        if (j < out.len and out[j] == '\n') @memset(out[i .. j + 1], ' ');
    };
    return out;
}

// ------------------------------------------------------------------------------------------------ the project

pub const TargetView = struct {
    name: []const u8,
    defines: []const []const u8, // the /D every unit of the target compiles with
    units: []const []const u8, // the files the target's build compiles (project-relative, `/`)
};

/// A unit file of the Rust dcp's convention: src/<unit>.c.
fn unitFile(rel: []const u8) bool {
    const r = std.mem.cutPrefix(u8, rel, "src/") orelse return false;
    return std.mem.endsWith(u8, r, ".c") and std.mem.indexOfScalar(u8, r, '/') == null;
}

/// The project's sources lexed: src/**.c, src/**.h, include/**.h, sorted by path.
pub fn readSources(arena: std.mem.Allocator, io: std.Io, root: []const u8) ![]Source {
    var files: std.ArrayList([]const u8) = .empty;
    for ([_][]const u8{ "src", "include" }) |top| {
        const path = try std.fmt.allocPrint(arena, "{s}/{s}", .{ root, top });
        var dir = std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true }) catch continue;
        defer dir.close(io);
        var w = try dir.walk(arena);
        defer w.deinit(io);
        while (try w.next(io)) |e| {
            if (e.kind != .file) continue;
            const c = std.ascii.endsWithIgnoreCase(e.path, ".c");
            const h = std.ascii.endsWithIgnoreCase(e.path, ".h");
            if (!(h or (c and std.mem.eql(u8, top, "src")))) continue;
            const rel = try std.fmt.allocPrint(arena, "{s}/{s}", .{ top, e.path });
            std.mem.replaceScalar(u8, rel, '\\', '/');
            try files.append(arena, rel);
        }
    }
    std.mem.sort([]const u8, files.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt);
    const out = try arena.alloc(Source, files.items.len);
    for (files.items, out) |rel, *s| {
        const text = try std.Io.Dir.cwd().readFileAlloc(io, try std.fmt.allocPrint(arena, "{s}/{s}", .{ root, rel }), arena, .unlimited);
        s.* = try Source.lex(arena, rel, text);
    }
    return out;
}

/// Each target's entries from the lexed sources (sorted by path).
pub fn resolve(arena: std.mem.Allocator, sources: []const Source, targets: []const TargetView) ![]const []const Entry {
    var files: std.StringHashMapUnmanaged(usize) = .empty;
    for (sources, 0..) |s, k| try files.put(arena, s.rel, k);
    const compiled = try arena.alloc(bool, sources.len); // by some target
    for (sources, compiled) |s, *c| c.* = for (targets) |t| {
        if (contains(t.units, s.rel)) break true;
    } else false;
    const per = try arena.alloc(std.ArrayList(Entry), targets.len);
    const read = try arena.alloc([]bool, targets.len);
    // a view is read where the first target reads its file (the Rust dcp's: the default target's model)
    const View = struct { item: Item, file: usize };
    var views: std.ArrayList(View) = .empty;
    const viewed = try arena.alloc(bool, sources.len);
    @memset(viewed, false);
    for (targets, per, read) |t, *l, *r| {
        l.* = .empty;
        var w: Walk = .{ .arena = arena, .files = &files, .sources = sources, .scanned = try arena.alloc(bool, sources.len), .items = try arena.alloc(std.ArrayList(Item), sources.len) };
        @memset(w.scanned, false);
        for (w.items) |*x| x.* = .empty;
        // the units, then the headers no unit includes
        for ([_]bool{ true, false }) |units| for (sources, 0..) |s, k| {
            const c = std.mem.endsWith(u8, s.rel, ".c");
            if (c != units or w.scanned[k]) continue;
            if (c and !contains(t.units, s.rel) and compiled[k]) continue;
            w.scanned[k] = true;
            var m: Macros = .{ .defines = t.defines };
            var p: Pass = .{ .arena = arena, .src = &sources[k], .functions_ok = c and (compiled[k] or unitFile(s.rel)), .out = &w.items[k] };
            try w.file(k, &m, &p, 0);
        };
        r.* = w.scanned;
        for (sources, 0..) |s, k| {
            if (!w.scanned[k]) continue;
            const first = !viewed[k];
            viewed[k] = true;
            for (w.items[k].items) |it| switch (it.kind) {
                .view => if (first) try views.append(arena, .{ .item = it, .file = k }),
                .removed => try l.append(arena, .{ .addr = 0, .name = it.name, .kind = .removed, .file = s.rel, .line = it.line, .comment = it.comment, .static = it.static, .what = it.what }),
                else => if (addressFor(it.addrs, t.name, targets[0].name)) |a|
                    try l.append(arena, .{ .addr = a, .name = it.name, .kind = it.kind, .file = s.rel, .line = it.line, .comment = it.comment, .static = it.static, .what = it.what }),
            };
        }
    }
    // the views: a container with an address (a static one of the view's unit first), the container's address plus
    // the offset; views of views in rounds
    for (targets, per, read) |t, *l, r| {
        var pending: std.ArrayList(usize) = .empty;
        for (views.items, 0..) |v, j| if (r[v.file] and addressFor(v.item.addrs, t.name, targets[0].name) != null) try pending.append(arena, j);
        while (pending.items.len > 0) {
            var rest: std.ArrayList(usize) = .empty;
            for (pending.items) |j| {
                const v = views.items[j];
                const file = sources[v.file].rel;
                const a = addressFor(v.item.addrs, t.name, targets[0].name).?;
                const ca = containerAt(l.items, v.item.container, file) orelse {
                    try rest.append(arena, j);
                    continue;
                };
                if (ca +% v.item.offset != a) continue; // the Rust dcp's L15
                try l.append(arena, .{ .addr = a, .name = v.item.name, .kind = .view, .file = file, .line = v.item.line, .comment = v.item.comment, .static = false });
            }
            if (rest.items.len == pending.items.len) break;
            pending = rest;
        }
        std.mem.sort(Entry, l.items, {}, struct {
            fn lt(_: void, a: Entry, b: Entry) bool {
                if (a.addr != b.addr) return a.addr < b.addr;
                if (a.kind != b.kind) return @backingInt(a.kind) < @backingInt(b.kind);
                return std.mem.lessThan(u8, a.file, b.file) or (std.mem.eql(u8, a.file, b.file) and a.line < b.line);
            }
        }.lt);
    }
    const out = try arena.alloc([]const Entry, targets.len);
    for (per, out) |l, *o| o.* = l.items;
    return out;
}

fn contains(list: []const []const u8, s: []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, x, s)) return true;
    return false;
}

/// A target's address of a comment's list: its own (`name:0x...`), or the default target's unprefixed one.
pub fn addressFor(addrs: []const Addr, target: []const u8, default: []const u8) ?u32 {
    for (addrs) |a| if (std.mem.eql(u8, a.target orelse default, target)) return a.addr;
    return null;
}

/// A view's container: the datum of that name with an address, a static one of the view's own unit first.
fn containerAt(entries: []const Entry, name: []const u8, file: []const u8) ?u32 {
    var global: ?u32 = null;
    for (entries) |e| {
        if ((e.kind != .data and e.kind != .extern_data and e.kind != .view) or !std.mem.eql(u8, e.name, name)) continue;
        if (e.static) {
            if (std.mem.eql(u8, unitOf(e.file), unitOf(file))) return e.addr;
        } else if (global == null) global = e.addr;
    }
    return global;
}

fn unitOf(file: []const u8) []const u8 {
    const b = file[(std.mem.lastIndexOfScalar(u8, file, '/') orelse 0)..];
    return b[0 .. std.mem.lastIndexOfScalar(u8, b, '.') orelse b.len];
}

// ------------------------------------------------------------------------------------------------ tests

const testing = std.testing;

fn scanText(a: std.mem.Allocator, rel: []const u8, text: []const u8, targets: []const TargetView) ![]const []const Entry {
    return resolve(a, &.{try Source.lex(a, rel, text)}, targets);
}

fn expectEntry(es: []const Entry, addr: u32, name: []const u8, kind: Kind) !void {
    for (es) |e| if (e.addr == addr and std.mem.eql(u8, e.name, name)) {
        try testing.expectEqual(kind, e.kind);
        return;
    };
    std.debug.print("no {s} at 0x{x}; entries:\n", .{ name, addr });
    for (es) |e| std.debug.print("  0x{x} {s} {s}\n", .{ e.addr, e.name, @tagName(e.kind) });
    return error.TestExpectedEqual;
}

test "comments: leading addresses, unlinked and removed" {
    var buf: [16]Addr = undefined;
    const r = leadAddrs(" 0x401000, server:0x10001000 / 0x402000, the helper", &buf);
    try testing.expectEqual(@as(usize, 3), r.n);
    try testing.expectEqualStrings("server", buf[1].target.?);
    try testing.expectEqual(@as(u32, 0x402000), buf[2].addr);
    try testing.expectEqualStrings(", the helper", " 0x401000, server:0x10001000 / 0x402000, the helper"[r.end..]);
    try testing.expectEqual(@as(usize, 1), leadAddrs("0x47d9e0..0x48e070", &buf).n);
    try testing.expectEqual(@as(usize, 0), leadAddrs(" ai.c -- 0x401000", &buf).n);
    try testing.expectEqual(@as(usize, 0), leadAddrs(" 0X401000", &buf).n);
    try testing.expectEqualStrings("dropped by the link", unlinked(" unlinked, dropped by the link ").?);
    try testing.expectEqualStrings("removed by /OPT:REF: its literal is first used here", unlinked(" removed by /OPT:REF: its literal is first used here ").?);
    try testing.expect(unlinked(" 0x401000, removed by /OPT:REF") == null);
    try testing.expect(unlinked(" removed later") == null);
    try testing.expect(unlinked(" unlinkedx") == null);
}

test "a unit: functions, data, statements of several declarators, K&R, views, removed" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text =
        \\#include "net.h"
        \\
        \\static int counter = 0;  /* 0x10002000 */
        \\extern int a, b;  /* 0x10002004, 0x10002008 */
        \\/* 0x10002010 */
        \\static const char *names[] = {
        \\    "x, y; /* 0x1 */",
        \\    "y",
        \\};
        \\int both;  /* tiny:0x1000200c, other:0x1000300c */
        \\int x1, f1(void), (*fp)(int);  /* 0x10002040, 0x10002044 */
        \\struct S { int a; } s1;  /* 0x10002048 */
        \\struct T { int b; };  /* 0x1000204c */
        \\int proto(int);  /* 0x10001100, a prototype names nothing */
        \\int (*proto2(int s))(int);  /* 0x10001104, nor does one returning a function pointer */
        \\#define cnt_View (*(int *)((char *)&counter + 0x4))  /* 0x10002004 */
        \\#define cnt_Whole (*(int *)&counter)  /* 0x10002000 */
        \\#define cnt_Alias counter  /* 0x10002000 */
        \\#define cnt_Bad (*(int *)((char *)&counter + 0x8))  /* 0x10002004 */
        \\#define SIZE 0x10  /* 0x10, the record size */
        \\
        \\/* 0x10001000, opens the socket */
        \\
        \\int NetOpen(int port)
        \\{
        \\    static int inner;  /* 0x10002050 */
        \\    if (port) { return 1; }
        \\    return 0;
        \\}
        \\
        \\static __inline int sq(int x)
        \\{
        \\    return x * x;
        \\}
        \\
        \\/* tiny:0x10001020, other:0x10001120, a helper
        \\   on two lines */
        \\int __stdcall helper(int x)
        \\{
        \\    return sq(x);
        \\}
        \\
        \\/* 0x10001040 */
        \\int knr(a, b)
        \\int a;
        \\char *b;
        \\{
        \\    return a;
        \\}
        \\
        \\/* unlinked, dropped by /OPT:REF */
        \\void unused(void)
        \\{
        \\}
        \\
        \\/* removed by /OPT:REF: nothing calls it */
        \\static void gone(void)
        \\{
        \\}
        \\
        \\/* a description, no address */
        \\void g(void)
        \\{
        \\}
        \\
        \\/* 0x10001060 */
        \\void (*signal(int s))(int)
        \\{
        \\    return 0;
        \\}
        \\
    ;
    const tv = [_]TargetView{ .{ .name = "tiny", .defines = &.{}, .units = &.{"src/net.c"} }, .{ .name = "other", .defines = &.{}, .units = &.{"src/net.c"} } };
    const per = try scanText(a, "src/net.c", text, &tv);
    const es = per[0];
    try expectEntry(es, 0x10002000, "counter", .data);
    try expectEntry(es, 0x10002004, "a", .extern_data);
    try expectEntry(es, 0x10002008, "b", .extern_data);
    try expectEntry(es, 0x10002010, "names", .data);
    try expectEntry(es, 0x1000200c, "both", .data);
    try expectEntry(es, 0x10002040, "x1", .data);
    try expectEntry(es, 0x10002044, "fp", .data);
    try expectEntry(es, 0x10002048, "s1", .data);
    try expectEntry(es, 0x10001000, "NetOpen", .function);
    try expectEntry(es, 0x10001020, "helper", .function);
    try expectEntry(es, 0x10001040, "knr", .function);
    try expectEntry(es, 0x10001060, "signal", .function);
    try expectEntry(es, 0x10002004, "cnt_View", .view);
    try expectEntry(es, 0x10002000, "cnt_Whole", .view);
    try expectEntry(es, 0x10002000, "cnt_Alias", .view);
    try expectEntry(es, 0, "unused", .removed);
    try expectEntry(es, 0, "gone", .removed);
    for (es) |e| {
        try testing.expect(!std.mem.eql(u8, e.name, "inner") and !std.mem.eql(u8, e.name, "proto") and !std.mem.eql(u8, e.name, "proto2") and !std.mem.eql(u8, e.name, "cnt_Bad"));
        try testing.expect(!std.mem.eql(u8, e.name, "sq") and !std.mem.eql(u8, e.name, "g") and !std.mem.eql(u8, e.name, "T") and !std.mem.eql(u8, e.name, "SIZE"));
    }
    try testing.expectEqual(@as(usize, 17), es.len);
    for (es) |e| if (std.mem.eql(u8, e.name, "NetOpen")) {
        try testing.expectEqual(@as(u32, 24), e.line);
        try testing.expectEqual(@as(u32, 22), e.comment);
        try testing.expectEqualStrings("opens the socket", e.what);
    };
    for (es) |e| if (std.mem.eql(u8, e.name, "helper")) try testing.expectEqualStrings("a helper on two lines", e.what);
    // the other target: its own addresses only (helper, both), the views of addresses it has none of
    try expectEntry(per[1], 0x10001120, "helper", .function);
    try expectEntry(per[1], 0x1000300c, "both", .data);
    try testing.expectEqual(@as(usize, 4), per[1].len); // helper, both, unused, gone
}

test "the targets' compiles: #if on the target's macros, the macros of the headers a unit includes, a header read once" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cm =
        \\#include "cfg.h"
        \\#include "cfg.h"
        \\#ifdef DCP_TARGET_server
        \\const int cm_Speed[] = {1, 2};  /* server:0x10004000 */
        \\#else
        \\const int cm_Speed[] = {1, 2, 0};  /* 0x403000 */
        \\#endif
        \\#if 0
        \\int dead;  /* 0x403100 */
        \\#elif defined(DCP_TARGET_exe) && !defined(NOPE)
        \\int live;  /* 0x403104 */
        \\#endif
        \\#ifdef CFG_DEFINED /* cfg.h's */
        \\int seen;  /* 0x403108 */
        \\#else
        \\int unseen;  /* 0x40310c */
        \\#endif
        \\#ifndef DCP_TARGET_server
        \\#define LOCAL 1
        \\#endif
        \\#if LOCAL == 1 && _MSC_VER >= 1200
        \\int local1;  /* 0x403110 */
        \\#endif
        \\#define MULTI(x) \
        \\    { x }
        \\
        \\/* 0x401200, server:0x10002000, runs */
        \\int cm_Run(void)
        \\{
        \\#ifdef DCP_TARGET_server
        \\    if (1) {
        \\#else
        \\    if (2) {
        \\#endif
        \\        return cm_Speed[0];
        \\    }
        \\    return 0;
        \\}
        \\
        \\#ifndef DCP_TARGET_server
        \\/* 0x401300, the exe's */
        \\void cm_Exe(void)
        \\{
        \\}
        \\#endif
        \\
    ;
    const cfg = "#ifndef CFG_H\n#define CFG_H\n#define CFG_DEFINED\nextern int cfg_X;  /* 0x403200, server:0x10004100 */\n#endif\n";
    const views = "#ifndef CFG_H\nextern int cfg_Alone;  /* 0x403300 */\n#endif\n";
    const srv = "/* server:0x10001000, thinks */\nint ai_Think(void)\n{\n    return 0;\n}\n";
    const sources = [_]Source{ try Source.lex(a, "include/cfg.h", cfg), try Source.lex(a, "include/other.h", views), try Source.lex(a, "src/cm.c", cm), try Source.lex(a, "src/srv/ai.c", srv) };
    const tv = [_]TargetView{
        .{ .name = "exe", .defines = &.{"DCP_TARGET_exe"}, .units = &.{"src/cm.c"} },
        .{ .name = "server", .defines = &.{"DCP_TARGET_server"}, .units = &.{ "src/cm.c", "src/srv/ai.c" } },
    };
    const per = try resolve(a, &sources, &tv);
    const exe = per[0];
    try expectEntry(exe, 0x403000, "cm_Speed", .data);
    try expectEntry(exe, 0x403104, "live", .data);
    try expectEntry(exe, 0x403108, "seen", .data);
    try expectEntry(exe, 0x403110, "local1", .data);
    try expectEntry(exe, 0x403200, "cfg_X", .extern_data);
    try expectEntry(exe, 0x403300, "cfg_Alone", .extern_data); // no unit includes other.h: read alone
    try expectEntry(exe, 0x401200, "cm_Run", .function);
    try expectEntry(exe, 0x401300, "cm_Exe", .function);
    try testing.expectEqual(@as(usize, 8), exe.len);
    const server = per[1];
    try expectEntry(server, 0x10004000, "cm_Speed", .data);
    try expectEntry(server, 0x10004100, "cfg_X", .extern_data);
    try expectEntry(server, 0x10002000, "cm_Run", .function);
    try expectEntry(server, 0x10001000, "ai_Think", .function);
    try testing.expectEqual(@as(usize, 4), server.len);
}
