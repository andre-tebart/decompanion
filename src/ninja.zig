//! The client's build as Ninja knows it, read from `ninja -t compdb` (every command with its directory, input and
//! output) and `ninja -t commands <output>` (the commands one target's image needs, the link last). Per target: the
//! link (LINK.EXE, its words, directory, the variables the command sets before it), the objects in link order, the
//! map file of /MAP; per object the compile (its command, directory, source file).
//!
//! A command is read the way Ninja runs it: its text goes to CreateProcess in the build directory, the words split
//! as CommandLineToArgvW splits them; `cmd /C "..."` is read through, and a command of segments (`&&`, `&`, `||`)
//! is the segment that runs the tool, its last occurrence; a launcher before CL.EXE (`python vc6cl.py ... --`) or
//! LINK.EXE (`cmake -E env NAME=VALUE ...`) stays part of the command. Every replay (client.zig) is the build's text
//! with only the words naming outputs replaced, so everything else stays byte for byte the client's.

const std = @import("std");

/// A word of a command line: its bytes in the text (lo..hi, quotes included) and its value.
pub const Tok = struct { lo: usize, hi: usize, v: []const u8 };

/// The words of a command line as CommandLineToArgvW splits it (white space outside quotes separates; `"`
/// toggles; 2n backslashes before a quote are n, 2n+1 are n and a literal quote), spans offset by `base`.
pub fn tokens(arena: std.mem.Allocator, s: []const u8, base: usize) ![]Tok {
    var out: std.ArrayList(Tok) = .empty;
    var i: usize = 0;
    while (true) {
        while (i < s.len and (s[i] == ' ' or s[i] == '\t')) i += 1;
        if (i >= s.len) break;
        const lo = i;
        // a word without quotes and backslashes is its text
        var e = i;
        while (e < s.len and s[e] != ' ' and s[e] != '\t' and s[e] != '"' and s[e] != '\\') e += 1;
        if (e == s.len or s[e] == ' ' or s[e] == '\t') {
            try out.append(arena, .{ .lo = base + lo, .hi = base + e, .v = s[lo..e] });
            i = e;
            continue;
        }
        var v: std.ArrayList(u8) = .empty;
        var q = false;
        while (i < s.len and (q or (s[i] != ' ' and s[i] != '\t'))) {
            if (s[i] == '\\') {
                var n: usize = 0;
                while (i + n < s.len and s[i + n] == '\\') n += 1;
                if (i + n < s.len and s[i + n] == '"') {
                    try v.appendNTimes(arena, '\\', n / 2);
                    if (n % 2 == 1) {
                        try v.append(arena, '"');
                        i += n + 1;
                    } else i += n;
                } else {
                    try v.appendNTimes(arena, '\\', n);
                    i += n;
                }
            } else if (s[i] == '"') {
                q = !q;
                i += 1;
            } else {
                try v.append(arena, s[i]);
                i += 1;
            }
        }
        try out.append(arena, .{ .lo = base + lo, .hi = base + i, .v = v.items });
    }
    return out.items;
}

/// A path's file name, lower case comparisons by the caller.
fn baseName(p: []const u8) []const u8 {
    const k = std.mem.lastIndexOfAny(u8, p, "/\\") orelse return p;
    return p[k + 1 ..];
}

/// The words of a command, read through `cmd /C <text>` (cmd takes the text after /C as written, without its
/// first and last quote when it starts with one).
pub fn words(arena: std.mem.Allocator, cmd: []const u8) ![]Tok {
    const t = try tokens(arena, cmd, 0);
    if (t.len >= 3 and (std.ascii.eqlIgnoreCase(baseName(t[0].v), "cmd") or std.ascii.eqlIgnoreCase(baseName(t[0].v), "cmd.exe")) and
        std.ascii.eqlIgnoreCase(t[1].v, "/c"))
    {
        const rest = cmd[t[2].lo..];
        if (rest.len > 0 and rest[0] == '"') {
            const end = std.mem.lastIndexOfScalar(u8, rest, '"').?;
            return tokens(arena, rest[1..if (end > 0) end else rest.len], t[2].lo + 1);
        }
        return tokens(arena, rest, t[2].lo);
    }
    return t;
}

fn isSep(t: Tok) bool {
    return std.mem.eql(u8, t.v, "&&") or std.mem.eql(u8, t.v, "&") or std.mem.eql(u8, t.v, "||") or std.mem.eql(u8, t.v, "|");
}

const Segment = struct { tool: usize, start: usize, end: usize }; // indexes into the words

/// The segment that runs the tool (CL.EXE or LINK.EXE: `name` without .exe), from the tool's last occurrence.
fn toolSegment(w: []const Tok, name: []const u8) ?Segment {
    var k = w.len;
    const tool = while (k > 0) {
        k -= 1;
        const b = baseName(w[k].v);
        if (std.ascii.eqlIgnoreCase(b, name) or (b.len == name.len + 4 and std.ascii.startsWithIgnoreCase(b, name) and std.ascii.eqlIgnoreCase(b[name.len..], ".exe"))) break k;
    } else return null;
    var end = tool + 1;
    while (end < w.len and !isSep(w[end])) end += 1;
    var start = tool;
    while (start > 0 and !isSep(w[start - 1])) start -= 1;
    return .{ .tool = tool, .start = start, .end = end };
}

/// A path as the build names it, absolute against `dir`, `\`, `.` and `..` resolved in the text.
pub fn abs(arena: std.mem.Allocator, dir: []const u8, p_in: []const u8) ![]const u8 {
    const p = std.mem.trim(u8, p_in, "\"");
    const absolute = (p.len >= 2 and p[1] == ':') or (p.len >= 2 and (p[0] == '/' or p[0] == '\\') and (p[1] == '/' or p[1] == '\\'));
    const full = if (absolute) p else try std.fmt.allocPrint(arena, "{s}\\{s}", .{ dir, p });
    var parts: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeAny(u8, full, "/\\");
    while (it.next()) |c| {
        if (std.mem.eql(u8, c, ".")) continue;
        if (std.mem.eql(u8, c, "..") and parts.items.len > 1 and !std.mem.eql(u8, parts.getLast(), "..")) {
            _ = parts.pop();
            continue;
        }
        try parts.append(arena, c);
    }
    const lead: []const u8 = if (full.len >= 2 and (full[0] == '/' or full[0] == '\\') and (full[1] == '/' or full[1] == '\\')) "\\\\" else "";
    return std.fmt.allocPrint(arena, "{s}{s}", .{ lead, try std.mem.join(arena, "\\", parts.items) });
}

/// Two paths (as `abs` gives them) name the same file.
pub fn samePath(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

/// An option's value: `/X<value>` or `-X<value>` for the prefix `x` (case-insensitive).
pub fn opt(t: []const u8, x: []const u8) ?[]const u8 {
    if (t.len <= x.len or (t[0] != '/' and t[0] != '-')) return null;
    if (!std.ascii.eqlIgnoreCase(t[1 .. 1 + x.len], x)) return null;
    return t[1 + x.len ..];
}

/// A NAME=VALUE word: the name is an identifier.
fn assignment(v: []const u8) ?Var {
    const eq = std.mem.indexOfScalar(u8, v, '=') orelse return null;
    if (eq == 0 or !(std.ascii.isAlphabetic(v[0]) or v[0] == '_')) return null;
    for (v[0..eq]) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_')) return null;
    return .{ .name = v[0..eq], .value = v[eq + 1 ..] };
}

// ------------------------------------------------------------------------------------------------ the model

pub const Var = struct { name: []const u8, value: []const u8 };

/// A compile of the build: one unit of a target.
pub const Unit = struct {
    /// the source file: project-relative with `/` ("src/net.c"; absolute when outside the project), and absolute as
    /// the compile names it
    file: []const u8,
    source: []const u8,
    /// the object: absolute, and as the command names it (compdb "output")
    object: []const u8,
    output: []const u8,
    /// the compile's directory and command as the build runs them
    dir: []const u8,
    command: []const u8,
    /// on the link line (else an input of a library the build makes: a library unit)
    linked: bool,
};

/// A target of the build: its image and its link.
pub const Target = struct {
    output: []const u8, // as the target names it
    image: []const u8, // absolute (/OUT)
    dir: []const u8, // the link's directory
    command: []const u8,
    linker: []const u8, // LINK.EXE as the command names it
    args: []const []const u8, // the words after LINK.EXE in its segment
    env: []const Var, // NAME=VALUE before LINK.EXE in its segment, and `set NAME=VALUE` segments before it
    map: ?[]const u8, // absolute, the link's /MAP
    units: []const Unit, // on the link line in its order, then those the image gets through a library the build makes
    inputs: []const []const u8, // every input of the link line in its order (absolute): objects, resources, libraries

    pub fn unit(t: Target, file: []const u8) ?Unit {
        for (t.units) |u| if (std.mem.eql(u8, u.file, file)) return u;
        return null;
    }
    /// The unit of a name: its file's stem.
    pub fn unitNamed(t: Target, name: []const u8) ?Unit {
        for (t.units) |u| if (std.ascii.eqlIgnoreCase(stem(u.file), name)) return u;
        return null;
    }
};

/// A unit's name: its file's stem.
pub fn stem(file: []const u8) []const u8 {
    const b = baseName(file);
    return b[0 .. std.mem.lastIndexOfScalar(u8, b, '.') orelse b.len];
}

const CompdbEntry = struct { directory: []const u8, command: []const u8, file: []const u8, output: []const u8 };
const Compdb = std.StringHashMapUnmanaged(CompdbEntry);

/// The compile of a compdb entry; null for a command that runs no CL.EXE.
fn compileOf(arena: std.mem.Allocator, root: []const u8, e: CompdbEntry) !?Unit {
    const w = try words(arena, e.command);
    _ = toolSegment(w, "cl") orelse return null;
    const source = try abs(arena, e.directory, e.file);
    const root_n = try abs(arena, root, ".");
    const file = if (source.len > root_n.len + 1 and std.ascii.startsWithIgnoreCase(source, root_n) and source[root_n.len] == '\\') blk: {
        const r = try arena.dupe(u8, source[root_n.len + 1 ..]);
        std.mem.replaceScalar(u8, r, '\\', '/');
        break :blk r;
    } else source;
    return .{
        .file = file,
        .source = source,
        .object = try abs(arena, e.directory, e.output),
        .output = e.output,
        .dir = try abs(arena, e.directory, "."),
        .command = e.command,
        .linked = false,
    };
}

/// A target from its commands (`ninja -t commands <output>`: the link is the last that runs LINK.EXE) and the compdb
/// entries of those commands.
fn targetOf(arena: std.mem.Allocator, root: []const u8, build_dir: []const u8, output: []const u8, commands: []const []const u8, compdb: Compdb, msg: *[]const u8) !Target {
    var c = commands.len;
    const link = while (c > 0) {
        c -= 1;
        if (toolSegment(try words(arena, commands[c]), "link") != null) break commands[c];
    } else {
        msg.* = try std.fmt.allocPrint(arena, "no command of `ninja -t commands {s}` runs LINK.EXE", .{output});
        return error.Build;
    };
    const w = try words(arena, link);
    const seg = toolSegment(w, "link").?;
    // `cmd /C "cd /D DIR && ..."`: the link runs in DIR
    var dir = try abs(arena, build_dir, ".");
    for (w[0..seg.start], 0..) |t, k| if (std.ascii.eqlIgnoreCase(t.v, "cd")) {
        var j = k + 1;
        if (j < seg.start and std.ascii.eqlIgnoreCase(w[j].v, "/d")) j += 1;
        if (j < seg.start and !isSep(w[j])) dir = try abs(arena, dir, w[j].v);
    };
    var env: std.ArrayList(Var) = .empty;
    // `set NAME=VALUE && ...` segments before the link's
    var k: usize = 0;
    while (k + 1 < seg.start) : (k += 1) {
        if ((k == 0 or isSep(w[k - 1])) and std.ascii.eqlIgnoreCase(w[k].v, "set")) if (assignment(w[k + 1].v)) |v| try env.append(arena, v);
    }
    // NAME=VALUE words before LINK.EXE in its segment (`cmake -E env ... LNKCRT_TIME=0x3f7a867a`); not an option's value
    for (w[seg.start..seg.tool], seg.start..) |t, j| {
        if (j > seg.start and std.mem.startsWith(u8, w[j - 1].v, "--")) continue;
        if (assignment(t.v)) |v| try env.append(arena, v);
    }
    var args: std.ArrayList([]const u8) = .empty;
    var inputs: std.ArrayList([]const u8) = .empty;
    var image: ?[]const u8 = null;
    var map: ?[]const u8 = null;
    for (w[seg.tool + 1 .. seg.end]) |t| {
        const v = t.v;
        try args.append(arena, v);
        if (v.len > 0 and v[0] == '@') {
            msg.* = try std.fmt.allocPrint(arena, "the link of {s} reads a response file ({s}): dcp reads the link line only", .{ output, v });
            return error.Build;
        }
        if (v.len > 0 and (v[0] == '/' or v[0] == '-')) {
            if (opt(v, "OUT:")) |x| image = try abs(arena, dir, x);
            if (opt(v, "MAP:")) |x| map = try abs(arena, dir, x);
            if (std.ascii.eqlIgnoreCase(v[1..], "MAP")) map = "";
            continue;
        }
        try inputs.append(arena, try abs(arena, dir, v));
    }
    const img = image orelse try abs(arena, dir, output);
    if (map) |m| if (m.len == 0) {
        map = try std.fmt.allocPrint(arena, "{s}.map", .{img[0 .. img.len - (baseName(img).len - stem(img).len)]});
    };

    // the units: the compdb entries of the target's commands, in link order, then the rest in the commands' order
    var units: std.ArrayList(Unit) = .empty;
    for (commands) |cmd| if (compdb.get(cmd)) |e| {
        if (try compileOf(arena, root, e)) |u| try units.append(arena, u);
    };
    // the link line's inputs by their paths (as `samePath` compares them: case-insensitive), the first of each
    var by_path: std.StringHashMapUnmanaged(usize) = .empty;
    for (inputs.items, 0..) |in, j| {
        const g = try by_path.getOrPut(arena, try std.ascii.allocLowerString(arena, in));
        if (!g.found_existing) g.value_ptr.* = j;
    }
    const at = try arena.alloc(usize, units.items.len);
    for (units.items, at) |*u, *a| {
        a.* = std.math.maxInt(usize);
        if (by_path.get(try std.ascii.allocLowerString(arena, u.object))) |j| {
            a.* = j;
            u.linked = true;
        }
    }
    const Ctx = struct { at: []usize };
    const order = try arena.alloc(usize, units.items.len);
    for (order, 0..) |*o, j| o.* = j;
    std.sort.insertion(usize, order, Ctx{ .at = at }, struct {
        fn lt(ctx: Ctx, a: usize, b: usize) bool {
            return ctx.at[a] < ctx.at[b] or (ctx.at[a] == ctx.at[b] and a < b);
        }
    }.lt);
    const sorted = try arena.alloc(Unit, units.items.len);
    for (order, sorted) |o, *s| s.* = units.items[o];
    for (sorted, 0..) |u, j| for (sorted[0..j]) |v| if (std.ascii.eqlIgnoreCase(stem(u.file), stem(v.file))) {
        msg.* = try std.fmt.allocPrint(arena, "{s} compiles {s} and {s}: one target's units have distinct names (a unit is its file's stem)", .{ output, v.file, u.file });
        return error.Build;
    };
    return .{
        .output = output,
        .image = img,
        .dir = dir,
        .command = link,
        .linker = w[seg.tool].v,
        .args = args.items,
        .env = env.items,
        .map = map,
        .units = sorted,
        .inputs = inputs.items,
    };
}

/// The targets from the texts Ninja gives: `ninja -t compdb` and, per output, `ninja -t commands <output>`.
pub fn model(arena: std.mem.Allocator, root: []const u8, build_dir: []const u8, compdb: []const u8, commands: []const []const u8, outputs: []const []const u8, msg: *[]const u8) ![]Target {
    const entries = std.json.parseFromSliceLeaky([]CompdbEntry, arena, compdb, .{ .ignore_unknown_fields = true }) catch |e| {
        msg.* = try std.fmt.allocPrint(arena, "ninja -t compdb: {s}", .{@errorName(e)});
        return error.Build;
    };
    // the entries by their commands (the first of each)
    var by_command: Compdb = .empty;
    for (entries) |e| if (e.command.len > 0) {
        const g = try by_command.getOrPut(arena, e.command);
        if (!g.found_existing) g.value_ptr.* = e;
    };
    const out = try arena.alloc(Target, outputs.len);
    for (outputs, commands, out) |o, text, *t| {
        var lines: std.ArrayList([]const u8) = .empty;
        var it = std.mem.tokenizeAny(u8, text, "\r\n");
        while (it.next()) |l| if (std.mem.trim(u8, l, " \t").len > 0) try lines.append(arena, l);
        t.* = try targetOf(arena, root, build_dir, o, lines.items, by_command, msg);
    }
    return out;
}

// ------------------------------------------------------------------------------------------------ a build's output

pub const Failure = struct { outputs: []const u8, log: []const u8 };

/// The commands a Ninja run names as failed (`FAILED: <outputs>`, the command line, its output up to the next
/// status line).
pub fn failures(arena: std.mem.Allocator, text: []const u8) ![]Failure {
    var lines: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| try lines.append(arena, std.mem.trimEnd(u8, l, "\r"));
    const ls = lines.items;
    var out: std.ArrayList(Failure) = .empty;
    var i: usize = 0;
    while (i < ls.len) {
        const outs = std.mem.cutPrefix(u8, ls[i], "FAILED: ") orelse {
            i += 1;
            continue;
        };
        var j = i + 2; // the command line follows
        var log: std.ArrayList(u8) = .empty;
        while (j < ls.len and !std.mem.startsWith(u8, ls[j], "FAILED: ") and !std.mem.startsWith(u8, ls[j], "ninja: ") and !status(ls[j])) : (j += 1) {
            if (log.items.len > 0) try log.append(arena, '\n');
            try log.appendSlice(arena, ls[j]);
        }
        try out.append(arena, .{ .outputs = std.mem.trim(u8, outs, " "), .log = std.mem.trimEnd(u8, log.items, "\n") });
        i = j;
    }
    return out.items;
}

/// `[3/10] ...`: Ninja's status line.
fn status(l: []const u8) bool {
    if (l.len < 2 or l[0] != '[') return false;
    var i: usize = 1;
    while (i < l.len and std.ascii.isDigit(l[i])) i += 1;
    return i > 1 and i < l.len and l[i] == '/';
}

/// Whether a failure names this output (as compdb names it).
pub fn names(f: Failure, output: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, f.outputs, ' ');
    while (it.next()) |o| {
        if (o.len != output.len) continue;
        for (o, output) |a, b| {
            const x = if (a == '/') '\\' else std.ascii.toLower(a);
            const y = if (b == '/') '\\' else std.ascii.toLower(b);
            if (x != y) break;
        } else return true;
    }
    return false;
}

// ------------------------------------------------------------------------------------------------ replays

/// A path as a word of a command line: quoted when it holds a space.
fn word(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    return if (std.mem.indexOfAny(u8, s, " \t") != null) std.fmt.allocPrint(arena, "\"{s}\"", .{s}) else s;
}

const Edit = struct { lo: usize, hi: usize, s: []const u8 };

fn splice(arena: std.mem.Allocator, text: []const u8, edits: []Edit) ![]const u8 {
    std.sort.insertion(Edit, edits, {}, struct {
        fn lt(_: void, a: Edit, b: Edit) bool {
            return a.lo < b.lo or (a.lo == b.lo and a.hi < b.hi);
        }
    }.lt);
    var out: std.ArrayList(u8) = .empty;
    var at: usize = 0;
    for (edits) |e| {
        try out.appendSlice(arena, text[at..e.lo]);
        try out.appendSlice(arena, e.s);
        at = e.hi;
    }
    try out.appendSlice(arena, text[at..]);
    return out.items;
}

fn lowerFwd(arena: std.mem.Allocator, s: []const u8) ![]u8 {
    const o = try std.ascii.allocLowerString(arena, s);
    std.mem.replaceScalar(u8, o, '\\', '/');
    return o;
}

/// The unit's compile for a replay: its object written to `obj` (every word that names the object: /Fo, a
/// launcher's depfile), and with `src` (absolute) another text in place of the unit's file, the file's directory
/// first among the /I (its quoted includes). Everything else is the build's text.
pub fn compileCommand(arena: std.mem.Allocator, u: Unit, src: ?[]const u8, obj: []const u8) ![]const u8 {
    const w = try words(arena, u.command);
    const seg = toolSegment(w, "cl") orelse return error.NoCompiler;
    const source = for (w[seg.tool + 1 .. seg.end]) |t| {
        if (samePath(try abs(arena, u.dir, t.v), u.source)) break t;
    } else return error.NoSource;
    const out_fwd = try lowerFwd(arena, u.output);
    var edits: std.ArrayList(Edit) = .empty;
    for (w) |t| {
        const raw = u.command[t.lo..t.hi];
        const l = try lowerFwd(arena, raw);
        const i = std.mem.indexOf(u8, l, out_fwd) orelse continue;
        const new = try std.fmt.allocPrint(arena, "{s}{s}{s}", .{ raw[0..i], obj, raw[i + out_fwd.len ..] });
        const quoted = if (std.mem.indexOfScalar(u8, raw, '"') == null) try word(arena, new) else new;
        try edits.append(arena, .{ .lo = t.lo, .hi = t.hi, .s = quoted });
    }
    if (src) |s| {
        const d = u.source[0 .. std.mem.lastIndexOfScalar(u8, u.source, '\\') orelse 0];
        const inc = try word(arena, try std.fmt.allocPrint(arena, "/I{s}", .{d}));
        const first_i = for (w[seg.tool + 1 .. seg.end]) |t| {
            if (opt(t.v, "I") != null) break t;
        } else null;
        if (first_i) |t| {
            try edits.append(arena, .{ .lo = t.lo, .hi = t.lo, .s = try std.fmt.allocPrint(arena, "{s} ", .{inc}) });
        } else try edits.append(arena, .{ .lo = source.lo, .hi = source.lo, .s = try std.fmt.allocPrint(arena, "{s} ", .{inc}) });
        try edits.append(arena, .{ .lo = source.lo, .hi = source.hi, .s = try word(arena, s) });
    }
    return splice(arena, u.command, edits.items);
}

/// A macro the compile defines before the source's first line.
pub const Define = struct { name: []const u8, value: []const u8 };

/// The compile's macros: VC6 CL.EXE's own (_MSC_VER, _WIN32, _M_IX86, _MT / _DLL / _DEBUG by /MT, /MD, /MTd, /MDd,
/// __cplusplus for C++) and the command line's (`/DNAME`, `/D NAME=VALUE`; a later `/UNAME` drops one).
pub fn defines(arena: std.mem.Allocator, u: Unit) ![]Define {
    const w = try words(arena, u.command);
    const seg = toolSegment(w, "cl") orelse return &.{};
    var out: std.ArrayList(Define) = .empty;
    try out.appendSlice(arena, &.{ .{ .name = "_MSC_VER", .value = "1200" }, .{ .name = "_WIN32", .value = "1" }, .{ .name = "_M_IX86", .value = "600" }, .{ .name = "_INTEGRAL_MAX_BITS", .value = "64" } });
    const ext = std.fs.path.extension(u.source);
    var cpp = std.ascii.eqlIgnoreCase(ext, ".cpp") or std.ascii.eqlIgnoreCase(ext, ".cxx") or std.ascii.eqlIgnoreCase(ext, ".cc");
    var k = seg.tool + 1;
    while (k < seg.end) : (k += 1) {
        const t = w[k].v;
        if (t.len == 3 and (t[0] == '/' or t[0] == '-') and std.mem.eql(u8, t[1..], "TP")) cpp = true;
        if (t.len >= 3 and (t[0] == '/' or t[0] == '-') and (std.mem.eql(u8, t[1..], "MT") or std.mem.eql(u8, t[1..], "MTd") or std.mem.eql(u8, t[1..], "MD") or std.mem.eql(u8, t[1..], "MDd"))) {
            try out.append(arena, .{ .name = "_MT", .value = "1" });
            if (t[2] == 'D') try out.append(arena, .{ .name = "_DLL", .value = "1" });
            if (t[t.len - 1] == 'd') try out.append(arena, .{ .name = "_DEBUG", .value = "1" });
        }
        if (t.len < 2 or (t[0] != '/' and t[0] != '-') or (t[1] != 'D' and t[1] != 'U')) continue;
        var v = t[2..];
        if (v.len == 0 and k + 1 < seg.end) {
            k += 1;
            v = w[k].v;
        }
        const eq = std.mem.indexOfAny(u8, v, "=#") orelse v.len;
        const name = v[0..eq];
        var n: usize = 0;
        for (out.items) |d| {
            if (std.mem.eql(u8, d.name, name)) continue;
            out.items[n] = d;
            n += 1;
        }
        out.items.len = n;
        if (t[1] == 'D') try out.append(arena, .{ .name = name, .value = if (eq < v.len) v[eq + 1 ..] else "1" });
    }
    if (cpp) try out.append(arena, .{ .name = "__cplusplus", .value = "1" });
    return out.items;
}

/// The target's link for a replay: /OUT, /MAP, /IMPLIB and /PDB in `out_dir` (/MAP added when the link has none);
/// none of these changes the image. (the command, the image, the map)
pub fn linkCommand(arena: std.mem.Allocator, t: Target, out_dir: []const u8) !struct { command: []const u8, image: []const u8, map: []const u8 } {
    const w = try words(arena, t.command);
    const seg = toolSegment(w, "link") orelse return error.NoLinker;
    const name = baseName(t.image);
    const image = try std.fmt.allocPrint(arena, "{s}\\{s}", .{ out_dir, name });
    const map = try std.fmt.allocPrint(arena, "{s}\\{s}.map", .{ out_dir, stem(name) });
    var edits: std.ArrayList(Edit) = .empty;
    var has_map = false;
    for (w[seg.tool + 1 .. seg.end]) |tok| {
        const v = tok.v;
        if (v.len < 2 or (v[0] != '/' and v[0] != '-')) continue;
        const new: ?[]const u8 = if (opt(v, "OUT:") != null)
            try std.fmt.allocPrint(arena, "/OUT:{s}", .{image})
        else if (opt(v, "MAP:") != null or std.ascii.eqlIgnoreCase(v[1..], "MAP")) blk: {
            has_map = true;
            break :blk try std.fmt.allocPrint(arena, "/MAP:{s}", .{map});
        } else if (opt(v, "IMPLIB:")) |x|
            try std.fmt.allocPrint(arena, "/IMPLIB:{s}\\{s}", .{ out_dir, baseName(x) })
        else if (opt(v, "PDB:")) |x|
            try std.fmt.allocPrint(arena, "/PDB:{s}\\{s}", .{ out_dir, baseName(x) })
        else
            null;
        if (new) |n| try edits.append(arena, .{ .lo = tok.lo, .hi = tok.hi, .s = try word(arena, n) });
    }
    if (!has_map) try edits.append(arena, .{ .lo = w[seg.tool].hi, .hi = w[seg.tool].hi, .s = try std.fmt.allocPrint(arena, " {s}", .{try word(arena, try std.fmt.allocPrint(arena, "/MAP:{s}", .{map}))}) });
    return .{ .command = try splice(arena, t.command, edits.items), .image = image, .map = map };
}

// ------------------------------------------------------------------------------------------------ tests

const testing = std.testing;

/// A CMake build of two units (through a launcher with a depfile) and a library unit, the exe linked through
/// `cmd /C "cd . && cmake -E env ... LINK.EXE ..."`, its .res and libraries.
fn canned(a: std.mem.Allocator) !struct { compdb: []const u8, commands: []const u8 } {
    const cl = "C:\\vc6\\VC98\\Bin\\CL.EXE";
    const launcher = "C:\\py\\python.exe -I C:/p/tools/vc6cl.py --root C:/p -- ";
    var cmds: [3][]const u8 = undefined;
    var entries: [3][]const u8 = undefined;
    for ([_][2][]const u8{ .{ "bio", "exe" }, .{ "net", "exe" }, .{ "mlib", "exe_lib" } }, 0..) |ut, k| {
        cmds[k] = try std.fmt.allocPrint(a, "{s}{s} /nologo /c /O2 /Gy --vc6-depfile=CMakeFiles\\{s}.dir\\src\\{s}.c.obj.d /DDCP_TARGET_exe /D LEVEL=2 /IC:\\p\\include /FoCMakeFiles\\{s}.dir\\src\\{s}.c.obj C:\\p\\src\\{s}.c", .{ launcher, cl, ut[1], ut[0], ut[1], ut[0], ut[0] });
        const esc = try std.mem.replaceOwned(u8, a, cmds[k], "\\", "\\\\");
        entries[k] = try std.fmt.allocPrint(a, "{{\"directory\": \"C:\\\\p\\\\out\", \"command\": \"{s}\", \"file\": \"C:/p/src/{s}.c\", \"output\": \"CMakeFiles/{s}.dir/src/{s}.c.obj\"}}", .{ esc, ut[0], ut[1], ut[0] });
    }
    const compdb = try std.fmt.allocPrint(a, "[{s}, {s}, {s}, {{\"directory\": \"C:\\\\p\\\\out\", \"command\": \"\", \"file\": \".\", \"output\": \"phony\"}}]", .{ entries[1], entries[0], entries[2] });
    const link = "C:\\WINDOWS\\system32\\cmd.exe /C \"cd . && C:\\cm\\cmake.exe -E env --unset=LIB --modify PATH=path_list_prepend:C:\\vc6\\VC98\\Bin LNKCRT_TIME=0x3f7a867a C:\\vc6\\VC98\\Bin\\LINK.EXE /NOLOGO /OUT:Game.exe /OPT:REF /LIBPATH:C:\\sdk\\Lib /SUBSYSTEM:WINDOWS /MAP:Game.map /DEF:C:\\p\\src\\game.def CMakeFiles\\exe.dir\\src\\bio.c.obj CMakeFiles\\exe.dir\\src\\net.c.obj  res\\exe.res  C:\\sdk\\Lib\\kernel32.lib  lib\\exe\\mss32.lib  LIBC.LIB && cd .\"";
    const commands = try std.mem.join(a, "\n", &.{ cmds[0], cmds[1], cmds[2], "C:\\WINDOWS\\system32\\cmd.exe /C \"cd /D C:\\p\\out\\lib && LIB.EXE /OUT:mss32.lib\"", link });
    return .{ .compdb = compdb, .commands = commands };
}

test "command lines: CommandLineToArgvW words, cmd /C read through, Ninja's FAILED blocks" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = try tokens(a, "a \"b c\" d\\\"e \"f\\\\\" g", 0);
    try testing.expectEqual(@as(usize, 5), t.len);
    for (t, [_][]const u8{ "a", "b c", "d\"e", "f\\", "g" }) |x, v| try testing.expectEqualStrings(v, x.v);
    try testing.expectEqual(@as(usize, 2), t[1].lo);
    try testing.expectEqual(@as(usize, 7), t[1].hi);
    const w = try words(a, "cmd.exe /C \"cd . && x.exe /A \"q r\" && cd .\"");
    for (w, [_][]const u8{ "cd", ".", "&&", "x.exe", "/A", "q r", "&&", "cd", "." }) |x, v| try testing.expectEqualStrings(v, x.v);
    const out = "[1/3] Building C object a\nFAILED: CMakeFiles/exe.dir/src/net.c.obj \nC:\\py\\python.exe ... CL.EXE ...\nsrc\\net.c(6) : error C2065: 'x' : undeclared identifier\n[2/3] Building C object b\nninja: build stopped: subcommand failed.\n";
    const f = try failures(a, out);
    try testing.expectEqual(@as(usize, 1), f.len);
    try testing.expectEqualStrings("src\\net.c(6) : error C2065: 'x' : undeclared identifier", f[0].log);
    try testing.expect(names(f[0], "CMakeFiles\\exe.dir\\src\\net.c.obj"));
    try testing.expect(!names(f[0], "CMakeFiles\\exe.dir\\src\\bio.c.obj"));
    try testing.expectEqualStrings("C:\\p\\src\\x.c", try abs(a, "C:\\p\\out", "..\\src\\.\\x.c"));
    try testing.expectEqualStrings("\\\\srv\\share\\x", try abs(a, "C:\\p", "//srv/share/x"));
}

test "the model: units in link order (a library's unit after), the link's directory, variables, inputs, map" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try canned(a);
    var msg: []const u8 = "";
    const ts = try model(a, "C:/p", "C:/p/out", c.compdb, &.{c.commands}, &.{"Game.exe"}, &msg);
    const t = ts[0];
    try testing.expectEqual(@as(usize, 3), t.units.len);
    for (t.units, [_][]const u8{ "src/bio.c", "src/net.c", "src/mlib.c" }, [_]bool{ true, true, false }) |u, f, l| {
        try testing.expectEqualStrings(f, u.file);
        try testing.expectEqual(l, u.linked);
    }
    try testing.expectEqualStrings("C:\\p\\out\\CMakeFiles\\exe.dir\\src\\bio.c.obj", t.units[0].object);
    try testing.expectEqualStrings("C:\\p\\out", t.units[0].dir);
    try testing.expectEqualStrings("C:\\p\\out\\Game.exe", t.image);
    try testing.expectEqualStrings("C:\\p\\out\\Game.map", t.map.?);
    try testing.expectEqualStrings("C:\\vc6\\VC98\\Bin\\LINK.EXE", t.linker);
    try testing.expectEqual(@as(usize, 1), t.env.len);
    try testing.expectEqualStrings("LNKCRT_TIME", t.env[0].name);
    try testing.expectEqualStrings("0x3f7a867a", t.env[0].value);
    try testing.expectEqual(@as(usize, 6), t.inputs.len);
    try testing.expectEqualStrings("C:\\p\\out\\res\\exe.res", t.inputs[2]);
    try testing.expectEqualStrings("C:\\p\\out\\LIBC.LIB", t.inputs[5]);
    try testing.expectEqualStrings("bio", stem(t.unitNamed("BIO").?.file));
}

test "replays: the object's words and the source replaced, everything else the build's" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try canned(a);
    var msg: []const u8 = "";
    const t = (try model(a, "C:/p", "C:/p/out", c.compdb, &.{c.commands}, &.{"Game.exe"}, &msg))[0];
    const u = t.units[1];
    const same = try compileCommand(a, u, null, "C:\\s\\n.obj");
    try testing.expectEqualStrings(try std.mem.replaceOwned(u8, a, u.command, "CMakeFiles\\exe.dir\\src\\net.c.obj", "C:\\s\\n.obj"), same);
    const other = try compileCommand(a, u, "C:\\s\\net.c", "C:\\s\\n.obj");
    try testing.expect(std.mem.endsWith(u8, other, "/IC:\\p\\src /IC:\\p\\include /FoC:\\s\\n.obj C:\\s\\net.c"));
    try testing.expect(std.mem.indexOf(u8, other, "--vc6-depfile=C:\\s\\n.obj.d ") != null);
    const spaced = try compileCommand(a, u, null, "C:\\my s\\n.obj");
    try testing.expect(std.mem.indexOf(u8, spaced, "\"/FoC:\\my s\\n.obj\"") != null);
    const l = try linkCommand(a, t, "C:\\s\\link");
    try testing.expectEqualStrings("C:\\s\\link\\Game.exe", l.image);
    try testing.expectEqualStrings("C:\\s\\link\\Game.map", l.map);
    try testing.expect(std.mem.indexOf(u8, l.command, "LINK.EXE /NOLOGO /OUT:C:\\s\\link\\Game.exe /OPT:REF") != null);
    try testing.expect(std.mem.indexOf(u8, l.command, "/MAP:C:\\s\\link\\Game.map /DEF:C:\\p\\src\\game.def CMakeFiles\\exe.dir\\src\\bio.c.obj") != null);
    try testing.expect(std.mem.startsWith(u8, l.command, "C:\\WINDOWS\\system32\\cmd.exe /C \"cd . && ") and std.mem.endsWith(u8, l.command, "LIBC.LIB && cd .\""));
    // a link without /MAP gets one after LINK.EXE
    var t2 = t;
    t2.command = "LINK.EXE /OUT:x.dll a.obj";
    t2.image = "C:\\p\\out\\x.dll";
    try testing.expectEqualStrings("LINK.EXE /MAP:C:\\s\\x.map /OUT:C:\\s\\x.dll a.obj", (try linkCommand(a, t2, "C:\\s")).command);
}

test "the compile's macros: CL.EXE's own, /D and /U in order" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const u: Unit = .{ .file = "src/a.c", .source = "C:\\p\\src\\a.c", .object = "", .output = "", .dir = "C:\\p\\build", .command = "cmd /C \"cl.exe /nologo /MT /D A /DB=2 -DC /UA /DD#3 /c ..\\src\\a.c\"", .linked = true };
    const d = try defines(a.allocator(), u);
    var got: std.ArrayList(u8) = .empty;
    for (d) |x| try got.print(a.allocator(), "{s}={s} ", .{ x.name, x.value });
    try std.testing.expectEqualStrings("_MSC_VER=1200 _WIN32=1 _M_IX86=600 _INTEGRAL_MAX_BITS=64 _MT=1 B=2 C=1 D=3 ", got.items);
}
