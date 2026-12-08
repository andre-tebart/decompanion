//! The project file, decompanion.toml, as far as the core reads it:
//!
//!   [build]       dir (where the client's build.ninja is; project-relative or absolute), ninja (default "ninja"),
//!                 command (a list of words; default `<ninja> -C <dir> -k 0`)
//!   [[target]]    name (default: the binary's stem), path (the original binary), sha256, output (the build's output
//!                 that is the target's image; default: the binary's file name). The first target is the default
//!                 one: its addresses in the sources need no `name:` prefix.
//!   [paths]       name = "directory": `{name}` in the values above stands for it; decompanion.local.toml (beside it,
//!                 one machine's, [paths] only) overrides them.
//!
//! Every other table and key is the Rust dcp's and is skipped. The reader takes the TOML subset these files use:
//! `[table]`, `[[array]]`, `key = "basic"`, `key = 'literal'`, `key = ["a", 'b']` (over lines), `# comments`;
//! other values (numbers, booleans, inline tables) are skipped.

const std = @import("std");

pub const Target = struct {
    name: []const u8,
    path: []const u8, // absolute, `/`
    sha256: []const u8,
    output: []const u8,
};

pub const Project = struct {
    root: []const u8, // absolute, `/`
    build_dir: []const u8, // absolute, `/`
    ninja: []const u8,
    command: []const []const u8,
    targets: []const Target,

    pub fn target(p: Project, name: ?[]const u8) ?Target {
        const n = name orelse return if (p.targets.len > 0) p.targets[0] else null;
        for (p.targets) |t| if (std.mem.eql(u8, t.name, n)) return t;
        return null;
    }
};

pub const file_name = "decompanion.toml";
pub const local_name = "decompanion.local.toml";

/// The project at `root` (absolute): decompanion.toml and decompanion.local.toml when it exists. On error, `msg` says
/// what is wrong.
pub fn load(arena: std.mem.Allocator, io: std.Io, root: []const u8, msg: *[]const u8) !Project {
    const dir = std.Io.Dir.cwd();
    const path = try std.fmt.allocPrint(arena, "{s}/{s}", .{ root, file_name });
    const text = dir.readFileAlloc(io, path, arena, .limited(1 << 22)) catch |e| {
        msg.* = try std.fmt.allocPrint(arena, "{s}: {s}", .{ path, @errorName(e) });
        return error.Config;
    };
    const lpath = try std.fmt.allocPrint(arena, "{s}/{s}", .{ root, local_name });
    const local = dir.readFileAlloc(io, lpath, arena, .limited(1 << 20)) catch |e| switch (e) {
        error.FileNotFound => null,
        else => return e,
    };
    return parse(arena, root, text, local, msg);
}

/// The value of a key: a string, a list of strings, or another value (skipped).
const Value = union(enum) { str: []const u8, list: []const []const u8, other };

const Entry = struct { table: []const u8, index: usize, key: []const u8, value: Value };

/// The project from the texts of decompanion.toml and decompanion.local.toml.
pub fn parse(arena: std.mem.Allocator, root_in: []const u8, text: []const u8, local: ?[]const u8, msg: *[]const u8) !Project {
    const root = try slashes(arena, std.mem.trimEnd(u8, root_in, "/\\"));
    const entries = try read(arena, text, file_name, msg);
    var names: std.StringArrayHashMapUnmanaged([]const u8) = .empty;
    for (entries) |e| if (std.mem.eql(u8, e.table, "paths")) try names.put(arena, e.key, try pathValue(arena, e, file_name, msg));
    if (local) |l| {
        for (try read(arena, l, local_name, msg)) |e| {
            if (!std.mem.eql(u8, e.table, "paths")) return fail(arena, msg, "{s}: [{s}]: this file holds [paths] only", .{ local_name, e.table });
            try names.put(arena, e.key, try pathValue(arena, e, local_name, msg));
        }
    }

    var build_dir: ?[]const u8 = null;
    var ninja: []const u8 = "ninja";
    var command: ?[]const []const u8 = null;
    var targets: std.ArrayList(Target) = .empty;
    var cur: ?usize = null; // the [[target]] being read
    for (entries) |e| {
        if (std.mem.eql(u8, e.table, "build")) {
            const v = switch (e.value) {
                .str => |s| try expand(arena, s, &names, msg),
                .list => |l| {
                    if (!std.mem.eql(u8, e.key, "command")) return fail(arena, msg, "{s}: [build] {s} is not a string", .{ file_name, e.key });
                    const words = try arena.alloc([]const u8, l.len);
                    for (l, words) |w, *o| o.* = try expand(arena, w, &names, msg);
                    command = words;
                    continue;
                },
                .other => return fail(arena, msg, "{s}: [build] {s} is not a string", .{ file_name, e.key }),
            };
            if (std.mem.eql(u8, e.key, "dir")) {
                build_dir = try absolute(arena, root, v);
            } else if (std.mem.eql(u8, e.key, "ninja")) {
                ninja = v;
            } else return fail(arena, msg, "{s}: [build] {s}: unknown key (known: dir, ninja, command)", .{ file_name, e.key });
        } else if (std.mem.eql(u8, e.table, "target")) {
            if (cur == null or cur.? != e.index) {
                try targets.append(arena, .{ .name = "", .path = "", .sha256 = "", .output = "" });
                cur = e.index;
            }
            const t = &targets.items[targets.items.len - 1];
            const v = switch (e.value) {
                .str => |s| try expand(arena, s, &names, msg),
                else => return fail(arena, msg, "{s}: [[target]] {s} is not a string", .{ file_name, e.key }),
            };
            if (std.mem.eql(u8, e.key, "name")) {
                t.name = v;
            } else if (std.mem.eql(u8, e.key, "path")) {
                t.path = try absolute(arena, root, v);
            } else if (std.mem.eql(u8, e.key, "sha256")) {
                t.sha256 = v;
            } else if (std.mem.eql(u8, e.key, "output")) {
                t.output = v;
            } else return fail(arena, msg, "{s}: [[target]] {s}: unknown key (known: name, path, sha256, output)", .{ file_name, e.key });
        }
    }
    const dir = build_dir orelse return fail(arena, msg, "{s}: no [build] dir (the client's build directory, where build.ninja is)", .{file_name});
    for (targets.items) |*t| {
        if (t.path.len == 0) return fail(arena, msg, "{s}: a [[target]] has no path", .{file_name});
        const base = t.path[(std.mem.lastIndexOfScalar(u8, t.path, '/') orelse return error.Config) + 1 ..];
        if (t.output.len == 0) t.output = base;
        if (t.name.len == 0) t.name = base[0 .. std.mem.lastIndexOfScalar(u8, base, '.') orelse base.len];
    }
    if (targets.items.len == 0) return fail(arena, msg, "{s}: no [[target]]", .{file_name});
    return .{
        .root = root,
        .build_dir = dir,
        .ninja = ninja,
        .command = command orelse try arena.dupe([]const u8, &.{ ninja, "-C", dir, "-k", "0" }),
        .targets = targets.items,
    };
}

fn fail(arena: std.mem.Allocator, msg: *[]const u8, comptime fmt: []const u8, args: anytype) error{ Config, OutOfMemory } {
    msg.* = try std.fmt.allocPrint(arena, fmt, args);
    return error.Config;
}

fn slashes(arena: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try arena.dupe(u8, s);
    std.mem.replaceScalar(u8, out, '\\', '/');
    return out;
}

fn absolute(arena: std.mem.Allocator, root: []const u8, p: []const u8) ![]const u8 {
    const s = try slashes(arena, p);
    if (s.len >= 2 and (s[1] == ':' or (s[0] == '/' and s[1] == '/'))) return s;
    return std.fmt.allocPrint(arena, "{s}/{s}", .{ root, s });
}

fn pathValue(arena: std.mem.Allocator, e: Entry, file: []const u8, msg: *[]const u8) ![]const u8 {
    const s = switch (e.value) {
        .str => |s| s,
        else => return fail(arena, msg, "{s}: [paths] {s} is not a directory (a string)", .{ file, e.key }),
    };
    return std.mem.trimEnd(u8, try slashes(arena, s), "/");
}

/// `{name}` replaced by its [paths] directory; `{root}` and dotted names (`{target.dir}`) stay.
fn expand(arena: std.mem.Allocator, s: []const u8, names: *const std.StringArrayHashMapUnmanaged([]const u8), msg: *[]const u8) ![]const u8 {
    if (std.mem.indexOfScalar(u8, s, '{') == null) return s;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '{') if (std.mem.indexOfScalarPos(u8, s, i, '}')) |j| {
            const n = s[i + 1 .. j];
            if (names.get(n)) |d| {
                try out.appendSlice(arena, d);
                i = j + 1;
                continue;
            }
            if (!std.mem.eql(u8, n, "root") and std.mem.indexOfScalar(u8, n, '.') == null)
                return fail(arena, msg, "{s}: {{{s}}} names no directory: give it in [paths] of {s}", .{ file_name, n, local_name });
        };
        try out.append(arena, s[i]);
        i += 1;
    }
    return out.items;
}

/// The entries of a TOML text (the subset in the module comment).
fn read(arena: std.mem.Allocator, text: []const u8, file: []const u8, msg: *[]const u8) ![]Entry {
    var out: std.ArrayList(Entry) = .empty;
    var table: []const u8 = "";
    var index: usize = 0;
    var p = Parser{ .s = text };
    while (true) {
        p.skipBlank();
        if (p.i >= p.s.len) break;
        const line = p.line();
        if (p.s[p.i] == '[') {
            const double = p.i + 1 < p.s.len and p.s[p.i + 1] == '[';
            const end = std.mem.indexOfScalarPos(u8, p.s, p.i, ']') orelse return fail(arena, msg, "{s}:{d}: unclosed table header", .{ file, line });
            table = std.mem.trim(u8, p.s[p.i + @as(usize, if (double) 2 else 1) .. end], " \t");
            index += 1;
            p.i = end + @as(usize, if (double) 2 else 1);
            p.endLine();
            continue;
        }
        const key = p.key() orelse return fail(arena, msg, "{s}:{d}: expected a key", .{ file, line });
        p.spaces();
        if (p.i >= p.s.len or p.s[p.i] != '=') return fail(arena, msg, "{s}:{d}: expected `=` after {s}", .{ file, line, key });
        p.i += 1;
        p.spaces();
        const value: Value = if (p.i < p.s.len and p.s[p.i] == '[') blk: {
            p.i += 1;
            var items: std.ArrayList([]const u8) = .empty;
            var other = false;
            while (true) {
                p.skipBlank();
                if (p.i >= p.s.len) return fail(arena, msg, "{s}:{d}: unclosed array", .{ file, line });
                if (p.s[p.i] == ']') {
                    p.i += 1;
                    break;
                }
                if (p.s[p.i] == ',') {
                    p.i += 1;
                    continue;
                }
                if (try p.string(arena)) |s| try items.append(arena, s) else {
                    other = true;
                    p.skipScalar();
                }
            }
            break :blk if (other) .other else .{ .list = items.items };
        } else if (try p.string(arena)) |s| .{ .str = s } else blk: {
            p.skipScalar();
            break :blk .other;
        };
        try out.append(arena, .{ .table = table, .index = index, .key = key, .value = value });
        p.endLine();
    }
    return out.items;
}

const Parser = struct {
    s: []const u8,
    i: usize = 0,

    fn line(p: *const Parser) usize {
        return 1 + std.mem.count(u8, p.s[0..p.i], "\n");
    }
    fn spaces(p: *Parser) void {
        while (p.i < p.s.len and (p.s[p.i] == ' ' or p.s[p.i] == '\t')) p.i += 1;
    }
    /// White space, newlines and comments.
    fn skipBlank(p: *Parser) void {
        while (p.i < p.s.len) {
            const c = p.s[p.i];
            if (c == ' ' or c == '\t' or c == '\r' or c == '\n') {
                p.i += 1;
            } else if (c == '#') {
                p.i = std.mem.indexOfScalarPos(u8, p.s, p.i, '\n') orelse p.s.len;
            } else break;
        }
    }
    /// The rest of a line (a comment) after a value.
    fn endLine(p: *Parser) void {
        p.i = std.mem.indexOfScalarPos(u8, p.s, p.i, '\n') orelse p.s.len;
    }
    fn key(p: *Parser) ?[]const u8 {
        if (p.i < p.s.len and (p.s[p.i] == '"' or p.s[p.i] == '\'')) {
            const q = p.s[p.i];
            const end = std.mem.indexOfScalarPos(u8, p.s, p.i + 1, q) orelse return null;
            defer p.i = end + 1;
            return p.s[p.i + 1 .. end];
        }
        const start = p.i;
        while (p.i < p.s.len and (std.ascii.isAlphanumeric(p.s[p.i]) or p.s[p.i] == '_' or p.s[p.i] == '-' or p.s[p.i] == '.')) p.i += 1;
        return if (p.i > start) p.s[start..p.i] else null;
    }
    /// A number, boolean or inline table: up to the next `,`, `]` or end of line outside braces.
    fn skipScalar(p: *Parser) void {
        var depth: usize = 0;
        while (p.i < p.s.len) : (p.i += 1) {
            const c = p.s[p.i];
            if (c == '{') depth += 1;
            if (c == '}' and depth > 0) depth -= 1;
            if (depth == 0 and (c == ',' or c == ']' or c == '\n' or c == '#')) return;
        }
    }
    fn string(p: *Parser, arena: std.mem.Allocator) !?[]const u8 {
        if (p.i >= p.s.len) return null;
        const q = p.s[p.i];
        if (q == '\'') {
            const end = std.mem.indexOfScalarPos(u8, p.s, p.i + 1, '\'') orelse return error.Config;
            defer p.i = end + 1;
            return p.s[p.i + 1 .. end];
        }
        if (q != '"') return null;
        var out: std.ArrayList(u8) = .empty;
        var i = p.i + 1;
        while (i < p.s.len and p.s[i] != '"') : (i += 1) {
            if (p.s[i] != '\\' or i + 1 >= p.s.len) {
                try out.append(arena, p.s[i]);
                continue;
            }
            i += 1;
            switch (p.s[i]) {
                'n' => try out.append(arena, '\n'),
                't' => try out.append(arena, '\t'),
                'r' => try out.append(arena, '\r'),
                'u' => {
                    if (i + 4 >= p.s.len) return error.Config;
                    const cp = std.fmt.parseInt(u21, p.s[i + 1 .. i + 5], 16) catch return error.Config;
                    var b: [4]u8 = undefined;
                    try out.appendSlice(arena, b[0 .. std.unicode.utf8Encode(cp, &b) catch return error.Config]);
                    i += 4;
                },
                else => |c| try out.append(arena, c),
            }
        }
        if (i >= p.s.len) return error.Config;
        p.i = i + 1;
        return out.items;
    }
};

// ------------------------------------------------------------------------------------------------ tests

test "the project file: [build], [[target]], [paths] with local overrides; other tables skipped" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const text =
        \\# a project
        \\[build]
        \\dir = "build-cmake"   # the client's
        \\ninja = "{ninja}"
        \\
        \\[[target]]
        \\name = "exe"
        \\path = "{game}/Game.exe"
        \\sha256 = "d6f2"
        \\output = "GildeGold.exe"
        \\
        \\[[target]]
        \\path = '{game}\server\server.dll'
        \\
        \\[analyzer]
        \\root = "{ghidra}x"
        \\timeout = 30
        \\[[variant]]
        \\name = "debug"
        \\  [[variant.unit]]
        \\  glob = ["d3_d3d", "shp",
        \\          "gfx"]
        \\  cflags = ["/DREA_FIX_16BPP"]
        \\[paths]
        \\game = "C:/Games/The Guild/"   # trailing slash
        \\ninja = "C:/bin/ninja.exe"
        \\
    ;
    var msg: []const u8 = "";
    const p = try parse(a.allocator(), "C:\\p", text, "[paths]\ngame = 'D:\\My Game'\n", &msg);
    try std.testing.expectEqualStrings("C:/p", p.root);
    try std.testing.expectEqualStrings("C:/p/build-cmake", p.build_dir);
    try std.testing.expectEqualStrings("C:/bin/ninja.exe", p.ninja);
    try std.testing.expectEqual(@as(usize, 5), p.command.len);
    try std.testing.expectEqualStrings("-k", p.command[3]);
    try std.testing.expectEqual(@as(usize, 2), p.targets.len);
    try std.testing.expectEqualStrings("D:/My Game/Game.exe", p.targets[0].path);
    try std.testing.expectEqualStrings("GildeGold.exe", p.targets[0].output);
    try std.testing.expectEqualStrings("server", p.targets[1].name);
    try std.testing.expectEqualStrings("server.dll", p.targets[1].output);
    try std.testing.expectEqualStrings("D:/My Game/server/server.dll", p.targets[1].path);
    try std.testing.expectEqualStrings("server", p.target("server").?.name);
    try std.testing.expectEqualStrings("exe", p.target(null).?.name);

    try std.testing.expectError(error.Config, parse(a.allocator(), "C:/p", "[build]\ndir = \"{nope}/x\"\n[[target]]\npath = \"a.exe\"\n", null, &msg));
    try std.testing.expect(std.mem.indexOf(u8, msg, "{nope} names no directory") != null);
    try std.testing.expectError(error.Config, parse(a.allocator(), "C:/p", text, "[build]\ndir = \"x\"\n", &msg));
    const c = try parse(a.allocator(), "C:/p", "[build]\ndir = 'D:\\out'\ncommand = [\"cmake\", \"--build\", \"{root}\"]\n[[target]]\npath = \"a.exe\"\n", null, &msg);
    try std.testing.expectEqualStrings("D:/out", c.build_dir);
    try std.testing.expectEqualStrings("{root}", c.command[2]);
}
