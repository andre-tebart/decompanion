//! Library archives (`!<arch>`, as LIB writes them) read-only over the file's bytes: the members by name (the long
//! names member `//` resolved), each one's data. And where a link finds an archive the map names (`LIBC` of
//! `LIBC:memmove.obj`): an input of the link line of that name, else `<name>.lib` in a /LIBPATH directory.

const std = @import("std");

pub const Member = struct { name: []const u8, data: []const u8 };

pub const Iterator = struct {
    data: []const u8,
    at: usize = 8,
    longnames: []const u8 = "",

    /// The next member (the linker members `/` and the long names `//` skipped); null at the end or on a damaged
    /// header.
    pub fn next(it: *Iterator) ?Member {
        while (it.at + 60 <= it.data.len) {
            const h = it.data[it.at..][0..60];
            const size = std.fmt.parseInt(usize, std.mem.trim(u8, h[48..58], " "), 10) catch return null;
            const start = it.at + 60;
            if (start + size > it.data.len) return null;
            it.at = start + size + (size & 1);
            const body = it.data[start..][0..size];
            const raw = std.mem.trimEnd(u8, h[0..16], " ");
            if (std.mem.eql(u8, raw, "/")) continue;
            if (std.mem.eql(u8, raw, "//")) {
                it.longnames = body;
                continue;
            }
            var name = raw;
            if (raw.len > 1 and raw[0] == '/') {
                const off = std.fmt.parseInt(usize, raw[1..], 10) catch return null;
                if (off >= it.longnames.len) return null;
                const s = it.longnames[off..];
                name = s[0 .. std.mem.indexOfAny(u8, s, "\x00\n") orelse s.len];
            }
            name = std.mem.trimEnd(u8, name, "/");
            return .{ .name = name, .data = body };
        }
        return null;
    }
};

pub fn members(data: []const u8) error{NotArchive}!Iterator {
    if (!std.mem.startsWith(u8, data, "!<arch>\n")) return error.NotArchive;
    return .{ .data = data };
}

/// A member's file name without its directory (`build\intel\st_obj\memmove.obj` -> `memmove.obj`).
pub fn baseName(name: []const u8) []const u8 {
    return name[if (std.mem.lastIndexOfAny(u8, name, "/\\")) |k| k + 1 else 0..];
}

/// The candidate paths of the archive a map names `name` (its file's stem): the link's inputs of that stem, then
/// `<name>.lib` in each /LIBPATH directory of the link's words, in order.
pub fn candidates(arena: std.mem.Allocator, name: []const u8, inputs: []const []const u8, args: []const []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (inputs) |p| {
        const b = baseName(p);
        const stem = b[0 .. std.mem.lastIndexOfScalar(u8, b, '.') orelse b.len];
        if (std.ascii.eqlIgnoreCase(stem, name)) try out.append(arena, p);
    }
    for (args) |a| {
        if (a.len < 10 or (a[0] != '/' and a[0] != '-') or !std.ascii.eqlIgnoreCase(a[1..9], "LIBPATH:")) continue;
        try out.append(arena, try std.fmt.allocPrint(arena, "{s}\\{s}.lib", .{ std.mem.trimEnd(u8, a[9..], "\\/"), name }));
    }
    return out.items;
}

test "an archive: members, long names, the linker members skipped" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeAll("!<arch>\n");
    const parts = [_][2][]const u8{
        .{ "/", "xx" },
        .{ "//", "build\\intel\\st_obj\\memmove.obj\x00" },
        .{ "/0", "abc" },
        .{ "a.obj/", "de" },
    };
    for (parts) |p| {
        try w.print("{s:<16}{s:<32}{d:<10}`\n{s}", .{ p[0], "", p[1].len, p[1] });
        if (p[1].len & 1 == 1) try w.writeByte('\n');
    }
    var it = try members(w.buffered());
    const m = it.next().?;
    try std.testing.expectEqualStrings("build\\intel\\st_obj\\memmove.obj", m.name);
    try std.testing.expectEqualStrings("memmove.obj", baseName(m.name));
    try std.testing.expectEqualStrings("abc", m.data);
    const n = it.next().?;
    try std.testing.expectEqualStrings("a.obj", n.name);
    try std.testing.expectEqualStrings("de", n.data);
    try std.testing.expect(it.next() == null);
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const c = try candidates(a.allocator(), "libc", &.{ "C:\\p\\a.obj", "C:\\vc\\LIBC.LIB" }, &.{ "/OUT:x.exe", "/LIBPATH:C:\\sdk\\Lib\\", "/libpath:D:\\x" });
    try std.testing.expectEqual(@as(usize, 3), c.len);
    try std.testing.expectEqualStrings("C:\\vc\\LIBC.LIB", c[0]);
    try std.testing.expectEqualStrings("C:\\sdk\\Lib\\libc.lib", c[1]);
    try std.testing.expectEqualStrings("D:\\x\\libc.lib", c[2]);
}
