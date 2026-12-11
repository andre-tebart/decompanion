//! A target's address table, addrs/<target>.txt in the project root: what is where in the original, by the name of
//! our link. One line per item, `<address> <name>` (`0x004616d0 adler32`), in ascending address order; `#` starts a
//! comment, blank lines are allowed. The name is the symbol's name in our link's /MAP without its C decoration
//! (`_adler32`, `_f@8`, `@f@8` -> `adler32`, `f`; a C++ name stays decorated). A static name two units define is
//! written `unit:name` (the unit: its source file's stem). Whether an item is a function or data is the map's to say.
//! Not listed: what the original does not hold (functions /OPT:REF removed, never linked) and names for parts of
//! another datum (they are no symbols of the link: the container's entry covers their bytes). The sources' comments
//! are free text for people.

const std = @import("std");

pub const Entry = struct {
    addr: u32,
    name: []const u8, // as written: `name` or `unit:name`
    line: u32,

    /// The symbol's name without the unit.
    pub fn symbol(e: Entry) []const u8 {
        return e.name[if (std.mem.indexOfScalar(u8, e.name, ':')) |c| c + 1 else 0..];
    }

    /// The unit of a qualified name.
    pub fn unit(e: Entry) ?[]const u8 {
        return e.name[0 .. std.mem.indexOfScalar(u8, e.name, ':') orelse return null];
    }
};

/// The table of a target; an empty one when its file does not exist. On error, `msg` says what is wrong.
pub fn load(arena: std.mem.Allocator, io: std.Io, root: []const u8, target: []const u8, msg: *[]const u8) ![]const Entry {
    const path = try std.fmt.allocPrint(arena, "{s}/addrs/{s}.txt", .{ root, target });
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 26)) catch |e| switch (e) {
        error.FileNotFound => return &.{},
        else => return e,
    };
    return parse(arena, path, text, msg);
}

pub fn parse(arena: std.mem.Allocator, file: []const u8, text: []const u8, msg: *[]const u8) ![]const Entry {
    var out: std.ArrayList(Entry) = .empty;
    var names: std.StringHashMapUnmanaged(u32) = .empty;
    var it = std.mem.splitScalar(u8, text, '\n');
    var line: u32 = 0;
    while (it.next()) |raw| {
        line += 1;
        const l = std.mem.trim(u8, raw[0 .. std.mem.indexOfScalar(u8, raw, '#') orelse raw.len], " \t\r");
        if (l.len == 0) continue;
        var f = std.mem.tokenizeAny(u8, l, " \t");
        const a = f.next().?;
        const name = f.next() orelse return fail(arena, msg, "{s}:{d}: expected `<address> <name>`", .{ file, line });
        if (f.next() != null) return fail(arena, msg, "{s}:{d}: more than `<address> <name>`", .{ file, line });
        const hex = std.mem.cutPrefix(u8, a, "0x") orelse return fail(arena, msg, "{s}:{d}: {s}: an address is 0x...", .{ file, line, a });
        const addr = std.fmt.parseInt(u32, hex, 16) catch return fail(arena, msg, "{s}:{d}: {s}: no 32-bit address", .{ file, line, a });
        if (out.items.len > 0) {
            const prev = out.items[out.items.len - 1];
            if (addr == prev.addr) return fail(arena, msg, "{s}:{d}: 0x{x:0>8} is {s}'s (line {d})", .{ file, line, addr, prev.name, prev.line });
            if (addr < prev.addr) return fail(arena, msg, "{s}:{d}: 0x{x:0>8} after 0x{x:0>8}: the table is in address order", .{ file, line, addr, prev.addr });
        }
        const g = try names.getOrPut(arena, name);
        if (g.found_existing) return fail(arena, msg, "{s}:{d}: {s} is at line {d} already", .{ file, line, name, g.value_ptr.* });
        g.value_ptr.* = line;
        try out.append(arena, .{ .addr = addr, .name = name, .line = line });
    }
    return out.items;
}

fn fail(arena: std.mem.Allocator, msg: *[]const u8, comptime fmt: []const u8, args: anytype) error{ Addrs, OutOfMemory } {
    msg.* = try std.fmt.allocPrint(arena, fmt, args);
    return error.Addrs;
}

test "the table: entries, comments, qualified names; order and duplicates are errors" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    var msg: []const u8 = "";
    const es = try parse(a.allocator(), "t.txt", "# exe\n\n0x00401000 util_Hash\r\n0x005f9004  vfs:gz_magic  # static\n0x005fd1bc gzio:gz_magic\n", &msg);
    try std.testing.expectEqual(@as(usize, 3), es.len);
    try std.testing.expectEqual(@as(u32, 0x5f9004), es[1].addr);
    try std.testing.expectEqualStrings("gz_magic", es[1].symbol());
    try std.testing.expectEqualStrings("vfs", es[1].unit().?);
    try std.testing.expect(es[0].unit() == null and es[2].line == 5);
    const bad = [_][2][]const u8{
        .{ "0x10 a\n0x10 b\n", "t.txt:2: 0x00000010 is a's (line 1)" },
        .{ "0x20 a\n0x10 b\n", "t.txt:2: 0x00000010 after 0x00000020: the table is in address order" },
        .{ "0x10 a\n0x20 a\n", "t.txt:2: a is at line 1 already" },
        .{ "0x10\n", "t.txt:1: expected `<address> <name>`" },
        .{ "10 a\n", "t.txt:1: 10: an address is 0x..." },
        .{ "0x10 a b\n", "t.txt:1: more than `<address> <name>`" },
    };
    for (bad) |b| {
        try std.testing.expectError(error.Addrs, parse(a.allocator(), "t.txt", b[0], &msg));
        try std.testing.expectEqualStrings(b[1], msg);
    }
}
