//! The result cache: a target's comparison outcome (compare.Result without its context, and the image's facts) kept
//! in `<work>/<target>.result`, keyed by the stamps (size and mtime) of every input: dcp itself, the original, our
//! image, its map, the address table, our objects, the archives the members came from (the file lists them), and
//! the target's declared name, path and sha256. A read command whose inputs are unchanged reads the outcome from
//! there; any other run of the comparison writes it. Nothing else is cached; a damaged or foreign file is a miss.

const std = @import("std");
const compare = @import("compare.zig");
const sys = @import("sys.zig");

/// What the image is: its sha256, equal to the original (by the declared sha256, else byte for byte), its headers
/// equal to the original's.
pub const Facts = struct { sha256: [64]u8, equal: bool, headers: bool };

pub const Outcome = struct { facts: Facts, r: compare.Result };

const magic = "dcp-result 1\n";

/// The key: `extra`, then the stamps of the paths and the archives.
fn key(arena: std.mem.Allocator, paths: []const []const u8, archives: []const []const u8, extra: []const u8) ![]const u8 {
    const all = try std.mem.concat(arena, []const u8, &.{ paths, archives });
    return std.mem.concat(arena, u8, &.{ extra, "\n", try sys.stamps(arena, all) });
}

/// The outcome kept in `file` when its key is the inputs' now; else null.
pub fn load(arena: std.mem.Allocator, io: std.Io, file: []const u8, paths: []const []const u8, extra: []const u8) ?Outcome {
    const data = std.Io.Dir.cwd().readFileAlloc(io, file, arena, .unlimited) catch return null;
    var r: Reader = .{ .s = data };
    return r.outcome(arena, paths, extra) catch null;
}

/// Write the outcome (a file of this process's id renamed into place: concurrent runs do not mix).
pub fn store(arena: std.mem.Allocator, io: std.Io, file: []const u8, paths: []const []const u8, archives: []const []const u8, extra: []const u8, o: Outcome) !void {
    var b: Writer = .{ .a = arena };
    try b.bytes(magic);
    try b.int(u32, @intCast(archives.len));
    for (archives) |p| try b.str(p);
    try b.str(try key(arena, paths, archives, extra));
    try b.bytes(&o.facts.sha256);
    try b.int(u8, @intFromBool(o.facts.equal));
    try b.int(u8, @intFromBool(o.facts.headers));
    try b.int(u32, @intCast(o.r.items.len));
    for (o.r.items) |it| {
        inline for (.{ it.addr, it.size, it.room, it.diff, it.first, it.ours }) |v| try b.int(u32, v);
        try b.int(i64, it.grow);
        try b.int(u8, @backingInt(it.state));
        try b.int(u8, @as(u8, @intFromBool(it.function)) | (@as(u8, @intFromBool(it.library)) << 1) | (@as(u8, @intFromBool(it.placed)) << 2));
        try b.str(it.name);
        try b.str(it.unit orelse "\x00");
    }
    try b.int(u32, @intCast(o.r.libs.len));
    for (o.r.libs) |l| inline for (.{ l.va, l.size, l.diff }) |v| try b.int(u32, v);
    try b.int(u32, @intCast(o.r.sections.len));
    for (o.r.sections) |s| {
        try b.str(s.name);
        try b.int(u32, s.va);
        try b.int(u32, s.size);
        for (s.bytes) |n| try b.int(u32, n);
    }
    try b.int(u32, @intCast(o.r.gaps.len));
    for (o.r.gaps) |g| {
        try b.int(u32, g.lo);
        try b.int(u32, g.hi);
        try b.int(u8, @backingInt(g.kind));
        try b.int(u8, g.dir);
    }
    const dir = std.Io.Dir.cwd();
    const tmp = try std.fmt.allocPrint(arena, "{s}.{d}", .{ file, std.os.windows.GetCurrentProcessId() });
    try dir.createDirPath(io, std.fs.path.dirname(file) orelse ".");
    try dir.writeFile(io, .{ .sub_path = tmp, .data = b.out.items });
    dir.rename(tmp, dir, file, io) catch dir.deleteFile(io, tmp) catch {};
}

const Writer = struct {
    a: std.mem.Allocator,
    out: std.ArrayList(u8) = .empty,

    fn bytes(b: *Writer, s: []const u8) !void {
        try b.out.appendSlice(b.a, s);
    }
    fn int(b: *Writer, comptime T: type, v: T) !void {
        try b.out.appendSlice(b.a, std.mem.asBytes(&std.mem.nativeToLittle(T, v)));
    }
    fn str(b: *Writer, s: []const u8) !void {
        try b.int(u32, @intCast(s.len));
        try b.bytes(s);
    }
};

const Reader = struct {
    s: []const u8,
    i: usize = 0,

    fn bytes(r: *Reader, n: usize) ![]const u8 {
        if (r.s.len - r.i < n) return error.Damaged;
        defer r.i += n;
        return r.s[r.i..][0..n];
    }
    fn int(r: *Reader, comptime T: type) !T {
        return std.mem.readInt(T, (try r.bytes(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }
    fn str(r: *Reader) ![]const u8 {
        return r.bytes(try r.int(u32));
    }
    fn count(r: *Reader, comptime T: type, arena: std.mem.Allocator) ![]T {
        const n = try r.int(u32);
        if (n > r.s.len) return error.Damaged;
        return arena.alloc(T, n);
    }

    fn outcome(r: *Reader, arena: std.mem.Allocator, paths: []const []const u8, extra: []const u8) !Outcome {
        if (!std.mem.eql(u8, try r.bytes(magic.len), magic)) return error.Damaged;
        const archives = try r.count([]const u8, arena);
        for (archives) |*p| p.* = try r.str();
        if (!std.mem.eql(u8, try r.str(), try key(arena, paths, archives, extra))) return error.Stale;
        var f: Facts = .{ .sha256 = undefined, .equal = false, .headers = false };
        @memcpy(&f.sha256, try r.bytes(64));
        f.equal = try r.int(u8) != 0;
        f.headers = try r.int(u8) != 0;
        const items = try r.count(compare.Item, arena);
        for (items) |*it| {
            it.* = .{ .addr = try r.int(u32), .name = "" };
            it.size = try r.int(u32);
            it.room = try r.int(u32);
            it.diff = try r.int(u32);
            it.first = try r.int(u32);
            it.ours = try r.int(u32);
            it.grow = try r.int(i64);
            it.state = std.enums.fromInt(compare.State, try r.int(u8)) orelse return error.Damaged;
            const flags = try r.int(u8);
            it.function = flags & 1 != 0;
            it.library = flags & 2 != 0;
            it.placed = flags & 4 != 0;
            it.name = try r.str();
            const u = try r.str();
            it.unit = if (std.mem.eql(u8, u, "\x00")) null else u;
        }
        const libs = try r.count(compare.Lib, arena);
        for (libs) |*l| l.* = .{ .va = try r.int(u32), .size = try r.int(u32), .diff = try r.int(u32), .name = "", .object = "" };
        const sections = try r.count(compare.Section, arena);
        for (sections) |*s| {
            s.* = .{ .name = try r.str(), .va = try r.int(u32), .size = try r.int(u32) };
            for (&s.bytes) |*n| n.* = try r.int(u32);
        }
        const gaps = try r.count(compare.Gap, arena);
        for (gaps) |*g| {
            g.* = .{ .lo = try r.int(u32), .hi = try r.int(u32), .kind = std.enums.fromInt(compare.Kind, try r.int(u8)) orelse return error.Damaged };
            g.dir = try r.int(u8);
        }
        if (r.i != r.s.len) return error.Damaged;
        return .{ .facts = f, .r = .{ .items = items, .libs = libs, .sections = sections, .gaps = gaps } };
    }
};

test "an outcome written and read back; another key misses" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const arena = a.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", arena);
    const input = try std.fmt.allocPrint(arena, "{s}/in.bin", .{dir});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = input, .data = "x" });
    const file = try std.fmt.allocPrint(arena, "{s}/t.result", .{dir});
    var items = [_]compare.Item{
        .{ .addr = 0x401000, .name = "f", .state = .draft, .function = true, .unit = "a", .size = 16, .diff = 2, .first = 3, .grow = -4, .placed = true },
        .{ .addr = 0x402000, .name = "a:x", .state = .missing },
    };
    var libs = [_]compare.Lib{.{ .va = 0x403000, .size = 8, .name = "", .object = "", .diff = 1 }};
    var sections = [_]compare.Section{.{ .name = ".text", .va = 0x401000, .size = 0x3000, .bytes = .{ 1, 2, 3, 4, 5, 6, 7 } }};
    var gaps = [_]compare.Gap{.{ .lo = 0x401010, .hi = 0x401020, .kind = .directory, .dir = 1 }};
    const o: Outcome = .{ .facts = .{ .sha256 = @splat('a'), .equal = false, .headers = true }, .r = .{ .items = &items, .libs = &libs, .sections = &sections, .gaps = &gaps } };
    try store(arena, io, file, &.{input}, &.{}, "t", o);
    const back = load(arena, io, file, &.{input}, "t").?;
    try std.testing.expectEqual(@as(usize, 2), back.r.items.len);
    try std.testing.expectEqualStrings("f", back.r.items[0].name);
    try std.testing.expectEqualStrings("a", back.r.items[0].unit.?);
    try std.testing.expect(back.r.items[1].unit == null and back.r.items[1].state == .missing);
    try std.testing.expectEqual(@as(i64, -4), back.r.items[0].grow);
    try std.testing.expectEqual(@as(u32, 6), back.r.sections[0].bytes[5]);
    try std.testing.expectEqual(compare.Kind.directory, back.r.gaps[0].kind);
    try std.testing.expect(back.facts.headers and !back.facts.equal);
    try std.testing.expect(load(arena, io, file, &.{input}, "u") == null);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = input, .data = "xy" });
    try std.testing.expect(load(arena, io, file, &.{input}, "t") == null);
}
