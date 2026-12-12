//! dcp's own Windows I/O: standard output and error written through WriteFile on the raw handle, and files read as
//! mapped views.
//!
//! The standard output: a console, a file, or a pipe of any kind. Git Bash (MSYS) hands its programs pipes that may
//! be overlapped or in non-blocking mode; std's file writer takes a pipe for a synchronous handle and stops there
//! (`.PENDING => unreachable`). Here a pipe is written with an OVERLAPPED of our own (a pending write awaited), a
//! write of 0 bytes (a non-blocking pipe that is full) retried after a moment, and a reader gone (`| head`) ends
//! the output quietly: what follows is dropped, the command runs to its end and keeps its exit code.

const std = @import("std");
const windows = std.os.windows;

const HANDLE = windows.HANDLE;
const BOOL = windows.BOOL;

const Overlapped = extern struct {
    internal: usize = 0,
    internal_high: usize = 0,
    offset: u32 = 0,
    offset_high: u32 = 0,
    event: ?HANDLE = null,
};

extern "kernel32" fn GetStdHandle(which: u32) callconv(.winapi) ?HANDLE;
extern "kernel32" fn GetFileType(h: HANDLE) callconv(.winapi) u32;
extern "kernel32" fn WriteFile(h: HANDLE, buf: [*]const u8, n: u32, written: ?*u32, ov: ?*Overlapped) callconv(.winapi) BOOL;
extern "kernel32" fn GetOverlappedResult(h: HANDLE, ov: *Overlapped, n: *u32, wait: BOOL) callconv(.winapi) BOOL;
extern "kernel32" fn CreateEventW(sa: ?*anyopaque, manual: BOOL, initial: BOOL, name: ?[*:0]const u16) callconv(.winapi) ?HANDLE;
extern "kernel32" fn Sleep(ms: u32) callconv(.winapi) void;
extern "kernel32" fn GetLastError() callconv(.winapi) u32;
extern "kernel32" fn CreateFileW(name: [*:0]const u16, access: u32, share: u32, sa: ?*anyopaque, disposition: u32, flags: u32, template: ?HANDLE) callconv(.winapi) HANDLE;
extern "kernel32" fn GetFileSizeEx(h: HANDLE, size: *i64) callconv(.winapi) BOOL;
extern "kernel32" fn CreateFileMappingW(h: HANDLE, sa: ?*anyopaque, protect: u32, hi: u32, lo: u32, name: ?[*:0]const u16) callconv(.winapi) ?HANDLE;
extern "kernel32" fn MapViewOfFile(h: HANDLE, access: u32, hi: u32, lo: u32, n: usize) callconv(.winapi) ?[*]const u8;

const std_output_handle: u32 = @bitCast(@as(i32, -11));
const std_error_handle: u32 = @bitCast(@as(i32, -12));
const file_type_pipe = 3;
const error_io_pending = 997;
const error_broken_pipe = 109;
const error_no_data = 232;

/// The standard output, buffered; `interface` is the writer.
pub const Stdout = struct {
    interface: std.Io.Writer,
    handle: ?HANDLE,
    pipe: bool,
    event: ?HANDLE = null,
    closed: bool = false, // the reader went away: the rest is dropped

    pub fn init(buffer: []u8) Stdout {
        return of(buffer, std_output_handle);
    }

    /// The standard error, the same way (dcp's messages: what went wrong, usage).
    pub fn initErr(buffer: []u8) Stdout {
        return of(buffer, std_error_handle);
    }

    fn of(buffer: []u8, which: u32) Stdout {
        const h = GetStdHandle(which);
        const valid = h != null and h != windows.INVALID_HANDLE_VALUE;
        return .{
            .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer },
            .handle = if (valid) h else null,
            .pipe = valid and GetFileType(h.?) == file_type_pipe,
        };
    }

    fn drain(io_w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const o: *Stdout = @alignCast(@fieldParentPtr("interface", io_w));
        try o.writeAll(io_w.buffered());
        io_w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try o.writeAll(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| try o.writeAll(last);
        return n + last.len * splat;
    }

    fn writeAll(o: *Stdout, bytes: []const u8) std.Io.Writer.Error!void {
        var rest = bytes;
        while (rest.len > 0 and !o.closed) {
            const h = o.handle orelse return; // no standard output: nothing to write to
            const len: u32 = @intCast(@min(rest.len, 1 << 20));
            var n: u32 = 0;
            var ok: bool = undefined;
            if (o.pipe) {
                // an OVERLAPPED of our own: a synchronous pipe completes at once, an overlapped one may be pending
                if (o.event == null) o.event = CreateEventW(null, .TRUE, .FALSE, null);
                var ov: Overlapped = .{ .event = o.event };
                ok = WriteFile(h, rest.ptr, len, &n, &ov).toBool();
                if (!ok and GetLastError() == error_io_pending) ok = GetOverlappedResult(h, &ov, &n, .TRUE).toBool();
            } else ok = WriteFile(h, rest.ptr, len, &n, null).toBool();
            if (!ok) switch (GetLastError()) {
                error_broken_pipe, error_no_data => {
                    o.closed = true;
                    return;
                },
                else => return error.WriteFailed,
            };
            if (n == 0) Sleep(1); // a full pipe in non-blocking mode
            rest = rest[n..];
        }
    }
};

/// A file's bytes as a read-only mapped view (it lives until the process ends; an empty file: ""). Thread-safe.
pub fn mapFile(path: []const u8) ![]const u8 {
    var buf: [1024]u16 = undefined;
    const n = std.unicode.wtf8ToWtf16Le(buf[0 .. buf.len - 1], path) catch return error.NameTooLong;
    for (buf[0..n]) |*c| if (c.* == '/') {
        c.* = '\\';
    };
    buf[n] = 0;
    const generic_read = 0x8000_0000;
    const share_all = 7; // read, write, delete
    const open_existing = 3;
    const h = CreateFileW(@ptrCast(&buf), generic_read, share_all, null, open_existing, 0, null);
    if (h == windows.INVALID_HANDLE_VALUE) return switch (GetLastError()) {
        2, 3 => error.FileNotFound,
        5, 32 => error.AccessDenied,
        else => error.Unexpected,
    };
    defer windows.CloseHandle(h);
    var size: i64 = 0;
    if (!GetFileSizeEx(h, &size).toBool()) return error.Unexpected;
    if (size == 0) return "";
    const page_readonly = 2;
    const s = CreateFileMappingW(h, null, page_readonly, 0, 0, null) orelse return error.Unexpected;
    defer windows.CloseHandle(s);
    const file_map_read = 4;
    const p = MapViewOfFile(s, file_map_read, 0, 0, 0) orelse return error.Unexpected;
    return p[0..@intCast(size)];
}

// ------------------------------------------------------------------------------------------------ stamps

const FileTime = extern struct { lo: u32, hi: u32 };
const AttributeData = extern struct { attrs: u32, created: FileTime, accessed: FileTime, written: FileTime, size_hi: u32, size_lo: u32 };
const FindData = extern struct {
    attrs: u32,
    created: FileTime,
    accessed: FileTime,
    written: FileTime,
    size_hi: u32,
    size_lo: u32,
    reserved: [2]u32,
    name: [260]u16,
    short_name: [14]u16,
};

extern "kernel32" fn GetFileAttributesExW(name: [*:0]const u16, level: u32, data: *AttributeData) callconv(.winapi) BOOL;
extern "kernel32" fn FindFirstFileExW(name: [*:0]const u16, level: u32, data: *FindData, search: u32, filter: ?*anyopaque, flags: u32) callconv(.winapi) HANDLE;
extern "kernel32" fn FindNextFileW(h: HANDLE, data: *FindData) callconv(.winapi) BOOL;
extern "kernel32" fn FindClose(h: HANDLE) callconv(.winapi) BOOL;
extern "kernel32" fn GetModuleFileNameW(module: ?HANDLE, name: [*]u16, n: u32) callconv(.winapi) u32;

/// The path of dcp's own executable.
pub fn selfPath(arena: std.mem.Allocator) ![]const u8 {
    var buf: [1024]u16 = undefined;
    const n = GetModuleFileNameW(null, &buf, buf.len);
    if (n == 0 or n >= buf.len) return error.Unexpected;
    return std.unicode.wtf16LeToWtf8Alloc(arena, buf[0..n]);
}

/// Per path `path|size|mtime` (`path|missing`), one line each. A directory holding three or more of the paths is
/// listed once (as Ninja stats its files), the others are asked one by one.
pub fn stamps(arena: std.mem.Allocator, paths: []const []const u8) ![]const u8 {
    const Stamp = struct { size: u64 = 0, time: u64 = 0, found: bool = false };
    const st = try arena.alloc(Stamp, paths.len);
    @memset(st, .{});
    // the paths by directory (lower case, `\`): the indexes of their names
    var dirs: std.StringArrayHashMapUnmanaged(std.StringHashMapUnmanaged(usize)) = .empty;
    for (paths, 0..) |p, k| {
        const low = try std.ascii.allocLowerString(arena, p);
        std.mem.replaceScalar(u8, low, '/', '\\');
        const cut = std.mem.lastIndexOfScalar(u8, low, '\\') orelse continue;
        const g = try dirs.getOrPut(arena, low[0..cut]);
        if (!g.found_existing) g.value_ptr.* = .empty;
        try g.value_ptr.put(arena, low[cut + 1 ..], k);
    }
    var w: [1024]u16 = undefined;
    for (dirs.keys(), dirs.values()) |dir, names| {
        if (names.count() < 3) {
            var it = names.iterator();
            while (it.next()) |e| {
                const p = try std.fmt.allocPrint(arena, "{s}\\{s}", .{ dir, e.key_ptr.* });
                const n = std.unicode.wtf8ToWtf16Le(w[0 .. w.len - 1], p) catch continue;
                w[n] = 0;
                var d: AttributeData = undefined;
                if (!GetFileAttributesExW(@ptrCast(&w), 0, &d).toBool()) continue;
                st[e.value_ptr.*] = .{ .size = join(d.size_hi, d.size_lo), .time = join(d.written.hi, d.written.lo), .found = true };
            }
            continue;
        }
        const pattern = try std.fmt.allocPrint(arena, "{s}\\*", .{dir});
        const n = std.unicode.wtf8ToWtf16Le(w[0 .. w.len - 1], pattern) catch continue;
        w[n] = 0;
        var d: FindData = undefined;
        const find_ex_info_basic = 1;
        const find_first_ex_large_fetch = 2;
        const h = FindFirstFileExW(@ptrCast(&w), find_ex_info_basic, &d, 0, null, find_first_ex_large_fetch);
        if (h == windows.INVALID_HANDLE_VALUE) continue;
        defer _ = FindClose(h);
        var name: [1024]u8 = undefined;
        while (true) {
            const len = std.mem.indexOfScalar(u16, &d.name, 0) orelse d.name.len;
            const m = std.unicode.wtf16LeToWtf8(&name, d.name[0..len]);
            if (names.get(std.ascii.lowerString(&name, name[0..m]))) |k|
                st[k] = .{ .size = join(d.size_hi, d.size_lo), .time = join(d.written.hi, d.written.lo), .found = true };
            if (!FindNextFileW(h, &d).toBool()) break;
        }
    }
    var out: std.ArrayList(u8) = .empty;
    for (paths, st) |p, s| {
        if (s.found) try out.print(arena, "{s}|{d}|{d}\n", .{ p, s.size, s.time }) else try out.print(arena, "{s}|missing\n", .{p});
    }
    return out.items;
}

fn join(hi: u32, lo: u32) u64 {
    return (@as(u64, hi) << 32) | lo;
}
