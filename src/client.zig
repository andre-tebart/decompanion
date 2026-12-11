//! The client's build run and replayed: Ninja asked for the build's model (ninja.zig; the answers cached in dcp's
//! own directory by the stamps of build.ninja and the files it includes), the client's build command, and single
//! commands of the build replayed with only their outputs elsewhere: a compile (its object, and another text for its
//! source whose `#line 1 "<the unit's file>"` keeps `__FILE__`), a link (its image, map and import library).
//!
//! A replay runs the command's text as Ninja runs it: the text to CreateProcess, in the command's directory, without
//! dcp's own LNKCRT_TIME (the client's commands set theirs).

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config.zig");
const ninja = @import("ninja.zig");
const coff = @import("coff.zig");

const Io = std.Io;

// ------------------------------------------------------------------------------------------------ running

pub const Run = struct { code: u32, out: []const u8 };

const windows = std.os.windows;
extern "kernel32" fn CreatePipe(r: *windows.HANDLE, w: *windows.HANDLE, sa: ?*windows.SECURITY_ATTRIBUTES, size: u32) callconv(.winapi) windows.BOOL;
extern "kernel32" fn SetHandleInformation(h: windows.HANDLE, mask: u32, flags: u32) callconv(.winapi) windows.BOOL;
extern "kernel32" fn ReadFile(h: windows.HANDLE, buf: [*]u8, n: u32, read: *u32, ov: ?*anyopaque) callconv(.winapi) windows.BOOL;
extern "kernel32" fn WaitForSingleObject(h: windows.HANDLE, ms: u32) callconv(.winapi) u32;
extern "kernel32" fn GetExitCodeProcess(h: windows.HANDLE, code: *u32) callconv(.winapi) windows.BOOL;
extern "kernel32" fn SetEnvironmentVariableW(name: [*:0]const u16, value: ?[*:0]const u16) callconv(.winapi) windows.BOOL;

/// Run a command line as Ninja runs it (its text to CreateProcess, in `dir`): its exit code and its output (standard
/// output and error together).
pub fn runCommand(arena: std.mem.Allocator, dir: []const u8, command: []const u8) !Run {
    if (builtin.os.tag != .windows) return error.Unsupported;
    _ = SetEnvironmentVariableW(std.unicode.utf8ToUtf16LeStringLiteral("LNKCRT_TIME"), null);
    var sa: windows.SECURITY_ATTRIBUTES = .{ .nLength = @sizeOf(windows.SECURITY_ATTRIBUTES), .lpSecurityDescriptor = null, .bInheritHandle = .TRUE };
    var rd: windows.HANDLE = undefined;
    var wr: windows.HANDLE = undefined;
    if (!CreatePipe(&rd, &wr, &sa, 0).toBool()) return error.Pipe;
    defer windows.CloseHandle(rd);
    _ = SetHandleInformation(rd, 1, 0); // HANDLE_FLAG_INHERIT off: only the write end goes to the child
    var si = std.mem.zeroes(windows.STARTUPINFOW);
    si.cb = @sizeOf(windows.STARTUPINFOW);
    si.dwFlags = windows.STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    var pi: windows.PROCESS.INFORMATION = undefined;
    const cmd16 = try std.unicode.wtf8ToWtf16LeAllocZ(arena, command);
    const dir16 = try std.unicode.wtf8ToWtf16LeAllocZ(arena, dir);
    const ok = windows.kernel32.CreateProcessW(null, cmd16.ptr, null, null, .TRUE, .{}, null, dir16.ptr, &si, &pi);
    windows.CloseHandle(wr);
    if (!ok.toBool()) return error.Spawn;
    defer windows.CloseHandle(pi.hProcess);
    defer windows.CloseHandle(pi.hThread);
    var out: std.ArrayList(u8) = .empty;
    var buf: [16384]u8 = undefined;
    while (true) {
        var n: u32 = 0;
        if (!ReadFile(rd, &buf, buf.len, &n, null).toBool() or n == 0) break;
        try out.appendSlice(arena, buf[0..n]);
    }
    _ = WaitForSingleObject(pi.hProcess, 0xffff_ffff);
    var code: u32 = 0;
    _ = GetExitCodeProcess(pi.hProcess, &code);
    return .{ .code = code, .out = out.items };
}

/// Run argv (no shell) in `cwd`: exit code and output (standard output, then error).
fn runArgv(arena: std.mem.Allocator, io: Io, argv: []const []const u8, cwd: ?[]const u8) !Run {
    const r = try std.process.run(arena, io, .{ .argv = argv, .cwd = if (cwd) |c| .{ .path = c } else .inherit });
    const code: u32 = switch (r.term) {
        .exited => |c| c,
        else => 255,
    };
    return .{ .code = code, .out = try std.mem.concat(arena, u8, &.{ r.stdout, r.stderr }) };
}

// ------------------------------------------------------------------------------------------------ the model

/// size:mtime of a file, "missing" when it is not there.
fn stamp(arena: std.mem.Allocator, io: Io, path: []const u8) ![]const u8 {
    const st = Io.Dir.cwd().statFile(io, path, .{}) catch return "missing";
    return std.fmt.allocPrint(arena, "{d}:{d}", .{ st.size, st.mtime.nanoseconds });
}

/// The files build.ninja includes (`include` / `subninja`, relative to the build directory).
fn included(arena: std.mem.Allocator, dir: []const u8, text: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeAny(u8, text, "\r\n");
    while (it.next()) |l| {
        const f = std.mem.cutPrefix(u8, l, "include ") orelse std.mem.cutPrefix(u8, l, "subninja ") orelse continue;
        try out.append(arena, try ninja.abs(arena, dir, std.mem.trim(u8, f, " ")));
    }
    return out.items;
}

fn cacheKey(arena: std.mem.Allocator, io: Io, p: config.Project, includes: []const []const u8) ![]const u8 {
    var k: std.ArrayList(u8) = .empty;
    try k.print(arena, "2|{s}|{s}|{s}", .{ p.build_dir, p.ninja, try stamp(arena, io, try std.fmt.allocPrint(arena, "{s}/build.ninja", .{p.build_dir})) });
    for (p.targets) |t| try k.print(arena, "|{s}", .{t.output});
    for (includes) |f| try k.print(arena, "|{s}={s}", .{ f, try stamp(arena, io, f) });
    return k.items;
}

pub const Timing = struct { ninja_ms: i64 = 0, parse_ms: i64 = 0, cached: bool = false };

fn ms(io: Io, since: Io.Timestamp) i64 {
    return @intCast(@divTrunc(Io.Timestamp.now(io, .awake).nanoseconds - since.nanoseconds, std.time.ns_per_ms));
}

/// The build's targets (in the project's order), from Ninja's answers: `ninja -t compdb` and `ninja -t commands
/// <output>` per target, kept in `<work>/ninja.cache` while build.ninja and the files it includes are unchanged.
pub fn model(arena: std.mem.Allocator, io: Io, p: config.Project, work: []const u8, timing: *Timing, msg: *[]const u8) ![]ninja.Target {
    const dir = Io.Dir.cwd();
    const cache_path = try std.fmt.allocPrint(arena, "{s}/ninja.cache", .{work});
    var texts: ?[][]const u8 = null; // compdb, then the commands of each target
    const t0 = Io.Timestamp.now(io, .awake);
    if (dir.readFileAlloc(io, cache_path, arena, .unlimited)) |c| blk: {
        // `key\n` `n\n` n include paths, then per text its length and the text
        var r = Reader{ .s = c };
        const key = r.line() orelse break :blk;
        const n = std.fmt.parseInt(usize, r.line() orelse break :blk, 10) catch break :blk;
        const incs = try arena.alloc([]const u8, n);
        for (incs) |*f| f.* = r.line() orelse break :blk;
        if (!std.mem.eql(u8, key, try cacheKey(arena, io, p, incs))) break :blk;
        const ts = try arena.alloc([]const u8, p.targets.len + 1);
        for (ts) |*t| t.* = r.block() orelse break :blk;
        texts = ts;
        timing.cached = true;
    } else |_| {}
    if (texts == null) {
        const ninja_file = try std.fmt.allocPrint(arena, "{s}/build.ninja", .{p.build_dir});
        const bn = dir.readFileAlloc(io, ninja_file, arena, .unlimited) catch {
            msg.* = try std.fmt.allocPrint(arena, "{s}: no build.ninja: the client's build is not configured", .{p.build_dir});
            return error.Build;
        };
        const ts = try arena.alloc([]const u8, p.targets.len + 1);
        ts[0] = try ninjaOut(arena, io, p, &.{ "-t", "compdb" }, msg);
        for (p.targets, ts[1..]) |t, *x| x.* = try ninjaOut(arena, io, p, &.{ "-t", "commands", t.output }, msg);
        timing.ninja_ms = ms(io, t0);
        const incs = try included(arena, p.build_dir, bn);
        var c: std.ArrayList(u8) = .empty;
        try c.print(arena, "{s}\n{d}\n", .{ try cacheKey(arena, io, p, incs), incs.len });
        for (incs) |f| try c.print(arena, "{s}\n", .{f});
        for (ts) |t| try c.print(arena, "{d}\n{s}", .{ t.len, t });
        dir.createDirPath(io, work) catch {};
        dir.writeFile(io, .{ .sub_path = cache_path, .data = c.items }) catch {};
        texts = ts;
    }
    const t1 = Io.Timestamp.now(io, .awake);
    const outputs = try arena.alloc([]const u8, p.targets.len);
    for (p.targets, outputs) |t, *o| o.* = t.output;
    const m = try ninja.model(arena, p.root, p.build_dir, texts.?[0], texts.?[1..], outputs, msg);
    timing.parse_ms = ms(io, t1);
    return m;
}

const Reader = struct {
    s: []const u8,
    i: usize = 0,
    fn line(r: *Reader) ?[]const u8 {
        const e = std.mem.indexOfScalarPos(u8, r.s, r.i, '\n') orelse return null;
        defer r.i = e + 1;
        return r.s[r.i..e];
    }
    fn block(r: *Reader) ?[]const u8 {
        const n = std.fmt.parseInt(usize, r.line() orelse return null, 10) catch return null;
        if (r.i + n > r.s.len) return null;
        defer r.i += n;
        return r.s[r.i..][0..n];
    }
};

fn ninjaOut(arena: std.mem.Allocator, io: Io, p: config.Project, args: []const []const u8, msg: *[]const u8) ![]const u8 {
    const argv = try std.mem.concat(arena, []const u8, &.{ &.{ p.ninja, "-C", p.build_dir }, args });
    const r = std.process.run(arena, io, .{ .argv = argv }) catch |e| {
        msg.* = try std.fmt.allocPrint(arena, "{s} ([build] ninja): {s}", .{ p.ninja, @errorName(e) });
        return error.Build;
    };
    if (r.term != .exited or r.term.exited != 0) {
        msg.* = try std.fmt.allocPrint(arena, "ninja -C {s} {s}: {s}", .{ p.build_dir, try std.mem.join(arena, " ", args), std.mem.trim(u8, r.stderr, " \r\n") });
        return error.Build;
    }
    return r.stdout;
}

// ------------------------------------------------------------------------------------------------ the build

pub const UnitFailure = struct { target: []const u8, unit: ninja.Unit, log: []const u8 };

pub const BuildReport = struct {
    code: u32,
    out: []const u8, // the build's whole output
    failed: []const UnitFailure, // per unit Ninja names as failed, its command's output
    other: []const ninja.Failure, // the failed commands of no unit (a link, a resource)
    ms: i64,
};

/// The client's build command, run in the project root; its failures per unit.
pub fn build(arena: std.mem.Allocator, io: Io, p: config.Project, targets: []const ninja.Target) !BuildReport {
    const t0 = Io.Timestamp.now(io, .awake);
    const r = try runArgv(arena, io, p.command, p.root);
    const fs = try ninja.failures(arena, r.out);
    var failed: std.ArrayList(UnitFailure) = .empty;
    var other: std.ArrayList(ninja.Failure) = .empty;
    for (fs) |f| {
        var any = false;
        for (p.targets, targets) |pt, t| for (t.units) |u| if (ninja.names(f, u.output)) {
            try failed.append(arena, .{ .target = pt.name, .unit = u, .log = f.log });
            any = true;
        };
        if (!any) try other.append(arena, f);
    }
    return .{ .code = r.code, .out = r.out, .failed = failed.items, .other = other.items, .ms = ms(io, t0) };
}

// ------------------------------------------------------------------------------------------------ replays

pub const Replay = struct { ok: bool, code: u32, log: []const u8, object: []const u8, command: []const u8 };

/// One compile of the unit as the build compiles it, its object written to `<scratch>\<unit>.obj`: with `text`, that
/// text in place of the unit's file (a copy in the scratch directory pinned to the unit's name by `#line 1
/// "src\\x.c"`, which keeps `__FILE__` and the line numbers the build's).
pub fn replayCompile(arena: std.mem.Allocator, io: Io, u: ninja.Unit, text: ?[]const u8, scratch: []const u8) !Replay {
    const dir = Io.Dir.cwd();
    const s = try ninja.abs(arena, scratch, ".");
    try dir.createDirPath(io, s);
    const name = ninja.stem(u.file);
    const obj = try std.fmt.allocPrint(arena, "{s}\\{s}.obj", .{ s, name });
    dir.deleteFile(io, obj) catch {};
    var src: ?[]const u8 = null;
    if (text) |t| {
        const path = try std.fmt.allocPrint(arena, "{s}\\{s}", .{ s, u.file[(std.mem.lastIndexOfScalar(u8, u.file, '/') orelse 0)..] });
        const pin = try std.mem.replaceOwned(u8, arena, u.file, "/", "\\\\");
        try dir.writeFile(io, .{ .sub_path = path, .data = try std.fmt.allocPrint(arena, "#line 1 \"{s}\"\n{s}", .{ pin, t }) });
        src = path;
    }
    const cmd = try ninja.compileCommand(arena, u, src, obj);
    const r = try runCommand(arena, u.dir, cmd);
    dir.deleteFile(io, try std.fmt.allocPrint(arena, "{s}.d", .{obj})) catch {}; // a launcher's depfile
    const exists = if (dir.access(io, obj, .{})) true else |_| false;
    return .{ .ok = r.code == 0 and exists, .code = r.code, .log = r.out, .object = obj, .command = cmd };
}

/// The target's link replayed into `out_dir` with /MAP (and the image, /IMPLIB, /PDB there): the build's image.
pub fn replayLink(arena: std.mem.Allocator, io: Io, t: ninja.Target, out_dir: []const u8) !struct { ok: bool, log: []const u8, image: []const u8, map: []const u8 } {
    const d = try ninja.abs(arena, out_dir, ".");
    try Io.Dir.cwd().createDirPath(io, d);
    const l = try ninja.linkCommand(arena, t, d);
    const r = try runCommand(arena, t.dir, l.command);
    return .{ .ok = r.code == 0, .log = r.out, .image = l.image, .map = l.map };
}

/// The /MAP of the target's image: the build's when its link writes one no older than the image, else one from
/// the link replayed into `<work>/link/<target>`.
pub fn mapFile(arena: std.mem.Allocator, io: Io, name: []const u8, t: ninja.Target, work: []const u8, msg: *[]const u8) ![]const u8 {
    const dir = Io.Dir.cwd();
    if (t.map) |m| fresh: {
        const ms_ = dir.statFile(io, m, .{}) catch break :fresh;
        const is = dir.statFile(io, t.image, .{}) catch break :fresh;
        if (ms_.mtime.nanoseconds >= is.mtime.nanoseconds) return m;
    }
    const r = try replayLink(arena, io, t, try std.fmt.allocPrint(arena, "{s}/link/{s}", .{ work, name }));
    if (!r.ok) {
        msg.* = try std.fmt.allocPrint(arena, "the replayed link of {s} failed:\n{s}", .{ name, r.log });
        return error.Build;
    }
    return r.map;
}

/// Two objects alike but for the COFF timestamp and .debug$S (S_OBJNAME holds the /Fo path); with `pinned` also
/// but for the `.file` symbol (the path the compiler was given: a replay of other text compiles a copy elsewhere,
/// `#line` keeps `__FILE__` only). Relocations compare by their symbols' names.
pub fn sameObject(a: []const u8, b: []const u8, pinned: bool) bool {
    const x = coff.Obj.parse(a) catch return false;
    const y = coff.Obj.parse(b) catch return false;
    if (x.nsections != y.nsections) return false;
    for (1..@as(usize, x.nsections) + 1) |k| {
        const p = x.section(k);
        const q = y.section(k);
        if (!std.mem.eql(u8, p.name, q.name)) return false;
        if (std.mem.eql(u8, p.name, ".debug$S")) continue;
        if (p.chars != q.chars or p.size != q.size or p.nrelocs != q.nrelocs) return false;
        if ((p.data == null) != (q.data == null) or (p.data != null and !std.mem.eql(u8, p.data.?, q.data.?))) return false;
        for (0..p.nrelocs) |r| {
            const m = p.reloc(r);
            const n = q.reloc(r);
            if (m.offset != n.offset or m.typ != n.typ or !std.mem.eql(u8, x.symbol(m.symbol).name, y.symbol(n.symbol).name)) return false;
        }
    }
    var i = x.symbols();
    var j = y.symbols();
    while (i.next()) |s| {
        const t = j.next() orelse return false;
        if (pinned and std.mem.eql(u8, s.name, ".file")) {
            if (!std.mem.eql(u8, t.name, ".file")) return false;
            continue;
        }
        if (!std.mem.eql(u8, s.name, t.name) or s.value != t.value or s.secnum != t.secnum or s.typ != t.typ or s.cls != t.cls) return false;
        if (!std.mem.eql(u8, s.name, ".debug$S") and !std.mem.eql(u8, s.aux, t.aux)) return false;
    }
    return j.next() == null;
}
