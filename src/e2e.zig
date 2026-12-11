//! The end-to-end test (`zig build e2e`, and part of `zig build test` when DCP_VC6 and DCP_NINJA are set): a tiny
//! client project built by VC6 through a hand-written build.ninja, driven through the dcp binary (its path the first
//! argument) as a user drives it.
//!
//! The project: src/a.c and src/b.c linked into out/tiny.dll (/NOENTRY, no libraries); the same sources compiled with
//! /DORIGINAL and linked into orig/tiny.dll make the "original" (the target's binary): it differs in one constant of
//! `scale`, so the target is byte but for that function, a draft. The address table comes from the original's map.
//! The test: build, status, list, uncovered, diff, try (two variants, one byte), check --update / check, try --apply
//! of the byte variant, build again: the image equal. The project lives in %TEMP%/dcp-e2e-<pid> and goes at the end.
//!
//!   DCP_VC6    the VC6 installation (the directory holding VC98\)
//!   DCP_NINJA  ninja.exe

const std = @import("std");
const map = @import("map.zig");

const a_c =
    \\#ifdef ORIGINAL
    \\#define K 3
    \\#else
    \\#define K 5
    \\#endif
    \\
    \\int table[4] = { 1, 2, 3, 4 };
    \\
    \\int add(int a, int b) { return a + b; }
    \\
    \\int scale(int x)
    \\{
    \\    return x * K;
    \\}
    \\
    \\int use(void) { return scale(table[1]) + add(1, 2); }
    \\
;

const b_c =
    \\extern int use(void);
    \\
    \\const char *greet(void) { return "hello"; }
    \\
    \\int twice(void) { return use() * 2; }
    \\
;

const variants =
    \\//-- three
    \\int scale(int x)
    \\{
    \\    return x * 3;
    \\}
    \\//-- five
    \\int scale(int x)
    \\{
    \\    return x * 5;
    \\}
    \\
;

fn buildNinja(arena: std.mem.Allocator, vc6: []const u8) ![]const u8 {
    const env = try std.fmt.allocPrint(arena, "set \"PATH={0s}\\VC98\\Bin;{0s}\\Common\\MSDev98\\Bin;%PATH%\"", .{vc6});
    var t: std.ArrayList(u8) = .empty;
    try t.print(arena,
        \\rule cc
        \\  command = cmd /c {0s} && {1s}\VC98\Bin\CL.EXE /nologo /c /O2 $defs /Fo$out $in
        \\
        \\rule link
        \\  command = cmd /c {0s} && set LNKCRT_TIME=0x3f000000&& {1s}\VC98\Bin\LINK.EXE /NOLOGO /OUT:$out /DLL /NOENTRY /NODEFAULTLIB /EXPORT:twice /EXPORT:greet /MAP:$map /MACHINE:IX86 $in
        \\
        \\
    , .{ env, vc6 });
    for ([_][2][]const u8{ .{ "obj", "out" }, .{ "orig", "orig" } }) |d| {
        for ([_][]const u8{ "a", "b" }) |u| {
            try t.print(arena, "build {s}\\{s}.obj: cc src\\{s}.c\n", .{ d[0], u, u });
            if (d[0][1] == 'r') try t.appendSlice(arena, "  defs = /DORIGINAL\n");
        }
        try t.print(arena, "build {1s}\\tiny.dll: link {0s}\\a.obj {0s}\\b.obj\n  map = {1s}\\tiny.map\n\n", .{ d[0], d[1] });
    }
    return t.items;
}

const Ctx = struct {
    arena: std.mem.Allocator,
    io: std.Io,
    exe: []const u8,
    root: []const u8,

    /// dcp's output of a command, its exit code checked.
    fn dcp(c: Ctx, args: []const []const u8, code: u8) ![]const u8 {
        const argv = try std.mem.concat(c.arena, []const u8, &.{ &.{c.exe}, args });
        const r = try std.process.run(c.arena, c.io, .{ .argv = argv, .cwd = .{ .path = c.root } });
        const got: u32 = switch (r.term) {
            .exited => |x| x,
            else => 255,
        };
        if (got != code) {
            std.debug.print("dcp {s}: exit {d}, expected {d}\n{s}{s}\n", .{ try std.mem.join(c.arena, " ", args), got, code, r.stdout, r.stderr });
            return error.TestFailed;
        }
        return r.stdout;
    }
};

/// `text` holds every one of `parts`; else the text shown and an error.
fn expect(what: []const u8, text: []const u8, parts: []const []const u8) !void {
    for (parts) |p| if (std.mem.indexOf(u8, text, p) == null) {
        std.debug.print("e2e {s}: no `{s}` in:\n{s}\n", .{ what, p, text });
        return error.TestFailed;
    };
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    const vc6 = init.environ_map.get("DCP_VC6");
    const ninja = init.environ_map.get("DCP_NINJA");
    if (vc6 == null or ninja == null) {
        std.debug.print("e2e: skipped (DCP_VC6 and DCP_NINJA not set)\n", .{});
        return;
    }
    const dir = std.Io.Dir.cwd();
    const tmp = init.environ_map.get("TEMP") orelse "C:\\Windows\\Temp";
    const root = try std.fmt.allocPrint(arena, "{s}\\dcp-e2e-{d}", .{ tmp, std.os.windows.GetCurrentProcessId() });
    try dir.createDirPath(io, root);
    defer if (init.environ_map.get("DCP_E2E_KEEP") == null) dir.deleteTree(io, root) catch {};
    const t0 = std.Io.Timestamp.now(io, .awake);
    const exe = try dir.realPathFileAlloc(io, args[1], arena); // the commands run in the project
    const c: Ctx = .{ .arena = arena, .io = io, .exe = exe, .root = root };
    const files = [_][2][]const u8{
        .{ "src/a.c", a_c },
        .{ "src/b.c", b_c },
        .{ "variants.c", variants },
        .{ "build.ninja", try buildNinja(arena, try std.mem.replaceOwned(u8, arena, vc6.?, "/", "\\")) },
        .{ "decompanion.toml", try std.fmt.allocPrint(arena, "[build]\ndir = \".\"\nninja = '{s}'\n\n[[target]]\nname = \"tiny\"\npath = \"orig/tiny.dll\"\noutput = \"out/tiny.dll\"\n", .{ninja.?}) },
    };
    for (files) |f| {
        const p = try std.fmt.allocPrint(arena, "{s}/{s}", .{ root, f[0] });
        try dir.createDirPath(io, std.fs.path.dirname(p).?);
        try dir.writeFile(io, .{ .sub_path = p, .data = f[1] });
    }

    // the first build (the original too); no address table yet: no items
    try expect("build", try c.dcp(&.{"build"}, 0), &.{ "exit=0", "tiny: image=differs byte=0/0", "no matched/tiny.txt" });
    // the address table from the original's map: every symbol of our objects
    const m = try map.parse(arena, try dir.readFileAlloc(io, try std.fmt.allocPrint(arena, "{s}/orig/tiny.map", .{root}), arena, .unlimited));
    var table: std.ArrayList(u8) = .empty;
    for (m.symbols) |s| if (s.ours()) try table.print(arena, "0x{x:0>8} {s}\n", .{ s.va, map.undecorate(s.name) });
    try dir.createDirPath(io, try std.fmt.allocPrint(arena, "{s}/addrs", .{root}));
    try dir.writeFile(io, .{ .sub_path = try std.fmt.allocPrint(arena, "{s}/addrs/tiny.txt", .{root}), .data = table.items });

    const st = try c.dcp(&.{"status"}, 0);
    try expect("status", st, &.{ "target=tiny image=differs", "functions count=5 byte=4 draft=1 missing=0 unplaced=0", "section .text" });
    try expect("status (cached)", try c.dcp(&.{ "status", "tiny" }, 0), &.{st});
    try expect("list", try c.dcp(&.{ "list", "--state", "draft" }, 0), &.{" scale "});
    try expect("list all", try c.dcp(&.{"list"}, 0), &.{ "byte ", " add ", " table ", " greet " });
    _ = try c.dcp(&.{"uncovered"}, 0);
    try expect("diff", try c.dcp(&.{ "diff", "scale" }, 0), &.{ "draft ", "scale", "differing=1", "\n- ", "\n+ " });
    try expect("diff of a datum", try c.dcp(&.{ "diff", "table" }, 0), &.{"byte "});
    try expect("try", try c.dcp(&.{ "try", "scale", "variants.c" }, 0), &.{ "variants=2", "1 three: byte", "2 five: draft differing=1" });
    try expect("check --update", try c.dcp(&.{ "check", "--update" }, 0), &.{"matched/tiny.txt written: 6 byte items"});
    try expect("check", try c.dcp(&.{"check"}, 0), &.{"tiny: check ok: 0 of 6 listed items fell, 0 new byte items"});
    try expect("try --apply", try c.dcp(&.{ "try", "scale", "variants.c", "--apply", "1" }, 0), &.{"applied variant 1 three"});
    try expect("build again", try c.dcp(&.{"build"}, 0), &.{ "tiny: image=equal byte=7/7", "new byte", "check ok" });
    try expect("status equal", try c.dcp(&.{"status"}, 0), &.{"target=tiny image=equal"});
    try expect("check --update", try c.dcp(&.{ "check", "--update" }, 0), &.{"matched/tiny.txt written: 7 byte items"});
    // a fallen item fails the guard: scale's constant ours again (5; the original's 3)
    const a_path = try std.fmt.allocPrint(arena, "{s}/src/a.c", .{root});
    const applied = try dir.readFileAlloc(io, a_path, arena, .unlimited);
    try expect("applied", applied, &.{"return x * 3;"});
    try dir.writeFile(io, .{ .sub_path = a_path, .data = try std.mem.replaceOwned(u8, arena, applied, "return x * 3;", "return x * K;") });
    try expect("build fallen", try c.dcp(&.{"build"}, 1), &.{ "fallen 0x", " scale: draft differing=1", "check FAILED: 1 of 7 listed items fell" });
    std.debug.print("e2e: ok ({d} ms)\n", .{@divTrunc(std.Io.Timestamp.now(io, .awake).nanoseconds - t0.nanoseconds, std.time.ns_per_ms)});
}
