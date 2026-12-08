//! dcp: the dev command line of the readers (to be replaced by the real commands).
//!   dcp dump-pe <image>                    headers, sections, directories, imports, exports, relocations
//!   dcp dump-obj <obj>                     sections, symbols, relocation counts by type
//!   dcp disasm <image> <addr> [count]      `count` instructions from `addr` (default 20)
//!   dcp disasm-obj <obj> <symbol>          a function of an object, its relocations named
//! The project's (the decompanion.toml above the cwd, or --root DIR; dcp's own files in <root>/build/dcp, or DCP_WORK):
//!   dcp model                              the client's build as Ninja gives it: per target its link and units
//!   dcp build                              run the client's build; its failures per unit
//!   dcp replay <target> <unit> [file]      the unit's compile replayed (with the text of `file`): its object
//!                                          against the build's
//!   dcp map <target>                       the target's /MAP (the build's, else the link replayed with /MAP)
//!   dcp addrs [target]                     the address comments of the sources: address, kind, name, file:line

const std = @import("std");
pub const pe = @import("pe.zig");
pub const coff = @import("coff.zig");
pub const dis = @import("dis.zig");
pub const config = @import("config.zig");
pub const ninja = @import("ninja.zig");
pub const client = @import("client.zig");
pub const map = @import("map.zig");
pub const addrs = @import("addrs.zig");

const usage =
    \\usage: dcp dump-pe <image>
    \\       dcp dump-obj <obj>
    \\       dcp disasm <image> <addr> [count]
    \\       dcp disasm-obj <obj> <symbol>
    \\       dcp [--root DIR] model | build | replay <target> <unit> [file] | map <target> | addrs [target]
    \\
;

const project_commands = [_][]const u8{ "model", "build", "replay", "map", "addrs" };

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    var args = try init.minimal.args.toSlice(arena);
    var buf: [64 * 1024]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(init.io, &buf); // streaming: stdout may be a pipe
    const w = &fw.interface;
    defer w.flush() catch {};
    var root: ?[]const u8 = null;
    if (args.len >= 3 and std.mem.eql(u8, args[1], "--root")) {
        root = args[2];
        args = args[2..];
    }
    if (args.len >= 2) for (project_commands) |c| if (std.mem.eql(u8, args[1], c)) {
        return projectCommand(init, w, root, args[1..]) catch |e| switch (e) {
            error.Failed => return e,
            else => {
                try w.print("dcp: {s}\n", .{@errorName(e)});
                return fail(w, "");
            },
        };
    };
    if (args.len < 3) return fail(w, usage);
    const cmd = args[1];
    const data = std.Io.Dir.cwd().readFileAlloc(init.io, args[2], init.gpa, .unlimited) catch |e| {
        try w.print("dcp: {s}: {s}\n", .{ args[2], @errorName(e) });
        return fail(w, "");
    };
    defer init.gpa.free(data);
    if (std.mem.eql(u8, cmd, "dump-pe")) {
        try dumpPe(w, try pe.Image.parse(data));
    } else if (std.mem.eql(u8, cmd, "dump-obj")) {
        try dumpObj(w, try coff.Obj.parse(data));
    } else if (std.mem.eql(u8, cmd, "disasm") and args.len >= 4) {
        const img = try pe.Image.parse(data);
        const addr = try parseNum(args[3]);
        const count = if (args.len >= 5) try parseNum(args[4]) else 20;
        const code = img.fileBytes(addr) orelse return fail(w, "dcp: no file bytes at that address\n");
        try disasm(w, code, addr, count, null);
    } else if (std.mem.eql(u8, cmd, "disasm-obj") and args.len >= 4) {
        const obj = try coff.Obj.parse(data);
        const sym = obj.find(args[3]) orelse return fail(w, "dcp: no such defined symbol\n");
        const sec = obj.section(@intCast(sym.secnum));
        const e = obj.extent(sym);
        try w.print("{s}  section {d} {s}  0x{x}..0x{x} (code ..0x{x})\n", .{ sym.name, sec.number, sec.name, e.start, e.end, e.code_end });
        const d = sec.data orelse return;
        try disasm(w, d[e.start..e.code_end], e.start, std.math.maxInt(u32), .{ .obj = &obj, .sec = sec });
    } else return fail(w, usage);
}

/// The directory above the cwd holding decompanion.toml.
fn findRoot(arena: std.mem.Allocator, io: std.Io) ![]const u8 {
    var buf: [1024]u8 = undefined;
    const n = try std.Io.Dir.cwd().realPath(io, &buf);
    var d: []const u8 = try arena.dupe(u8, buf[0..n]);
    while (true) {
        const f = try std.fmt.allocPrint(arena, "{s}/{s}", .{ d, config.file_name });
        if (std.Io.Dir.cwd().access(io, f, .{})) return d else |_| {}
        d = std.fs.path.dirname(d) orelse return error.NoProject;
    }
}

fn ms(io: std.Io, since: std.Io.Timestamp) f64 {
    return @as(f64, @floatFromInt(std.Io.Timestamp.now(io, .awake).nanoseconds - since.nanoseconds)) / std.time.ns_per_ms;
}

fn projectCommand(init: std.process.Init, w: *std.Io.Writer, root_arg: ?[]const u8, args: []const []const u8) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const t0 = std.Io.Timestamp.now(io, .awake);
    const root = root_arg orelse try findRoot(arena, io);
    var msg: []const u8 = "";
    const p = config.load(arena, io, root, &msg) catch |e| return failMsg(w, e, msg);
    const work = init.environ_map.get("DCP_WORK") orelse try std.fmt.allocPrint(arena, "{s}/build/dcp", .{p.root});
    var timing: client.Timing = .{};
    const targets = client.model(arena, io, p, work, &timing, &msg) catch |e| return failMsg(w, e, msg);
    const cmd = args[0];
    if (std.mem.eql(u8, cmd, "model")) {
        for (p.targets, targets) |pt, t| {
            try w.print("target={s}  output={s}  image={s}  units={d}  map={s}\n  link dir={s}  linker={s}\n", .{ pt.name, t.output, t.image, t.units.len, t.map orelse "-", t.dir, t.linker });
            for (t.env) |v| try w.print("  env {s}={s}\n", .{ v.name, v.value });
            try w.print("  defines", .{});
            for (t.defines) |d| try w.print(" {s}", .{d});
            try w.writeAll("\n");
            for (t.units) |u| try w.print("  unit {s}  linked={}  object={s}\n", .{ u.file, u.linked, u.object });
        }
        try w.print("ninja_ms={d} parse_ms={d} cached={} total_ms={d:.1}\n", .{ timing.ninja_ms, timing.parse_ms, timing.cached, ms(io, t0) });
    } else if (std.mem.eql(u8, cmd, "build")) {
        const r = try client.build(arena, io, p, targets);
        try w.print("build: {s}  exit={d}  ms={d}\n", .{ try std.mem.join(arena, " ", p.command), r.code, r.ms });
        for (r.failed) |f| {
            try w.print("  FAIL {s} {s}\n", .{ f.target, f.unit.file });
            var it = std.mem.splitScalar(u8, f.log, '\n');
            while (it.next()) |l| try w.print("       {s}\n", .{l});
        }
        for (r.other) |f| try w.print("  FAIL {s}\n       {s}\n", .{ f.outputs, f.log });
        if (r.code != 0 and r.failed.len == 0 and r.other.len == 0) try w.print("{s}\n", .{r.out});
        if (r.code != 0) return fail(w, "");
    } else if (std.mem.eql(u8, cmd, "replay") and args.len >= 3) {
        const k = targetIndex(p, args[1]) orelse return fail(w, "dcp: no such target\n");
        const u = targets[k].unitNamed(args[2]) orelse return fail(w, "dcp: no such unit\n");
        const text = if (args.len >= 4) try std.Io.Dir.cwd().readFileAlloc(io, args[3], arena, .unlimited) else null;
        const r = try client.replayCompile(arena, io, u, text, try std.fmt.allocPrint(arena, "{s}/replay/{s}", .{ work, p.targets[k].name }));
        try w.print("replay {s} {s}: ok={} exit={d} object={s}\n  command: {s}\n", .{ p.targets[k].name, u.file, r.ok, r.code, r.object, r.command });
        if (r.log.len > 0) try w.print("{s}\n", .{r.log});
        if (r.ok) {
            const ours = try std.Io.Dir.cwd().readFileAlloc(io, r.object, arena, .unlimited);
            const built = try std.Io.Dir.cwd().readFileAlloc(io, u.object, arena, .unlimited);
            try w.print("  the build's object: {s}  same={}\n", .{ u.object, client.sameObject(ours, built, text != null) });
        }
        try w.print("ms={d:.1}\n", .{ms(io, t0)});
    } else if (std.mem.eql(u8, cmd, "map") and args.len >= 2) {
        const k = targetIndex(p, args[1]) orelse return fail(w, "dcp: no such target\n");
        const path = client.mapFile(arena, io, p.targets[k].name, targets[k], work, &msg) catch |e| return failMsg(w, e, msg);
        const m = try map.parse(arena, try std.Io.Dir.cwd().readFileAlloc(io, path, arena, .unlimited));
        var ours: usize = 0;
        var funcs: usize = 0;
        for (m.symbols) |s| if (s.ours()) {
            ours += 1;
            if (s.function) funcs += 1;
        };
        try w.print("map={s}  module={s}  base=0x{x}  sections={d}  symbols={d}  ours={d}  functions={d}  ms={d:.1}\n", .{ path, m.module, m.base, m.sections.len, m.symbols.len, ours, funcs, ms(io, t0) });
    } else if (std.mem.eql(u8, cmd, "addrs")) {
        const views = try arena.alloc(addrs.TargetView, p.targets.len);
        for (p.targets, targets, views) |pt, t, *v| {
            const units = try arena.alloc([]const u8, t.units.len);
            for (t.units, units) |u, *x| x.* = u.file;
            v.* = .{ .name = pt.name, .defines = t.defines, .units = units };
        }
        const t1 = std.Io.Timestamp.now(io, .awake);
        const srcs = try addrs.readSources(arena, io, p.root);
        const lex_ms = ms(io, t1);
        const t2 = std.Io.Timestamp.now(io, .awake);
        const entries = try addrs.resolve(arena, srcs, views);
        const resolve_ms = ms(io, t2);
        for (p.targets, entries) |pt, es| {
            if (args.len >= 2 and !std.mem.eql(u8, args[1], pt.name)) continue;
            var counts: [5]usize = @splat(0);
            for (es) |e| {
                counts[@backingInt(e.kind)] += 1;
                try w.print("{s} 0x{x:0>8} {s} {s} {s}:{d}\n", .{ pt.name, e.addr, @tagName(e.kind), e.name, e.file, e.line });
            }
            try w.print("target={s} functions={d} data={d} extern={d} views={d} removed={d}\n", .{ pt.name, counts[0], counts[1], counts[2], counts[3], counts[4] });
        }
        try w.print("files={d} lex_ms={d:.1} resolve_ms={d:.1} total_ms={d:.1}\n", .{ srcs.len, lex_ms, resolve_ms, ms(io, t0) });
    } else return fail(w, usage);
}

fn targetIndex(p: config.Project, name: []const u8) ?usize {
    for (p.targets, 0..) |t, k| if (std.mem.eql(u8, t.name, name)) return k;
    return null;
}

fn failMsg(w: *std.Io.Writer, e: anyerror, msg: []const u8) error{Failed} {
    w.print("dcp: {s}\n", .{if (msg.len > 0) msg else @errorName(e)}) catch {};
    return fail(w, "");
}

fn fail(w: *std.Io.Writer, msg: []const u8) error{Failed} {
    w.writeAll(msg) catch {};
    w.flush() catch {};
    return error.Failed;
}

fn parseNum(s: []const u8) !u32 {
    if (std.mem.startsWith(u8, s, "0x")) return std.fmt.parseInt(u32, s[2..], 16);
    return std.fmt.parseInt(u32, s, 10);
}

fn dumpPe(w: *std.Io.Writer, img: pe.Image) !void {
    try w.print("machine=0x{x} timestamp=0x{x} base=0x{x} entry=0x{x} image_size=0x{x} headers_size=0x{x} linker={d}.{d} subsystem={d} dll={}\n", .{
        img.machine, img.timestamp, img.base, img.entry, img.image_size, img.headers_size, img.linker_major, img.linker_minor, img.subsystem, img.isDll(),
    });
    try w.writeAll("sections:\n");
    for (0..img.nsections) |k| {
        const s = img.section(k);
        try w.print("  {d} {s:<8} va=0x{x:0>8} vsize=0x{x:0>6} raw_off=0x{x:0>6} raw_size=0x{x:0>6} chars=0x{x:0>8}\n", .{ k, s.name, s.va, s.vsize, s.raw_off, s.raw_size, s.chars });
    }
    try w.writeAll("directories:\n");
    for (0..16) |k| if (img.directory(k)) |d| try w.print("  {d:>2} va=0x{x:0>8} size=0x{x}\n", .{ k, d.va, d.size });
    var nimp: usize = 0;
    var it = img.imports();
    try w.writeAll("imports:\n");
    while (it.next()) |i| : (nimp += 1) {
        if (i.name) |n| try w.print("  0x{x:0>8} {s}!{s}\n", .{ i.slot, i.dll, n }) else try w.print("  0x{x:0>8} {s}!#{d}\n", .{ i.slot, i.dll, i.ordinal });
    }
    try w.print("imports={d}\n", .{nimp});
    var ex = img.exports();
    var nexp: usize = 0;
    if (img.exportDllName()) |n| try w.print("exports of {s}:\n", .{n});
    while (ex.next()) |e| : (nexp += 1) {
        try w.print("  {d:>4} 0x{x:0>8} {s}{s}{s}\n", .{ e.ordinal, e.va, e.name orelse "-", if (e.forwarder != null) " -> " else "", e.forwarder orelse "" });
    }
    try w.print("exports={d}\n", .{nexp});
    var rel = img.relocations();
    var nrel: usize = 0;
    while (rel.next()) |_| nrel += 1;
    try w.print("relocations={d}\n", .{nrel});
}

fn dumpObj(w: *std.Io.Writer, obj: coff.Obj) !void {
    var by_type = std.mem.zeroes([0x15]usize);
    try w.writeAll("sections:\n");
    for (1..obj.nsections + 1) |k| {
        const s = obj.section(k);
        try w.print("  {d:>3} {s:<12} size=0x{x:0>5} relocs={d:<4} chars=0x{x:0>8}\n", .{ k, s.name, s.size, s.nrelocs, s.chars });
        for (0..s.nrelocs) |r| {
            const typ = s.reloc(r).typ;
            if (typ < by_type.len) by_type[typ] += 1;
        }
    }
    try w.writeAll("symbols:\n");
    var it = obj.symbols();
    while (it.next()) |s| {
        try w.print("  {d:>4} sec={d:>3} val=0x{x:0>8} typ=0x{x:0>2} cls={d:>3} {s}", .{ s.index, s.secnum, s.value, s.typ, s.cls, s.name });
        if (coff.Obj.sectionAux(s)) |a| try w.print("  [len=0x{x} relocs={d} sel={d} assoc={d}]", .{ a.length, a.nrelocs, a.selection, a.number });
        try w.writeAll("\n");
    }
    try w.writeAll("relocations:");
    for (by_type, 0..) |n, typ| if (n > 0) try w.print(" {s}={d}", .{ coff.rel.name(@intCast(typ)), n });
    try w.writeAll("\n");
}

const ObjCtx = struct { obj: *const coff.Obj, sec: coff.Section };

fn disasm(w: *std.Io.Writer, code: []const u8, addr: u32, count: u32, ctx: ?ObjCtx) !void {
    var off: usize = 0;
    var n: u32 = 0;
    var text: [96]u8 = undefined;
    while (off < code.len and n < count) : (n += 1) {
        const at = addr +% @as(u32, @intCast(off));
        const i = dis.decode(code[off..], at) orelse {
            try w.print("0x{x:0>8}  {x:0>2}  (bad)\n", .{ at, code[off] });
            return;
        };
        var hex: [32]u8 = undefined;
        const h = std.fmt.bufPrint(&hex, "{x}", .{code[off..][0..@min(i.len, 10)]}) catch unreachable;
        try w.print("0x{x:0>8}  {s:<20} {s}", .{ at, h, i.text(&text) });
        if (ctx) |c| for (0..c.sec.nrelocs) |k| {
            const r = c.sec.reloc(k);
            if (r.offset >= at and r.offset < at + i.len)
                try w.print("   ; {s} {s} at +{d}", .{ coff.rel.name(r.typ), c.obj.symbol(r.symbol).name, r.offset - at });
        };
        try w.writeAll("\n");
        off += i.len;
    }
}

test {
    _ = pe;
    _ = coff;
    _ = dis;
    _ = config;
    _ = ninja;
    _ = client;
    _ = map;
    _ = addrs;
    _ = @import("xcheck.zig");
}
