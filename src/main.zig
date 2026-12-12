//! dcp: the dev command line of the readers (to be replaced by the real commands).
//!   dcp dump-pe <image>                    headers, sections, directories, imports, exports, relocations
//!   dcp dump-obj <obj>                     sections, symbols, relocation counts by type
//!   dcp disasm <image> <addr> [count]      `count` instructions from `addr` (default 20)
//!   dcp disasm-obj <obj> <symbol>          a function of an object, its relocations named
//! The project's (the decompanion.toml above the cwd, or --root DIR; dcp's own files in <root>/build/dcp, or DCP_WORK):
//!   dcp model                              the client's build as Ninja gives it: per target its link and units
//!   dcp build                              run the client's build; its failures per unit; then per target the
//!                                          status line and the guard (`check`): fails when an item fell
//!   dcp replay <target> <unit> [file]      the unit's compile replayed (with the text of `file`): its object
//!                                          against the build's
//!   dcp map <target>                       the target's /MAP (the build's, else the link replayed with /MAP)
//! A target's comparison with the original (compare.zig; the target: the first one by default). status, list,
//! uncovered, check and build read its outcome from the result cache (cache.zig) while the inputs are unchanged; diff
//! and try compare the one item they show. The output goes through sys.zig's writer (any console, file or pipe):
//!   dcp status [target] [--time]           progress: the items by state (count and bytes), library code, per
//!                                          section of the original what covers its bytes, the image's sha256
//!   dcp list [target] [--state S] [--unit U] [--by diff]
//!                                          what still needs matching: per item its state, original address,
//!                                          name, size, differing bytes, unit (a draft's first difference and
//!                                          size difference after them)
//!   dcp uncovered [target] [--kind K]      the original's ranges no item, library code or literal covers, by
//!                                          class (directory:<name>, fill, zero, other)
//!   dcp diff [target] <name|0xaddr> [--context N]
//!                                          an item side by side (diff.zig): a function's instructions aligned,
//!                                          data as hex rows (N: the lines or rows shown around a difference;
//!                                          default: all)
//!   dcp try [target] <name> <variants file> [--apply N]
//!                                          each variant of a function's text compiled in a copy of its unit and
//!                                          judged from the object (trial.zig), one row per variant; --apply N
//!                                          writes variant N into the unit's source
//!   dcp check [target] [--update]          the regression guard: every item of matched/<target>.txt still byte
//!                                          (else exit 1, the fallen named), the new byte items reported; the
//!                                          status line; --update rewrites the list (every target by default)

const std = @import("std");
pub const pe = @import("pe.zig");
pub const coff = @import("coff.zig");
pub const dis = @import("dis.zig");
pub const config = @import("config.zig");
pub const ninja = @import("ninja.zig");
pub const client = @import("client.zig");
pub const map = @import("map.zig");
pub const addrs = @import("addrs.zig");
pub const compare = @import("compare.zig");
pub const lib = @import("lib.zig");
pub const diff = @import("diff.zig");
pub const trial = @import("trial.zig");
pub const sys = @import("sys.zig");
pub const cache = @import("cache.zig");

const usage =
    \\usage: dcp dump-pe <image>
    \\       dcp dump-obj <obj>
    \\       dcp disasm <image> <addr> [count]
    \\       dcp disasm-obj <obj> <symbol>
    \\       dcp [--root DIR] model | build | replay <target> <unit> [file] | map <target>
    \\       dcp [--root DIR] status [target] [--time] | uncovered [target] [--kind K]
    \\       dcp [--root DIR] list [target] [--state byte|draft|missing|unplaced] [--unit U] [--by diff]
    \\       dcp [--root DIR] diff [target] <name|0xaddr> [--context N]
    \\       dcp [--root DIR] try [target] <name> <variants file> [--apply N]
    \\       dcp [--root DIR] check [target] [--update]
    \\
;

const project_commands = [_][]const u8{ "model", "build", "replay", "map", "status", "list", "uncovered", "diff", "try", "check" };

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    var args = try init.minimal.args.toSlice(arena);
    var buf: [64 * 1024]u8 = undefined;
    var out = sys.Stdout.init(&buf); // not std's file writer: Git Bash's pipes (sys.zig)
    const w = &out.interface;
    defer w.flush() catch {};
    var root: ?[]const u8 = null;
    if (args.len >= 3 and std.mem.eql(u8, args[1], "--root")) {
        root = args[2];
        args = args[2..];
    }
    if (args.len >= 2) for (project_commands) |c| if (std.mem.eql(u8, args[1], c)) {
        return projectCommand(init, w, root, args[1..]) catch |e| switch (e) {
            error.Failed => std.process.exit(1), // the reason already written (fail flushed)
            else => {
                _ = failMsg(w, e, "") == error.Failed; // written
                std.process.exit(1);
            },
        };
    };
    if (args.len < 3) return fail(w, usage);
    const cmd = args[1];
    const data = std.Io.Dir.cwd().readFileAlloc(init.io, args[2], init.gpa, .unlimited) catch |e| {
        return failMsg(w, e, try std.fmt.allocPrint(arena, "{s}: {s}", .{ args[2], @errorName(e) }));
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
        var fallen: usize = 0;
        if (r.code == 0) for (p.targets, targets) |pt, t| {
            const o = outcome(arena, io, p, pt, t, work, &msg, null) catch |e| return failMsg(w, e, msg);
            fallen += try guard(arena, io, w, p.root, pt, o, false);
        };
        if (r.code != 0 or fallen > 0) return fail(w, "");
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
    } else if (std.mem.eql(u8, cmd, "check")) {
        var update = false;
        var only: ?[]const u8 = null;
        for (args[1..]) |a| {
            if (std.mem.eql(u8, a, "--update")) update = true else if (only == null and a.len > 0 and a[0] != '-') only = a else return fail(w, usage);
        }
        if (only) |n| if (targetIndex(p, n) == null) return fail(w, "dcp: no such target\n");
        var fallen: usize = 0;
        for (p.targets, targets) |pt, t| {
            if (only) |n| if (!std.mem.eql(u8, n, pt.name)) continue;
            const o = outcome(arena, io, p, pt, t, work, &msg, null) catch |e| return failMsg(w, e, msg);
            fallen += try guard(arena, io, w, p.root, pt, o, update);
        }
        try w.print("ms={d:.1}\n", .{ms(io, t0)});
        if (fallen > 0) return fail(w, "");
    } else if (std.mem.eql(u8, cmd, "diff") or std.mem.eql(u8, cmd, "try")) {
        // [target] then the positional words; --context N, --apply N
        var pos: std.ArrayList([]const u8) = .empty;
        var context: ?u32 = null;
        var apply: ?usize = null;
        var k: usize = 1;
        while (k < args.len) : (k += 1) {
            const a = args[k];
            if ((std.mem.eql(u8, a, "--context") or std.mem.eql(u8, a, "--apply")) and k + 1 < args.len) {
                k += 1;
                const v = std.fmt.parseInt(u32, args[k], 10) catch return fail(w, usage);
                if (a[2] == 'c') context = v else apply = v;
            } else if (a.len > 0 and a[0] != '-') try pos.append(arena, a) else return fail(w, usage);
        }
        const want: usize = if (cmd[0] == 'd') 1 else 2;
        if (pos.items.len != want and pos.items.len != want + 1) return fail(w, usage);
        const ti = if (pos.items.len > want) targetIndex(p, pos.items[0]) orelse return fail(w, "dcp: no such target\n") else 0;
        const rest = pos.items[pos.items.len - want ..];
        const map_path = client.mapFile(arena, io, p.targets[ti].name, targets[ti], work, &msg) catch |e| return failMsg(w, e, msg);
        var in = loadTarget(arena, io, p.targets[ti], targets[ti], p.root, map_path, &msg) catch |e| return failMsg(w, e, msg);
        in.keep = true;
        in.items = false; // the one item, below
        in.summary = false;
        const r = try compare.run(arena, io, in);
        const i = findItem(r, rest[0]) orelse {
            return failMsg(w, error.Failed, try std.fmt.allocPrint(arena, "{s}: no item of the table of {s}", .{ rest[0], p.targets[ti].name }));
        };
        try compare.one(r, arena, i);
        if (cmd[0] == 'd') {
            try diff.show(arena, w, r, i, context);
            try w.print("ms={d:.1}\n", .{ms(io, t0)});
        } else try tryVariants(arena, io, w, r, i, targets[ti], p.targets[ti].name, work, rest[1], apply, t0);
    } else if (std.mem.eql(u8, cmd, "status") or std.mem.eql(u8, cmd, "list") or std.mem.eql(u8, cmd, "uncovered")) {
        var o: Opts = .{};
        var k: usize = 1;
        while (k < args.len) : (k += 1) {
            const a = args[k];
            const val = k + 1 < args.len;
            if (std.mem.eql(u8, a, "--time")) {
                o.time = true;
            } else if (std.mem.eql(u8, a, "--state") and val) {
                k += 1;
                o.state = std.meta.stringToEnum(compare.State, args[k]) orelse return fail(w, "dcp: --state byte|draft|missing|unplaced\n");
            } else if (std.mem.eql(u8, a, "--unit") and val) {
                k += 1;
                o.unit = args[k];
            } else if (std.mem.eql(u8, a, "--by") and val and std.mem.eql(u8, args[k + 1], "diff")) {
                k += 1;
                o.by_diff = true;
            } else if (std.mem.eql(u8, a, "--kind") and val) {
                k += 1;
                o.kind = args[k];
            } else if (a.len > 0 and a[0] != '-' and o.target == null) {
                o.target = a;
            } else return fail(w, usage);
        }
        const ti = if (o.target) |n| targetIndex(p, n) orelse return fail(w, "dcp: no such target\n") else 0;
        if (p.targets.len == 0) return fail(w, "dcp: no target\n");
        const t1 = std.Io.Timestamp.now(io, .awake);
        var cached = false;
        const oc = outcome(arena, io, p, p.targets[ti], targets[ti], work, &msg, &cached) catch |e| return failMsg(w, e, msg);
        const cmp_ms = ms(io, t1);
        const r = oc.r;
        if (std.mem.eql(u8, cmd, "status")) {
            try status(w, p.targets[ti], oc);
        } else if (std.mem.eql(u8, cmd, "list")) {
            try list(arena, w, r, o);
        } else {
            for (r.gaps) |g| {
                var kb: [32]u8 = undefined;
                const kind = if (g.kind == .directory) try std.fmt.bufPrint(&kb, "directory:{s}", .{compare.directory_names[g.dir]}) else @tagName(g.kind);
                if (o.kind) |want| if (!std.mem.eql(u8, want, kind) and !std.mem.eql(u8, want, @tagName(g.kind))) continue;
                var sec: []const u8 = "-";
                for (r.sections) |x| if (g.lo -% x.va < x.size) {
                    sec = x.name;
                };
                try w.print("0x{x:0>8} 0x{x:0>8} {d} {s} {s}\n", .{ g.lo, g.hi, g.hi - g.lo, sec, kind });
            }
        }
        if (o.time) try w.print("ms: model={d:.1} {s}={d:.1} total={d:.1}\n", .{ ms(io, t0) - cmp_ms, if (cached) "cached" else "compare", cmp_ms, ms(io, t0) });
    } else return fail(w, usage);
}

/// The item of a name (`name` or `unit:name` of the table, or its symbol) or of an original address (`0x...`: the
/// item there, else the one holding it).
fn findItem(r: compare.Result, key: []const u8) ?usize {
    if (std.mem.startsWith(u8, key, "0x")) {
        const a = std.fmt.parseInt(u32, key[2..], 16) catch return null;
        var best: ?usize = null;
        for (r.items, 0..) |it, k| {
            if (it.addr == a) return k;
            if (it.addr < a and a - it.addr < @max(it.size, 1)) best = k;
        }
        return best;
    }
    for (r.items, 0..) |it, k| if (std.mem.eql(u8, it.name, key)) return k;
    for (r.items, 0..) |it, k| {
        const sym = it.name[if (std.mem.indexOfScalar(u8, it.name, ':')) |c| c + 1 else 0..];
        if (std.mem.eql(u8, sym, key)) return k;
    }
    return null;
}

/// `dcp try`: the variants compiled in parallel (each in its own scratch directory), one row each; with `apply` the
/// variant written into the unit's source.
fn tryVariants(arena: std.mem.Allocator, io: std.Io, w: *std.Io.Writer, r: compare.Result, i: usize, t: ninja.Target, tname: []const u8, work: []const u8, file: []const u8, apply: ?usize, t0: std.Io.Timestamp) !void {
    const c = r.ctx.?;
    const it = r.items[i];
    if (!it.function or it.obj == compare.none) return failMsg(w, error.Failed, try std.fmt.allocPrint(arena, "{s}: not a function of our objects", .{it.name}));
    const o = c.in.objects[it.obj];
    if (o.lib != null) return failMsg(w, error.Failed, try std.fmt.allocPrint(arena, "{s}: library code ({s}:{s})", .{ it.name, o.lib.?, o.name }));
    const u = t.unitNamed(o.unit) orelse return failMsg(w, error.Failed, try std.fmt.allocPrint(arena, "{s}: no unit {s} in the build", .{ it.name, o.unit }));
    const sym = o.obj.symbol(it.sym).name;
    const vs = try trial.variants(arena, try std.Io.Dir.cwd().readFileAlloc(io, file, arena, .unlimited));
    if (vs.len == 0) return failMsg(w, error.Failed, try std.fmt.allocPrint(arena, "{s}: no variant (each starts with a line `//-- <label>`)", .{file}));
    const text = try std.Io.Dir.cwd().readFileAlloc(io, u.source, arena, .unlimited);
    const name = coff.undecorate(sym);
    const span = trial.definition(arena, text, name, try ninja.defines(arena, u)) catch |e| return failMsg(w, e, try std.fmt.allocPrint(arena, "{s}: {s} of {s} by a plain scan ({s})", .{ u.file, name, if (e == error.Ambiguous) "more than one definition the compile may see" else "no definition", @errorName(e) }));
    if (apply) |n| {
        if (n < 1 or n > vs.len) return failMsg(w, error.Failed, try std.fmt.allocPrint(arena, "--apply {d}: the file holds {d} variants", .{ n, vs.len }));
        if (span.keep.len > 0) return failMsg(w, error.Failed, try std.fmt.allocPrint(arena, "--apply: {s} in {s} has #if branches inside it; apply by hand", .{ name, u.file }));
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = u.source, .data = try trial.replaced(arena, text, span, vs[n - 1].text) });
        try w.print("applied variant {d} {s} to {s}\n", .{ n, vs[n - 1].label, u.file });
        return;
    }
    try w.print("try {s} 0x{x:0>8} {s} unit={s} variants={d}  (the build's: {t} differing={d})\n", .{ tname, it.addr, it.name, o.unit, vs.len, it.state, it.diff });
    const Job = struct {
        arena: std.heap.ArenaAllocator,
        text: []const u8,
        dir: []const u8,
        out: compiler_out = .{},
        const compiler_out = struct { ok: bool = false, log: []const u8 = "", outcome: trial.Outcome = .{ .state = .missing }, ms: f64 = 0, err: ?anyerror = null };

        fn run(j: *@This(), io_: std.Io, u_: ninja.Unit, c_: *const compare.Ctx, it_: compare.Item, sym_: []const u8) void {
            j.go(io_, u_, c_, it_, sym_) catch |e| {
                j.out.err = e;
            };
        }
        fn go(j: *@This(), io_: std.Io, u_: ninja.Unit, c_: *const compare.Ctx, it_: compare.Item, sym_: []const u8) !void {
            const a = j.arena.allocator();
            const s0 = std.Io.Timestamp.now(io_, .awake);
            const rp = try client.replayCompile(a, io_, u_, j.text, j.dir);
            j.out.ms = ms(io_, s0);
            j.out.ok = rp.ok;
            j.out.log = rp.log;
            if (!rp.ok) return;
            const data = try std.Io.Dir.cwd().readFileAlloc(io_, rp.object, a, .unlimited);
            const obj = try coff.Obj.parse(data);
            j.out.outcome = try trial.judge(a, c_, it_, &obj, sym_);
        }
    };
    const jobs = try arena.alloc(Job, vs.len);
    var g: std.Io.Group = .init;
    for (vs, jobs, 0..) |v, *j, k| {
        j.* = .{ .arena = .init(std.heap.smp_allocator), .text = try trial.replaced(arena, text, span, v.text), .dir = try std.fmt.allocPrint(arena, "{s}/try/{s}/{d}", .{ work, tname, k + 1 }) };
        g.async(io, Job.run, .{ j, io, u, c, it, sym });
    }
    try g.await(io);
    for (vs, jobs, 1..) |v, j, k| {
        try w.print("{d} {s}: ", .{ k, if (v.label.len > 0) v.label else "-" });
        if (j.out.err) |e| {
            try w.print("error {s}\n", .{@errorName(e)});
        } else if (!j.out.ok) {
            // the compiler's first error line
            var first: []const u8 = "compile failed";
            var ls = std.mem.splitScalar(u8, j.out.log, '\n');
            while (ls.next()) |l| if (std.mem.indexOf(u8, l, "error") != null) {
                first = std.mem.trim(u8, l, " \r");
                break;
            };
            try w.print("compile failed: {s}\n", .{first});
        } else {
            const x = j.out.outcome;
            try w.print("{t} differing={d} size={d}", .{ x.state, x.diff, x.size });
            if (x.first != compare.none and x.state != .byte) try w.print(" first=+0x{x}", .{x.first});
            if (x.grow != 0) try w.print(" grow={s}{d}", .{ if (x.grow > 0) "+" else "", x.grow });
            try w.print("  ({d:.0} ms)\n", .{j.out.ms});
        }
    }
    try w.print("ms={d:.1}\n", .{ms(io, t0)});
}

/// The status line: the image, the items byte of all, by kind, the states.
fn summary(w: *std.Io.Writer, pt: config.Target, o: cache.Outcome) !void {
    const r = o.r;
    var n: [4][2]usize = @splat(.{ 0, 0 }); // all, functions, data, library: (byte, count)
    var st: [4]usize = @splat(0);
    for (r.items) |it| {
        st[@backingInt(it.state)] += 1;
        for ([_]usize{ 0, if (it.library) 3 else if (it.function) 1 else 2 }) |k| {
            n[k][1] += 1;
            if (it.state == .byte) n[k][0] += 1;
        }
    }
    try w.print("{s}: image={s} byte={d}/{d} (functions {d}/{d}, data {d}/{d}, library {d}/{d}) draft={d} missing={d} unplaced={d}\n", .{
        pt.name, if (o.facts.equal) "equal" else "differs", n[0][0], n[0][1], n[1][0], n[1][1], n[2][0], n[2][1], n[3][0], n[3][1], st[1], st[2], st[3],
    });
}

/// The image's facts (cache.Facts).
pub fn facts(pt: config.Target, in: compare.Inputs) cache.Facts {
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(in.ours.data, &sha, .{});
    var f: cache.Facts = .{ .sha256 = undefined, .equal = false, .headers = false };
    _ = std.fmt.bufPrint(&f.sha256, "{x}", .{&sha}) catch unreachable;
    f.equal = if (pt.sha256.len > 0) std.ascii.eqlIgnoreCase(&f.sha256, pt.sha256) else std.mem.eql(u8, in.ours.data, in.original.data);
    const hn = @min(in.original.headers_size, in.original.data.len);
    f.headers = in.ours.data.len >= hn and std.mem.eql(u8, in.ours.data[0..hn], in.original.data[0..hn]);
    return f;
}

/// A target's comparison outcome: kept in the result cache (cache.zig) while its inputs are unchanged, else
/// compared (and kept).
fn outcome(arena: std.mem.Allocator, io: std.Io, p: config.Project, pt: config.Target, t: ninja.Target, work: []const u8, msg: *[]const u8, cached: ?*bool) !cache.Outcome {
    const map_path = try client.mapFile(arena, io, pt.name, t, work, msg);
    const paths = try arena.alloc([]const u8, t.units.len + 5);
    paths[0] = try sys.selfPath(arena);
    paths[1] = pt.path;
    paths[2] = t.image;
    paths[3] = map_path;
    paths[4] = try std.fmt.allocPrint(arena, "{s}/addrs/{s}.txt", .{ p.root, pt.name });
    for (t.units, paths[5..]) |u, *x| x.* = u.object;
    const extra = try std.fmt.allocPrint(arena, "{s}|{s}", .{ pt.name, pt.sha256 });
    const file = try std.fmt.allocPrint(arena, "{s}/{s}.result", .{ work, pt.name });
    if (cache.load(arena, io, file, paths, extra)) |o| {
        if (cached) |c| c.* = true;
        return o;
    }
    const in = try loadTarget(arena, io, pt, t, p.root, map_path, msg);
    const o: cache.Outcome = .{ .facts = facts(pt, in), .r = try compare.run(arena, io, in) };
    cache.store(arena, io, file, paths, in.archives, extra, o) catch {};
    return o;
}

/// The regression guard of a target: the status line, each item of matched/<target>.txt no longer byte (returned:
/// their count), the byte items the list lacks; with `update` the list rewritten (the byte items now).
pub fn guard(arena: std.mem.Allocator, io: std.Io, w: *std.Io.Writer, root: []const u8, pt: config.Target, o: cache.Outcome, update: bool) !usize {
    const r = o.r;
    try summary(w, pt, o);
    const path = try std.fmt.allocPrint(arena, "{s}/matched/{s}.txt", .{ root, pt.name });
    const dir = std.Io.Dir.cwd();
    if (update) {
        var out: std.ArrayList(u8) = .empty;
        try out.print(arena, "# {s}: the items byte when `dcp check --update` wrote this; `dcp check` fails when one is no longer\n", .{pt.name});
        var n: usize = 0;
        for (r.items) |it| if (it.state == .byte) {
            try out.print(arena, "0x{x:0>8} {s}\n", .{ it.addr, it.name });
            n += 1;
        };
        try dir.createDirPath(io, try std.fmt.allocPrint(arena, "{s}/matched", .{root}));
        try dir.writeFile(io, .{ .sub_path = path, .data = out.items });
        try w.print("{s}: matched/{s}.txt written: {d} byte items\n", .{ pt.name, pt.name, n });
        return 0;
    }
    const text = dir.readFileAlloc(io, path, arena, .unlimited) catch |e| switch (e) {
        error.FileNotFound => {
            try w.print("{s}: no matched/{s}.txt (dcp check --update writes it)\n", .{ pt.name, pt.name });
            return 0;
        },
        else => return e,
    };
    var by_name: std.StringHashMapUnmanaged(usize) = .empty;
    for (r.items, 0..) |it, k| try by_name.put(arena, it.name, k);
    const listed = try arena.alloc(bool, r.items.len);
    @memset(listed, false);
    var fallen: usize = 0;
    var total: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const l = std.mem.trim(u8, raw[0 .. std.mem.indexOfScalar(u8, raw, '#') orelse raw.len], " \t\r");
        if (l.len == 0) continue;
        var f = std.mem.tokenizeAny(u8, l, " \t");
        const addr = f.next().?;
        const name = f.next() orelse continue;
        total += 1;
        const k = by_name.get(name) orelse {
            try w.print("  fallen {s} {s}: no longer in the table\n", .{ addr, name });
            fallen += 1;
            continue;
        };
        listed[k] = true;
        const it = r.items[k];
        if (it.state == .byte) continue;
        fallen += 1;
        try w.print("  fallen 0x{x:0>8} {s}: {t}", .{ it.addr, it.name, it.state });
        if (it.state == .draft) try w.print(" differing={d}", .{it.diff});
        if (it.first != compare.none) try w.print(" first=+0x{x}", .{it.first});
        if (it.grow != 0) try w.print(" grow={s}{d}", .{ if (it.grow > 0) "+" else "", it.grow });
        try w.writeAll("\n");
    }
    var new: usize = 0;
    for (r.items, listed) |it, l| if (it.state == .byte and !l) {
        if (new < 10) try w.print("  new byte 0x{x:0>8} {s}\n", .{ it.addr, it.name });
        new += 1;
    };
    if (new > 10) try w.print("  ... {d} more new byte items\n", .{new - 10});
    try w.print("{s}: check {s}: {d} of {d} listed items fell, {d} new byte items\n", .{ pt.name, if (fallen > 0) "FAILED" else "ok", fallen, total, new });
    return fallen;
}

const Opts = struct {
    target: ?[]const u8 = null,
    time: bool = false,
    state: ?compare.State = null,
    unit: ?[]const u8 = null,
    by_diff: bool = false,
    kind: ?[]const u8 = null,
};

/// A target's comparison inputs: the original, our image, its map, the address table, our objects and the archive
/// members the map names. The files are read in parallel: the map in a task of its own (parsed there, its indexes
/// made and its archives read), the rest in runs; the table meanwhile. They live until the process ends.
pub fn loadTarget(arena: std.mem.Allocator, io: std.Io, pt: config.Target, t: ninja.Target, root: []const u8, map_path: []const u8, msg: *[]const u8) !compare.Inputs {
    const files = try arena.alloc(File, t.units.len + 2);
    files[0] = .{ .path = pt.path };
    files[1] = .{ .path = t.image };
    for (t.units, files[2..]) |u, *f| f.* = .{ .path = u.object };
    var mj: MapJob = .{ .path = map_path, .t = t };
    var g: std.Io.Group = .init;
    g.async(io, MapJob.run, .{&mj});
    const ntasks = @min(files.len, read_tasks);
    for (0..ntasks) |k| g.async(io, File.readAll, .{files[files.len * k / ntasks .. files.len * (k + 1) / ntasks]});
    const table = addrs.load(arena, io, root, pt.name, msg) catch |e| {
        g.cancel(io);
        return e;
    };
    try g.await(io);
    for (files[0..2]) |f| if (f.data == null) {
        msg.* = try std.fmt.allocPrint(arena, "{s}: {s}{s}", .{ f.path, @errorName(f.err), if (f.path.ptr == t.image.ptr) " (run the build)" else "" });
        return error.Failed;
    };
    const m = mj.map orelse {
        msg.* = try std.fmt.allocPrint(arena, "{s}: {s}", .{ map_path, @errorName(mj.err) });
        return error.Failed;
    };
    var objects: std.ArrayList(compare.Object) = .empty;
    try objects.ensureTotalCapacity(arena, t.units.len + mj.members.items.len);
    for (t.units, files[2..]) |u, f| {
        const data = f.data orelse continue; // not built: its items are unplaced
        const b = u.object[if (std.mem.lastIndexOfAny(u8, u.object, "/\\")) |k| k + 1 else 0..];
        objects.appendAssumeCapacity(.{ .name = b, .unit = ninja.stem(u.file), .obj = coff.Obj.parse(data) catch continue });
    }
    objects.appendSliceAssumeCapacity(mj.members.items);
    return .{
        .original = try pe.Image.parse(files[0].data.?),
        .ours = try pe.Image.parse(files[1].data.?),
        .map = m,
        .table = table,
        .objects = objects.items,
        .index = mj.index,
        .names = mj.names,
        .archives = mj.archives.items,
    };
}

/// The tasks reading the files but the map (the map's is one more).
const read_tasks = 10;

/// The map read and parsed, its indexes made, the archive members it names read (lib.zig: where the link finds
/// them; an archive not found leaves its symbols library code of no object).
const MapJob = struct {
    path: []const u8,
    t: ninja.Target,
    arena: std.heap.ArenaAllocator = .init(std.heap.smp_allocator),
    map: ?map.Map = null,
    index: ?compare.Index = null,
    names: ?map.Names = null,
    members: std.ArrayList(compare.Object) = .empty,
    archives: std.ArrayList([]const u8) = .empty,
    err: anyerror = error.Unread,

    fn run(j: *MapJob) void {
        j.go() catch |e| {
            j.map = null;
            j.err = e;
        };
    }

    fn go(j: *MapJob) !void {
        const a = j.arena.allocator();
        const m = try map.parse(a, try sys.mapFile(j.path));
        j.map = m;
        j.index = try compare.indexMap(a, m);
        j.names = try map.Names.init(a, m);
        var wanted: std.StringArrayHashMapUnmanaged(std.StringHashMapUnmanaged(void)) = .empty; // lib -> member names
        for (m.symbols) |s| {
            const l = s.lib orelse continue;
            if (!std.ascii.endsWithIgnoreCase(s.object, ".obj")) continue;
            const g = try wanted.getOrPut(a, l);
            if (!g.found_existing) g.value_ptr.* = .empty;
            try g.value_ptr.put(a, try std.ascii.allocLowerString(a, s.object), {});
        }
        for (wanted.keys(), wanted.values()) |l, names| {
            for (try lib.candidates(a, l, j.t.inputs, j.t.args)) |path| {
                const data = sys.mapFile(path) catch continue;
                var it = lib.members(data) catch continue;
                try j.archives.append(a, path);
                var low: [256]u8 = undefined;
                while (it.next()) |x| {
                    const b = lib.baseName(x.name);
                    if (b.len > low.len or !names.contains(std.ascii.lowerString(&low, b))) continue;
                    try j.members.append(a, .{ .name = b, .unit = ninja.stem(b), .obj = coff.Obj.parse(x.data) catch continue, .lib = l });
                }
                break;
            }
        }
    }
};

/// A file read in a task of its own; it lives until the process ends.
const File = struct {
    path: []const u8,
    data: ?[]const u8 = null,
    err: anyerror = error.Unread,

    fn readAll(fs: []File) void {
        for (fs) |*f| {
            f.data = sys.mapFile(f.path) catch |e| blk: {
                f.err = e;
                break :blk null;
            };
        }
    }
};

fn status(w: *std.Io.Writer, pt: config.Target, o: cache.Outcome) !void {
    const r = o.r;
    try w.print("target={s} image={s} sha256={s} headers={s}\n", .{ pt.name, if (o.facts.equal) "equal" else "differs", &o.facts.sha256, if (o.facts.headers) "equal" else "differ" });
    // the table's items: all, then the sources' functions and data, then the library symbols the table names
    const Row = struct { count: [4]usize = @splat(0), bytes: [4]u64 = @splat(0) };
    var rows: [4]Row = @splat(.{});
    for (r.items) |it| {
        const s = @backingInt(it.state);
        // a missing or unplaced item: the original's room (up to its next item)
        const n: u64 = if (it.state == .byte or it.state == .draft) it.size else it.room;
        for ([_]usize{ 0, if (it.library) 3 else if (it.function) 1 else 2 }) |k| {
            rows[k].count[s] += 1;
            rows[k].bytes[s] += n;
        }
    }
    for (rows, [_][]const u8{ "items", "functions", "data", "library" }) |row, name| {
        try w.print("{s:<9} count={d} byte={d} draft={d} missing={d} unplaced={d}\n", .{ name, row.count[0] + row.count[1] + row.count[2] + row.count[3], row.count[0], row.count[1], row.count[2], row.count[3] });
        try w.print("{s:<9} bytes={d} byte={d} draft={d} missing={d} unplaced={d}\n", .{ name, row.bytes[0] + row.bytes[1] + row.bytes[2] + row.bytes[3], row.bytes[0], row.bytes[1], row.bytes[2], row.bytes[3] });
    }
    // library code no entry names: compared at its own address
    var lb: u64 = 0;
    var ld: u64 = 0;
    var ln: usize = 0;
    for (r.libs) |l| {
        lb += l.size;
        ld += l.diff;
        if (l.diff > 0) ln += 1;
    }
    try w.print("libcode   count={d} bytes={d} differ={d} differing={d}\n", .{ r.libs.len, lb, ln, ld });
    for (r.sections) |s| {
        try w.print("section {s:<8} va=0x{x:0>8} size={d}", .{ s.name, s.va, s.size });
        for (s.bytes, 0..) |n, k| try w.print(" {s}={d}", .{ @tagName(@as(compare.Kind, @fromBackingInt(@intCast(k)))), n });
        try w.writeAll("\n");
    }
}

fn list(arena: std.mem.Allocator, w: *std.Io.Writer, r: compare.Result, o: Opts) !void {
    var rows: std.ArrayList(*const compare.Item) = .empty;
    for (r.items) |*it| {
        if (o.state) |s| if (it.state != s) continue;
        if (o.unit) |u| if (it.unit == null or !std.ascii.eqlIgnoreCase(it.unit.?, u)) continue;
        try rows.append(arena, it);
    }
    if (o.by_diff) std.mem.sort(*const compare.Item, rows.items, {}, struct {
        fn lt(_: void, a: *const compare.Item, b: *const compare.Item) bool {
            const x = a.diff + @abs(a.grow);
            const y = b.diff + @abs(b.grow);
            return x > y or (x == y and a.addr < b.addr);
        }
    }.lt);
    for (rows.items) |it| {
        switch (it.state) {
            .byte, .draft => try w.print("{s} 0x{x:0>8} {s} {d} {d} {s}", .{ @tagName(it.state), it.addr, it.name, it.size, it.diff, it.unit orelse "-" }),
            .missing, .unplaced => try w.print("{s} 0x{x:0>8} {s} - - {s}", .{ @tagName(it.state), it.addr, it.name, it.unit orelse "-" }),
        }
        if (it.state == .draft and it.first != compare.none) try w.print(" first=+0x{x}", .{it.first});
        if (it.grow != 0) try w.print(" grow={s}{d}", .{ if (it.grow > 0) "+" else "", it.grow });
        try w.writeAll("\n");
    }
}

fn targetIndex(p: config.Project, name: []const u8) ?usize {
    for (p.targets, 0..) |t, k| if (std.mem.eql(u8, t.name, name)) return k;
    return null;
}

fn failMsg(w: *std.Io.Writer, e: anyerror, msg: []const u8) error{Failed} {
    var buf: [256]u8 = undefined;
    var o = sys.Stdout.initErr(&buf);
    w.flush() catch {};
    o.interface.print("dcp: {s}\n", .{if (msg.len > 0) msg else @errorName(e)}) catch {};
    o.interface.flush() catch {};
    return error.Failed;
}

/// The output so far written, then `msg` to the standard error (what a script redirecting the output still sees).
fn fail(w: *std.Io.Writer, msg: []const u8) error{Failed} {
    w.flush() catch {};
    var buf: [256]u8 = undefined;
    var o = sys.Stdout.initErr(&buf);
    o.interface.writeAll(msg) catch {};
    o.interface.flush() catch {};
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
    _ = compare;
    _ = lib;
    _ = diff;
    _ = trial;
    _ = sys;
    _ = cache;
}
