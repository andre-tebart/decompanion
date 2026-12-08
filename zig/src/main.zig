//! dcp: the dev command line of the readers (to be replaced by the real commands).
//!   dcp dump-pe <image>                    headers, sections, directories, imports, exports, relocations
//!   dcp dump-obj <obj>                     sections, symbols, relocation counts by type
//!   dcp disasm <image> <addr> [count]      `count` instructions from `addr` (default 20)
//!   dcp disasm-obj <obj> <symbol>          a function of an object, its relocations named

const std = @import("std");
pub const pe = @import("pe.zig");
pub const coff = @import("coff.zig");
pub const dis = @import("dis.zig");

const usage =
    \\usage: dcp dump-pe <image>
    \\       dcp dump-obj <obj>
    \\       dcp disasm <image> <addr> [count]
    \\       dcp disasm-obj <obj> <symbol>
    \\
;

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var buf: [64 * 1024]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(init.io, &buf); // streaming: stdout may be a pipe
    const w = &fw.interface;
    defer w.flush() catch {};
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
    _ = @import("xcheck.zig");
}
