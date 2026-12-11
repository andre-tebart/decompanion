//! A VC6 LINK /MAP file, read-only over its text: the module name, the timestamp, the preferred load address, the
//! section table (`0001:00000000 000210a6H .text CODE`: a contribution's start, length, name and class), the
//! publics by value and the static symbols (`0001:00000130 _udp_Announce 10001130 f udp.c.obj`: section:offset,
//! the decorated name, Rva+Base, `f` for a function, `lib:object` or the object), the entry point. Names are slices of
//! the text.

const std = @import("std");

pub const Section = struct { index: u16, start: u32, length: u32, name: []const u8, class: []const u8 };

pub const Symbol = struct {
    section: u16, // 1-based; 0: absolute
    offset: u32,
    name: []const u8, // decorated (`_adler32`, `_err_ExceptionFilter@4`)
    va: u32, // Rva+Base
    function: bool, // `f`
    lib: ?[]const u8, // `LIBCMT` of `LIBCMT:memmove.obj`, null for an object of the link line
    object: []const u8, // `memmove.obj`, `udp.c.obj`, `<common>`, `ADVAPI32.dll`
    static: bool, // of the static symbols

    /// An object of the link line (no library), not a common block.
    pub fn ours(s: Symbol) bool {
        return s.lib == null and std.mem.endsWith(u8, s.object, ".obj");
    }
};

pub const Map = struct {
    module: []const u8,
    timestamp: u32,
    base: u32,
    entry: ?struct { section: u16, offset: u32 },
    sections: []const Section,
    symbols: []const Symbol, // the publics in the map's order, then the static symbols

    /// The symbols at a VA.
    pub fn at(m: Map, va: u32) SymbolsAt {
        return .{ .m = m, .va = va };
    }

    /// The symbol of a name (decorated or not; the first).
    pub fn find(m: Map, name: []const u8) ?Symbol {
        for (m.symbols) |s| if (std.mem.eql(u8, s.name, name)) return s;
        for (m.symbols) |s| if (std.mem.eql(u8, undecorate(s.name), name)) return s;
        return null;
    }
};

pub const SymbolsAt = struct {
    m: Map,
    va: u32,
    k: usize = 0,
    pub fn next(it: *SymbolsAt) ?Symbol {
        while (it.k < it.m.symbols.len) {
            const s = it.m.symbols[it.k];
            it.k += 1;
            if (s.va == it.va) return s;
        }
        return null;
    }
};

/// Our objects' symbols by their undecorated names (an address table's names, addrs.zig).
pub const Names = struct {
    m: Map,
    first: std.StringHashMapUnmanaged(Chain) = .empty,
    next: []u32, // per symbol: the next one of the same undecorated name, in the map's order (none: the last)

    /// The symbols of a name: the first one (one of ours before a library's) and the chain in the map's order.
    const Chain = struct { pick: u32, head: u32, tail: u32 };
    const none = std.math.maxInt(u32);

    pub fn init(arena: std.mem.Allocator, m: Map) !Names {
        var n: Names = .{ .m = m, .next = try arena.alloc(u32, m.symbols.len) };
        @memset(n.next, none);
        try n.first.ensureTotalCapacity(arena, @intCast(m.symbols.len));
        for (m.symbols, 0..) |s, i| {
            const k: u32 = @intCast(i);
            const g = n.first.getOrPutAssumeCapacity(undecorate(s.name));
            if (!g.found_existing) {
                g.value_ptr.* = .{ .pick = k, .head = k, .tail = k };
                continue;
            }
            n.next[g.value_ptr.tail] = k;
            g.value_ptr.tail = k;
            if (s.ours() and !m.symbols[g.value_ptr.pick].ours()) g.value_ptr.pick = k;
        }
        return n;
    }

    /// The symbol of a name (ours, a common, a library's); with a unit, the one of the unit's object (`unit.obj`,
    /// `unit.c.obj`, `lib:unit.c.obj`).
    pub fn get(n: Names, name: []const u8, unit: ?[]const u8) ?Symbol {
        return n.m.symbols[n.index(name, unit) orelse return null];
    }

    /// `get`'s symbol as its index in the map's symbols.
    pub fn index(n: Names, name: []const u8, unit: ?[]const u8) ?u32 {
        const c = n.first.get(name) orelse return null;
        const u = unit orelse return c.pick;
        var j = c.head;
        while (j != none) : (j = n.next[j]) {
            const o = n.m.symbols[j].object;
            if (o.len > u.len and std.mem.startsWith(u8, o, u) and o[u.len] == '.') return j;
        }
        return null;
    }
};

/// A C name as the source spells it (coff.zig).
pub const undecorate = @import("coff.zig").undecorate;

/// `SSSS:OOOOOOOO`
fn secOff(t: []const u8) ?struct { u16, u32 } {
    if (t.len != 13 or t[4] != ':') return null;
    const s = std.fmt.parseInt(u16, t[0..4], 16) catch return null;
    const o = std.fmt.parseInt(u32, t[5..], 16) catch return null;
    return .{ s, o };
}

pub fn parse(arena: std.mem.Allocator, text: []const u8) !Map {
    var m: Map = .{ .module = "", .timestamp = 0, .base = 0, .entry = null, .sections = &.{}, .symbols = &.{} };
    var sections: std.ArrayList(Section) = .empty;
    var symbols: std.ArrayList(Symbol) = .empty;
    var part: enum { head, sections, publics, statics } = .head;
    var it = std.mem.splitScalar(u8, text, '\n');
    var first = true;
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0) continue;
        if (first) {
            m.module = line;
            first = false;
            continue;
        }
        if (std.mem.cutPrefix(u8, line, "Timestamp is ")) |r| {
            m.timestamp = std.fmt.parseInt(u32, r[0 .. std.mem.indexOfScalar(u8, r, ' ') orelse r.len], 16) catch 0;
        } else if (std.mem.cutPrefix(u8, line, "Preferred load address is ")) |r| {
            m.base = std.fmt.parseInt(u32, std.mem.trim(u8, r, " "), 16) catch 0;
        } else if (std.mem.startsWith(u8, line, "Start ") and std.mem.indexOf(u8, line, "Class") != null) {
            part = .sections;
        } else if (std.mem.startsWith(u8, line, "Address ") and std.mem.indexOf(u8, line, "Publics by Value") != null) {
            part = .publics;
        } else if (std.mem.eql(u8, line, "Static symbols")) {
            part = .statics;
        } else if (std.mem.cutPrefix(u8, line, "entry point at")) |r| {
            if (secOff(std.mem.trim(u8, r, " "))) |so| m.entry = .{ .section = so[0], .offset = so[1] };
        } else {
            var f = std.mem.tokenizeAny(u8, line, " \t");
            const so = secOff(f.next() orelse continue) orelse continue;
            switch (part) {
                .head, .sections => {
                    const len = f.next() orelse continue;
                    if (len.len < 2 or len[len.len - 1] != 'H') continue;
                    try sections.append(arena, .{
                        .index = so[0],
                        .start = so[1],
                        .length = std.fmt.parseInt(u32, len[0 .. len.len - 1], 16) catch continue,
                        .name = f.next() orelse "",
                        .class = f.next() orelse "",
                    });
                },
                .publics, .statics => {
                    const name = f.next() orelse continue;
                    const va = std.fmt.parseInt(u32, f.next() orelse continue, 16) catch continue;
                    var s: Symbol = .{ .section = so[0], .offset = so[1], .name = name, .va = va, .function = false, .lib = null, .object = "", .static = part == .statics };
                    while (f.next()) |w| {
                        if (std.mem.eql(u8, w, "f")) {
                            s.function = true;
                        } else if (std.mem.eql(u8, w, "i")) {} else {
                            if (std.mem.indexOfScalar(u8, w, ':')) |c| {
                                s.lib = w[0..c];
                                s.object = w[c + 1 ..];
                            } else s.object = w;
                        }
                    }
                    try symbols.append(arena, s);
                },
            }
        }
    }
    m.sections = sections.items;
    m.symbols = symbols.items;
    return m;
}

test "a VC6 map: header, sections, publics, statics, entry point" {
    var a = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer a.deinit();
    const text =
        \\ server
        \\
        \\ Timestamp is 3f7a8411 (Wed Oct 01 09:36:49 2003)
        \\
        \\ Preferred load address is 10000000
        \\
        \\ Start         Length     Name                   Class
        \\ 0001:00000000 000210a6H .text                   CODE
        \\ 0002:00000000 000001a4H .idata$5                DATA
        \\ 0003:0000b200 01732f7cH .bss                    DATA
        \\
        \\  Address         Publics by Value              Rva+Base     Lib:Object
        \\
        \\ 0001:00000000       _adler32                   10001000 f   adler32.c.obj
        \\ 0001:00001740       _err_ExceptionFilter@4     10002740 f   err.c.obj
        \\ 0002:00000000       __imp__RegOpenKeyExA@20    10022000     advapi32:ADVAPI32.dll
        \\ 0003:00102300       _ai_EffectState            10037300     <common>
        \\ 0001:00018a84       UnwindDown1                10019a84 f   LIBCMT:memmove.obj
        \\
        \\ entry point at        0001:000190b0
        \\
        \\ Static symbols
        \\
        \\ 0001:000059b0       _init_block                100069b0 f   trees.c.obj
        \\
        \\ 832 bytes saved through ICF
        \\
    ;
    const m = try parse(a.allocator(), text);
    try std.testing.expectEqualStrings("server", m.module);
    try std.testing.expectEqual(@as(u32, 0x3f7a8411), m.timestamp);
    try std.testing.expectEqual(@as(u32, 0x10000000), m.base);
    try std.testing.expectEqual(@as(u32, 0x190b0), m.entry.?.offset);
    try std.testing.expectEqual(@as(usize, 3), m.sections.len);
    try std.testing.expectEqual(@as(u32, 0x1732f7c), m.sections[2].length);
    try std.testing.expectEqualStrings(".bss", m.sections[2].name);
    try std.testing.expectEqual(@as(usize, 6), m.symbols.len);
    const ef = m.find("err_ExceptionFilter").?;
    try std.testing.expect(ef.function and ef.ours() and ef.va == 0x10002740 and ef.section == 1);
    try std.testing.expectEqualStrings("advapi32", m.symbols[2].lib.?);
    try std.testing.expect(!m.symbols[2].function and !m.symbols[2].ours() and !m.symbols[3].ours());
    try std.testing.expectEqualStrings("LIBCMT", m.symbols[4].lib.?);
    try std.testing.expect(m.symbols[5].static and m.symbols[5].ours());
    var at = m.at(0x100069b0);
    try std.testing.expectEqualStrings("_init_block", at.next().?.name);
    try std.testing.expect(at.next() == null);
    const n = try Names.init(a.allocator(), m);
    try std.testing.expectEqual(@as(u32, 0x10002740), n.get("err_ExceptionFilter", null).?.va);
    try std.testing.expectEqual(@as(u32, 0x100069b0), n.get("init_block", "trees").?.va);
    try std.testing.expect(n.get("init_block", "tree") == null);
    try std.testing.expectEqualStrings("<common>", n.get("ai_EffectState", null).?.object);
    try std.testing.expectEqualStrings("LIBCMT", n.get("UnwindDown1", null).?.lib.?);
}
