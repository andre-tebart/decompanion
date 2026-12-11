//! PE32 images (i386), read-only over the file's bytes: the headers, the section table, VA <-> file offset, the
//! data directories, the imports (by name and by ordinal), the exports and the base-relocation sites. Nothing is
//! copied or allocated: every name is a slice of the file. Addresses are VAs (image base + RVA).

const std = @import("std");

pub const Error = error{ NotPe, Truncated };

pub const dir = struct {
    pub const export_ = 0;
    pub const import = 1;
    pub const resource = 2;
    pub const security = 4;
    pub const basereloc = 5;
    pub const debug = 6;
    pub const tls = 9;
    pub const load_config = 10;
    pub const bound_import = 11;
    pub const iat = 12;
    pub const delay_import = 13;
};

pub const Section = struct {
    index: u16,
    name: []const u8, // the table's 8 bytes up to the first NUL
    va: u32,
    vsize: u32,
    raw_off: u32,
    raw_size: u32,
    chars: u32,

    /// The end of the section in memory (the larger of its virtual and raw size).
    pub fn end(s: Section) u32 {
        return s.va + @max(s.vsize, s.raw_size);
    }
    pub fn code(s: Section) bool {
        return s.chars & 0x20 != 0;
    }
    pub fn executable(s: Section) bool {
        return s.chars & 0x2000_0000 != 0;
    }
    pub fn writable(s: Section) bool {
        return s.chars & 0x8000_0000 != 0;
    }
    pub fn uninitialized(s: Section) bool {
        return s.chars & 0x80 != 0;
    }
};

/// A data directory: the VA (0 when absent) and the size.
pub const Directory = struct { va: u32, size: u32 };

pub const Import = struct {
    dll: []const u8,
    name: ?[]const u8, // null for an import by ordinal
    ordinal: u16, // by ordinal: the ordinal; by name: 0
    hint: u16, // by name: the hint stored with it
    slot: u32, // the VA of its import address table slot
};

pub const Export = struct {
    ordinal: u32,
    name: ?[]const u8,
    va: u32,
    forwarder: ?[]const u8, // `DLL.name` when the address lies inside the export directory
};

pub const Image = struct {
    data: []const u8,
    pe: u32, // the file offset of the PE signature
    machine: u16,
    nsections: u16,
    timestamp: u32,
    file_chars: u16,
    linker_major: u8,
    linker_minor: u8,
    entry: u32, // VA, 0 without one
    base: u32,
    section_align: u32,
    file_align: u32,
    image_size: u32,
    headers_size: u32,
    checksum: u32,
    subsystem: u16,
    dll_chars: u16,
    ndirs: u32,
    table: u32, // the file offset of the section table

    pub fn parse(data: []const u8) Error!Image {
        if (data.len < 0x40 or !std.mem.eql(u8, data[0..2], "MZ")) return error.NotPe;
        const pe = rd32(data, 0x3c);
        if (pe > data.len -| 24 or !std.mem.eql(u8, data[pe..][0..4], "PE\x00\x00")) return error.NotPe;
        const opt = pe + 24;
        const optsz = rd16(data, pe + 20);
        if (optsz < 96 or opt + optsz > data.len or rd16(data, opt) != 0x10b) return error.NotPe;
        const nsections = rd16(data, pe + 6);
        const table = opt + optsz;
        if (table + 40 * @as(u32, nsections) > data.len) return error.Truncated;
        const base = rd32(data, opt + 28);
        const entry_rva = rd32(data, opt + 16);
        return .{
            .data = data,
            .pe = pe,
            .machine = rd16(data, pe + 4),
            .nsections = nsections,
            .timestamp = rd32(data, pe + 8),
            .file_chars = rd16(data, pe + 22),
            .linker_major = data[opt + 2],
            .linker_minor = data[opt + 3],
            .entry = if (entry_rva != 0) base +% entry_rva else 0,
            .base = base,
            .section_align = rd32(data, opt + 32),
            .file_align = rd32(data, opt + 36),
            .image_size = rd32(data, opt + 56),
            .headers_size = rd32(data, opt + 60),
            .checksum = rd32(data, opt + 64),
            .subsystem = rd16(data, opt + 68),
            .dll_chars = rd16(data, opt + 70),
            .ndirs = @min(rd32(data, opt + 92), 16, (optsz - 96) / 8),
            .table = table,
        };
    }

    pub fn isDll(self: *const Image) bool {
        return self.file_chars & 0x2000 != 0;
    }

    pub fn end(self: *const Image) u32 {
        return self.base +% self.image_size;
    }

    pub fn section(self: *const Image, k: usize) Section {
        const h = self.table + 40 * @as(u32, @intCast(k));
        const raw = self.data[h..][0..8];
        return .{
            .index = @intCast(k),
            .name = raw[0 .. std.mem.indexOfScalar(u8, raw, 0) orelse 8],
            .vsize = rd32(self.data, h + 8),
            .va = self.base +% rd32(self.data, h + 12),
            .raw_size = rd32(self.data, h + 16),
            .raw_off = rd32(self.data, h + 20),
            .chars = rd32(self.data, h + 36),
        };
    }

    pub fn sectionOf(self: *const Image, va: u32) ?Section {
        for (0..self.nsections) |k| {
            const s = self.section(k);
            if (s.va <= va and va < s.end()) return s;
        }
        return null;
    }

    pub fn sectionNamed(self: *const Image, name: []const u8) ?Section {
        for (0..self.nsections) |k| {
            const s = self.section(k);
            if (std.mem.eql(u8, s.name, name)) return s;
        }
        return null;
    }

    pub fn directory(self: *const Image, k: usize) ?Directory {
        if (k >= self.ndirs) return null;
        const o = self.pe + 24 + 96 + 8 * @as(u32, @intCast(k));
        const rva = rd32(self.data, o);
        const size = rd32(self.data, o + 4);
        if (rva == 0 and size == 0) return null;
        return .{ .va = if (rva != 0) self.base +% rva else 0, .size = size };
    }

    /// The file bytes from `va` to the end of its section's file data (or of the headers); null when the VA has no
    /// file backing (outside the image, or past a section's raw data, which the loader fills with zeros).
    pub fn fileBytes(self: *const Image, va: u32) ?[]const u8 {
        if (self.sectionOf(va)) |s| {
            const o = va - s.va;
            if (o >= s.raw_size) return null;
            const lo = @min(@as(usize, s.raw_off) + o, self.data.len);
            const hi = @min(@as(usize, s.raw_off) + s.raw_size, self.data.len);
            return self.data[lo..hi];
        }
        if (va >= self.base and va - self.base < self.headers_size) {
            const lo = @min(va - self.base, self.data.len);
            return self.data[lo..@min(self.headers_size, self.data.len)];
        }
        return null;
    }

    /// The file offset of `va`, null without file backing.
    pub fn fileOffset(self: *const Image, va: u32) ?u32 {
        const b = self.fileBytes(va) orelse return null;
        if (b.len == 0) return null;
        return @intCast(b.ptr - self.data.ptr);
    }

    /// The VA of a file offset, null for an offset no section (nor the headers) maps.
    pub fn vaOfOffset(self: *const Image, off: u32) ?u32 {
        if (off < self.headers_size) return self.base +% off;
        for (0..self.nsections) |k| {
            const s = self.section(k);
            if (s.raw_off <= off and off - s.raw_off < s.raw_size) return s.va + (off - s.raw_off);
        }
        return null;
    }

    /// n bytes at va as a slice of the file when they all have file backing in one piece, else null (use `read`).
    pub fn bytes(self: *const Image, va: u32, n: usize) ?[]const u8 {
        const b = self.fileBytes(va) orelse return null;
        return if (b.len >= n) b[0..n] else null;
    }

    /// out.len bytes at va as the loader maps them: bytes without file backing read as zero.
    pub fn read(self: *const Image, va: u32, out: []u8) void {
        var k: usize = 0;
        while (k < out.len) {
            const at = va +% @as(u32, @intCast(k));
            if (self.fileBytes(at)) |b| if (b.len > 0) {
                const n = @min(b.len, out.len - k);
                @memcpy(out[k..][0..n], b[0..n]);
                k += n;
                continue;
            };
            // no file backing: zeros up to the section's end (one byte outside a section)
            const n = if (self.sectionOf(at)) |s| @min(s.end() - at, out.len - k) else 1;
            @memset(out[k..][0..n], 0);
            k += n;
        }
    }

    /// The n bytes at va lie past their section's file data, all of them in the section: the loader's zeros.
    pub fn unbacked(self: *const Image, va: u32, n: u32) bool {
        const s = self.sectionOf(va) orelse return false;
        return va - s.va >= s.raw_size and @as(u64, va) + n <= s.end();
    }

    pub fn u16At(self: *const Image, va: u32) u16 {
        var b: [2]u8 = undefined;
        self.read(va, &b);
        return std.mem.readInt(u16, &b, .little);
    }

    pub fn u32At(self: *const Image, va: u32) u32 {
        var b: [4]u8 = undefined;
        self.read(va, &b);
        return std.mem.readInt(u32, &b, .little);
    }

    /// The NUL-terminated string at va (without the NUL), "" without file backing.
    pub fn cstr(self: *const Image, va: u32) []const u8 {
        const b = self.fileBytes(va) orelse return "";
        return b[0 .. std.mem.indexOfScalar(u8, b, 0) orelse b.len];
    }

    pub fn imports(self: *const Image) ImportIterator {
        const d = self.directory(dir.import);
        return .{ .img = self, .desc = if (d) |dd| dd.va else 0 };
    }

    pub fn exports(self: *const Image) ExportIterator {
        const d = self.directory(dir.export_) orelse return .{ .img = self, .n = 0 };
        if (d.va == 0) return .{ .img = self, .n = 0 };
        var h: [40]u8 = undefined;
        self.read(d.va, &h);
        return .{
            .img = self,
            .dir = d,
            .name = rd32(&h, 12),
            .obase = rd32(&h, 16),
            .n = rd32(&h, 20),
            .nnames = rd32(&h, 24),
            .eat = self.base +% rd32(&h, 28),
            .ent = self.base +% rd32(&h, 32),
            .eot = self.base +% rd32(&h, 36),
        };
    }

    /// The module name the export directory carries, null without one.
    pub fn exportDllName(self: *const Image) ?[]const u8 {
        const e = self.exports();
        if (e.name == 0) return null;
        return self.cstr(self.base +% e.name);
    }

    pub fn relocations(self: *const Image) RelocIterator {
        const d = self.directory(dir.basereloc) orelse return .{ .img = self, .p = 0, .end = 0 };
        return .{ .img = self, .p = d.va, .end = d.va +% d.size };
    }
};

/// Every import, descriptor by descriptor, slot by slot.
pub const ImportIterator = struct {
    img: *const Image,
    desc: u32, // the current descriptor's VA, 0 when done
    k: u32 = 0, // the slot within it

    pub fn next(it: *ImportIterator) ?Import {
        const img = it.img;
        while (it.desc != 0) {
            var d: [20]u8 = undefined;
            img.read(it.desc, &d);
            const ilt = rd32(&d, 0);
            const name = rd32(&d, 12);
            const iat = rd32(&d, 16);
            if (name == 0 and iat == 0) {
                it.desc = 0;
                return null;
            }
            // the lookup table, else the address table (unbound, it holds the same entries)
            const lookup = img.base +% (if (ilt != 0) ilt else iat);
            const e = img.u32At(lookup +% 4 * it.k);
            if (e == 0) {
                it.desc +%= 20;
                it.k = 0;
                continue;
            }
            const slot = img.base +% iat +% 4 * it.k;
            it.k += 1;
            const dll = img.cstr(img.base +% name);
            if (e & 0x8000_0000 != 0)
                return .{ .dll = dll, .name = null, .ordinal = @truncate(e), .hint = 0, .slot = slot };
            const hn = img.base +% e;
            return .{ .dll = dll, .name = img.cstr(hn +% 2), .ordinal = 0, .hint = img.u16At(hn), .slot = slot };
        }
        return null;
    }
};

/// Every non-empty entry of the export address table, in ordinal order.
pub const ExportIterator = struct {
    img: *const Image,
    dir: Directory = .{ .va = 0, .size = 0 },
    name: u32 = 0,
    obase: u32 = 0,
    n: u32,
    nnames: u32 = 0,
    eat: u32 = 0,
    ent: u32 = 0,
    eot: u32 = 0,
    i: u32 = 0,

    pub fn next(it: *ExportIterator) ?Export {
        const img = it.img;
        while (it.i < it.n) {
            const i = it.i;
            it.i += 1;
            const rva = img.u32At(it.eat +% 4 * i);
            if (rva == 0) continue;
            const va = img.base +% rva;
            var name: ?[]const u8 = null;
            for (0..it.nnames) |j| {
                const jj: u32 = @intCast(j);
                if (img.u16At(it.eot +% 2 * jj) == i) {
                    name = img.cstr(img.base +% img.u32At(it.ent +% 4 * jj));
                    break;
                }
            }
            const fwd = va >= it.dir.va and va - it.dir.va < it.dir.size;
            return .{ .ordinal = it.obase + i, .name = name, .va = va, .forwarder = if (fwd) img.cstr(va) else null };
        }
        return null;
    }
};

/// The base-relocation sites: the VA of each patched field and its type (3: HIGHLOW, the only one i386 images
/// use; the ABSOLUTE (0) padding entries are skipped).
pub const RelocIterator = struct {
    img: *const Image,
    p: u32, // the current block's VA
    end: u32,
    k: u32 = 0, // the entry within the block

    pub const Site = struct { va: u32, typ: u4 };

    pub fn next(it: *RelocIterator) ?Site {
        while (it.p +% 8 <= it.end and it.p < it.end) {
            const page = it.img.base +% it.img.u32At(it.p);
            const size = it.img.u32At(it.p +% 4);
            if (size < 8) {
                it.p = it.end;
                return null;
            }
            if (8 + 2 * it.k >= size) {
                it.p +%= size;
                it.k = 0;
                continue;
            }
            const e = it.img.u16At(it.p +% 8 +% 2 * it.k);
            it.k += 1;
            const typ: u4 = @intCast(e >> 12);
            if (typ == 0) continue;
            return .{ .va = page +% (e & 0xfff), .typ = typ };
        }
        return null;
    }
};

fn rd16(d: []const u8, o: usize) u16 {
    return std.mem.readInt(u16, d[o..][0..2], .little);
}

fn rd32(d: []const u8, o: usize) u32 {
    return std.mem.readInt(u32, d[o..][0..4], .little);
}

// ------------------------------------------------------------------------------------------------ tests

/// A minimal PE32 DLL for tests: base 0x10000000, .text at 0x1000 (file 0x400), .data at 0x2000 (file 0x600, raw
/// 0x200 of vsize 0x400), .reloc at 0x3000 (file 0x800). `.data` holds the import and export machinery.
pub const testpe = struct {
    pub const base: u32 = 0x1000_0000;

    pub fn build(text: []const u8, relocs: []const u16) [0xa00]u8 {
        var d = std.mem.zeroes([0xa00]u8);
        d[0] = 'M';
        d[1] = 'Z';
        put32(&d, 0x3c, 0x80);
        @memcpy(d[0x80..0x84], "PE\x00\x00");
        put16(&d, 0x84, 0x14c);
        put16(&d, 0x86, 3); // sections
        put32(&d, 0x88, 0x12345678);
        put16(&d, 0x94, 0xe0); // optional header size
        put16(&d, 0x96, 0x2102); // dll, executable, 32-bit
        const o = 0x98;
        put16(&d, o, 0x10b);
        d[o + 2] = 6;
        put32(&d, o + 16, 0x1000); // entry
        put32(&d, o + 28, base);
        put32(&d, o + 32, 0x1000);
        put32(&d, o + 36, 0x200);
        put32(&d, o + 56, 0x4000);
        put32(&d, o + 60, 0x400);
        put16(&d, o + 68, 2);
        put32(&d, o + 92, 16);
        put32(&d, o + 96 + 8 * 0, 0x2100); // export
        put32(&d, o + 100 + 8 * 0, 0x80);
        put32(&d, o + 96 + 8 * 1, 0x2000); // import
        put32(&d, o + 100 + 8 * 1, 0x3c);
        put32(&d, o + 96 + 8 * 5, 0x3000); // basereloc
        put32(&d, o + 100 + 8 * 5, 8 + 2 * @as(u32, @intCast(relocs.len)));
        const tab = o + 0xe0;
        sect(&d, tab, ".text", 0x1000, 0x200, 0x200, 0x400, 0x6000_0020);
        sect(&d, tab + 40, ".data", 0x2000, 0x400, 0x200, 0x600, 0xc000_0040);
        sect(&d, tab + 80, ".reloc", 0x3000, 0x200, 0x200, 0x800, 0x4200_0040);
        @memcpy(d[0x400..][0..text.len], text);
        // imports at 0x2000: two descriptors and the terminator (0x3c bytes); KERNEL32.dll by name and hint,
        // WSOCK32.dll by ordinal 115
        const imp = 0x600;
        put32(&d, imp + 0, 0x2040); // ILT
        put32(&d, imp + 12, 0x2070); // name
        put32(&d, imp + 16, 0x2050); // IAT
        put32(&d, imp + 20 + 0, 0x2048);
        put32(&d, imp + 20 + 12, 0x2080);
        put32(&d, imp + 20 + 16, 0x2058);
        put32(&d, imp + 0x40, 0x2090); // ILT: Sleep, then 0
        put32(&d, imp + 0x48, 0x8000_0073); // ILT 2: ordinal 115
        put32(&d, imp + 0x50, 0x2090); // IAT (unbound)
        put32(&d, imp + 0x58, 0x8000_0073);
        @memcpy(d[imp + 0x70 ..][0..12], "KERNEL32.dll");
        @memcpy(d[imp + 0x80 ..][0..11], "WSOCK32.dll");
        put16(&d, imp + 0x90, 7);
        @memcpy(d[imp + 0x92 ..][0..5], "Sleep");
        // exports at 0x2100: "test.dll", ordinal base 1, two functions, one named "f"; ordinal 2 unnamed
        const exp = 0x700;
        put32(&d, exp + 12, 0x2150);
        put32(&d, exp + 16, 1);
        put32(&d, exp + 20, 2);
        put32(&d, exp + 24, 1);
        put32(&d, exp + 28, 0x2128);
        put32(&d, exp + 32, 0x2130);
        put32(&d, exp + 36, 0x2134);
        put32(&d, exp + 0x28, 0x1000);
        put32(&d, exp + 0x2c, 0x1004);
        put32(&d, exp + 0x30, 0x2160);
        put16(&d, exp + 0x34, 0);
        @memcpy(d[exp + 0x50 ..][0..8], "test.dll");
        @memcpy(d[exp + 0x60 ..][0..1], "f");
        // base relocations: one block for page 0x1000
        put32(&d, 0x800, 0x1000);
        put32(&d, 0x804, 8 + 2 * @as(u32, @intCast(relocs.len)));
        for (relocs, 0..) |r, k| put16(&d, 0x808 + 2 * k, r);
        return d;
    }

    fn sect(d: []u8, h: usize, name: []const u8, va: u32, vsize: u32, raw: u32, off: u32, chars: u32) void {
        @memcpy(d[h..][0..name.len], name);
        put32(d, h + 8, vsize);
        put32(d, h + 12, va);
        put32(d, h + 16, raw);
        put32(d, h + 20, off);
        put32(d, h + 36, chars);
    }

    pub fn put16(d: []u8, o: usize, v: u16) void {
        std.mem.writeInt(u16, d[o..][0..2], v, .little);
    }
    pub fn put32(d: []u8, o: usize, v: u32) void {
        std.mem.writeInt(u32, d[o..][0..4], v, .little);
    }
};

const t = std.testing;

test "headers and sections" {
    const d = testpe.build(&.{ 0x55, 0x8b, 0xec }, &.{});
    const img = try Image.parse(&d);
    try t.expectEqual(@as(u32, 0x1000_0000), img.base);
    try t.expectEqual(@as(u32, 0x1000_1000), img.entry);
    try t.expect(img.isDll());
    try t.expectEqual(@as(u16, 3), img.nsections);
    try t.expectEqualStrings(".data", img.section(1).name);
    try t.expectEqualStrings(".text", img.sectionOf(0x1000_1001).?.name);
    try t.expect(img.sectionOf(0x1000_4000) == null);
    try t.expect(img.section(0).code());
    try t.expect(img.section(1).writable());
    try t.expectEqual(@as(u32, 0x401), img.fileOffset(0x1000_1001).?);
    try t.expectEqual(@as(u32, 0x1000_2004), img.vaOfOffset(0x604).?);
    try t.expectEqualSlices(u8, &.{ 0x8b, 0xec }, img.bytes(0x1000_1001, 2).?);
    // .data's last 0x200 bytes have no file backing: zeros, and no slice
    try t.expect(img.bytes(0x1000_2300, 4) == null);
    try t.expect(img.bytes(0x1000_21fe, 4) == null);
    var b: [4]u8 = undefined;
    img.read(0x1000_21fe, &b);
    try t.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, &b);
    try t.expectEqual(@as(u32, 0x2040), img.u32At(0x1000_2000));
    try t.expectEqualStrings("MZ", img.bytes(0x1000_0000, 2).?);
    try t.expectError(error.NotPe, Image.parse(d[0..0x30]));
}

test "imports by name and by ordinal" {
    const d = testpe.build(&.{}, &.{});
    const img = try Image.parse(&d);
    var it = img.imports();
    const a = it.next().?;
    try t.expectEqualStrings("KERNEL32.dll", a.dll);
    try t.expectEqualStrings("Sleep", a.name.?);
    try t.expectEqual(@as(u16, 7), a.hint);
    try t.expectEqual(@as(u32, 0x1000_2050), a.slot);
    const b = it.next().?;
    try t.expectEqualStrings("WSOCK32.dll", b.dll);
    try t.expect(b.name == null);
    try t.expectEqual(@as(u16, 115), b.ordinal);
    try t.expectEqual(@as(u32, 0x1000_2058), b.slot);
    try t.expect(it.next() == null);
}

test "exports" {
    const d = testpe.build(&.{}, &.{});
    const img = try Image.parse(&d);
    try t.expectEqualStrings("test.dll", img.exportDllName().?);
    var it = img.exports();
    const f = it.next().?;
    try t.expectEqual(@as(u32, 1), f.ordinal);
    try t.expectEqualStrings("f", f.name.?);
    try t.expectEqual(@as(u32, 0x1000_1000), f.va);
    const g = it.next().?;
    try t.expectEqual(@as(u32, 2), g.ordinal);
    try t.expect(g.name == null);
    try t.expect(it.next() == null);
}

test "base relocations" {
    const d = testpe.build(&.{}, &.{ 0x3002, 0x3010, 0x0000 });
    const img = try Image.parse(&d);
    var it = img.relocations();
    try t.expectEqual(@as(u32, 0x1000_1002), it.next().?.va);
    const s = it.next().?;
    try t.expectEqual(@as(u32, 0x1000_1010), s.va);
    try t.expectEqual(@as(u4, 3), s.typ);
    try t.expect(it.next() == null);
}
