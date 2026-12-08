//! x86-32 instructions through Zydis (the C library, built from source by build.zig): `decode` gives one
//! instruction's length, mnemonic, operands and the offsets of its displacement and immediate fields (what a
//! relocation rewrites, what a reference resolves from); `Insn.text` gives MASM-style text:
//! `mov eax, dword ptr [ebp - 4]`, `je 0x47e94f`, `fld st(1)`, `rep movsd`, `lea eax, [ecx + 0x1b4]`, hex `0x..`
//! from 10 up, a sign-extended imm8 signed (`push -1`), a full-width immediate unsigned (`push 0xffffffff`).

const std = @import("std");
const z = @import("zydis");

/// A Zydis register; `name` is its text (`eax`, `st0`, `xmm1`), "" for none.
pub const Reg = enum(u16) {
    none = 0,
    _,

    pub fn name(r: Reg) []const u8 {
        if (r == .none) return "";
        return std.mem.span(z.ZydisRegisterGetString(@backingInt(r)));
    }
};

/// A displacement or immediate field of the encoding: where it lies in the instruction's bytes and its value.
pub const Field = struct {
    offset: u8,
    size: u8, // bytes
    value: i64, // sign-extended when the instruction extends it
};

pub const Operand = union(enum) {
    reg: Reg,
    mem: Mem,
    imm: Imm,
    ptr: struct { segment: u16, offset: u32 }, // a far pointer (`call far 0x10:0x1000`)

    pub const Mem = struct {
        size: u16, // bits, 0 for `lea`'s address
        segment: Reg, // the effective segment (ds, ss, fs, ...)
        base: Reg,
        index: Reg,
        scale: u8,
        disp: ?i64,
    };
    pub const Imm = struct { value: u64, signed: bool, relative: bool };
};

pub const Insn = struct {
    addr: u32,
    len: u8,
    zi: z.ZydisDecodedInstruction,
    zops: [z.ZYDIS_MAX_OPERAND_COUNT]z.ZydisDecodedOperand,

    pub fn mnemonic(self: *const Insn) []const u8 {
        return std.mem.span(z.ZydisMnemonicGetString(self.zi.mnemonic));
    }

    /// The displacement field, null without one.
    pub fn disp(self: *const Insn) ?Field {
        const d = self.zi.raw.disp;
        if (d.size == 0) return null;
        return .{ .offset = d.offset, .size = d.size / 8, .value = d.value };
    }

    /// The k-th immediate field (k < 2: `enter 0x10, 0` has two), null without one.
    pub fn imm(self: *const Insn, k: usize) ?Field {
        const i = self.zi.raw.imm[k];
        if (i.size == 0) return null;
        const v: i64 = if (i.is_signed != 0) i.value.s else @bitCast(i.value.u);
        return .{ .offset = i.offset, .size = i.size / 8, .value = v };
    }

    /// The field (displacement or immediate) whose bytes start at `offset`: the field a relocation at that offset
    /// rewrites.
    pub fn fieldAt(self: *const Insn, offset: u8) ?Field {
        if (self.disp()) |d| if (d.offset == offset) return d;
        for (0..2) |k| if (self.imm(k)) |i| if (i.offset == offset) return i;
        return null;
    }

    pub fn operandCount(self: *const Insn) usize {
        return self.zi.operand_count_visible;
    }

    /// The k-th visible operand (as the text shows them).
    pub fn operand(self: *const Insn, k: usize) Operand {
        const op = &self.zops[k];
        return switch (op.type) {
            z.ZYDIS_OPERAND_TYPE_REGISTER => .{ .reg = @fromBackingInt(@intCast(op.unnamed_0.reg.value)) },
            z.ZYDIS_OPERAND_TYPE_MEMORY => .{ .mem = .{
                .size = if (op.unnamed_0.mem.type == z.ZYDIS_MEMOP_TYPE_AGEN) 0 else op.size,
                .segment = @fromBackingInt(@intCast(op.unnamed_0.mem.segment)),
                .base = @fromBackingInt(@intCast(op.unnamed_0.mem.base)),
                .index = @fromBackingInt(@intCast(op.unnamed_0.mem.index)),
                .scale = op.unnamed_0.mem.scale,
                .disp = if (op.unnamed_0.mem.disp.has_displacement != 0) op.unnamed_0.mem.disp.value else null,
            } },
            z.ZYDIS_OPERAND_TYPE_POINTER => .{ .ptr = .{ .segment = op.unnamed_0.ptr.segment, .offset = op.unnamed_0.ptr.offset } },
            else => .{ .imm = .{
                .value = op.unnamed_0.imm.value.u,
                .signed = op.unnamed_0.imm.is_signed != 0,
                .relative = op.unnamed_0.imm.is_relative != 0,
            } },
        };
    }

    /// The target of a relative branch or call (`jmp`, `jcc`, `call rel32`, `loop`), null for any other.
    pub fn target(self: *const Insn) ?u32 {
        if (self.zi.attributes & z.ZYDIS_ATTRIB_IS_RELATIVE == 0) return null;
        for (self.zops[0..self.zi.operand_count_visible]) |*op| {
            if (op.type == z.ZYDIS_OPERAND_TYPE_IMMEDIATE and op.unnamed_0.imm.is_relative != 0) {
                var a: u64 = 0;
                if (z.ZydisCalcAbsoluteAddress(&self.zi, op, self.addr, &a) != z.ZYAN_STATUS_SUCCESS) return null;
                return @truncate(a);
            }
        }
        return null;
    }

    /// Ends the straight-line flow: `ret`, `jmp`, `int3`, `hlt`, `ud2` (calls and conditional jumps do not).
    pub fn isTerminator(self: *const Insn) bool {
        return switch (self.zi.meta.category) {
            z.ZYDIS_CATEGORY_RET, z.ZYDIS_CATEGORY_UNCOND_BR => true,
            else => self.zi.mnemonic == z.ZYDIS_MNEMONIC_INT3 or self.zi.mnemonic == z.ZYDIS_MNEMONIC_HLT or
                self.zi.mnemonic == z.ZYDIS_MNEMONIC_UD2,
        };
    }

    /// The MASM-style text, written into buf (96 bytes are always enough).
    pub fn text(self: *const Insn, buf: []u8) []const u8 {
        init();
        var raw: [256]u8 = undefined;
        const f = if (self.signedImm8()) &fmt_signed else &fmt_unsigned;
        if (z.ZydisFormatterFormatInstruction(f, &self.zi, &self.zops, self.zi.operand_count_visible, &raw, raw.len, self.addr, null) != z.ZYAN_STATUS_SUCCESS)
            return "(bad)";
        return masm(self, std.mem.sliceTo(&raw, 0), buf);
    }

    /// A sign-extended imm8 (`push -1`, `add esp, -8`, `cmp word ptr [edx], -1`): the text shows it signed.
    fn signedImm8(self: *const Insn) bool {
        const i = self.zi.raw.imm[0];
        return i.size == 8 and i.is_signed != 0 and self.zi.operand_width > 8;
    }
};

var decoder: z.ZydisDecoder = undefined;
var fmt_unsigned: z.ZydisFormatter = undefined;
var fmt_signed: z.ZydisFormatter = undefined;
var ready = false;

fn init() void {
    if (ready) return;
    _ = z.ZydisDecoderInit(&decoder, z.ZYDIS_MACHINE_MODE_LEGACY_32, z.ZYDIS_STACK_WIDTH_32);
    for ([_]*z.ZydisFormatter{ &fmt_unsigned, &fmt_signed }) |f| {
        _ = z.ZydisFormatterInit(f, z.ZYDIS_FORMATTER_STYLE_INTEL);
        _ = z.ZydisFormatterSetProperty(f, z.ZYDIS_FORMATTER_PROP_FORCE_SIZE, 1);
        _ = z.ZydisFormatterSetProperty(f, z.ZYDIS_FORMATTER_PROP_FORCE_SCALE_ONE, 1);
        _ = z.ZydisFormatterSetProperty(f, z.ZYDIS_FORMATTER_PROP_HEX_UPPERCASE, 0);
        _ = z.ZydisFormatterSetProperty(f, z.ZYDIS_FORMATTER_PROP_DISP_PADDING, z.ZYDIS_PADDING_DISABLED);
        _ = z.ZydisFormatterSetProperty(f, z.ZYDIS_FORMATTER_PROP_IMM_PADDING, z.ZYDIS_PADDING_DISABLED);
        _ = z.ZydisFormatterSetProperty(f, z.ZYDIS_FORMATTER_PROP_ADDR_PADDING_ABSOLUTE, z.ZYDIS_PADDING_DISABLED);
        _ = z.ZydisFormatterSetProperty(f, z.ZYDIS_FORMATTER_PROP_IMM_SIGNEDNESS, if (f == &fmt_signed) z.ZYDIS_SIGNEDNESS_SIGNED else z.ZYDIS_SIGNEDNESS_UNSIGNED);
    }
    ready = true;
}

/// The instruction at the start of `code` (at address `addr`), null when the bytes do not decode.
pub fn decode(code: []const u8, addr: u32) ?Insn {
    init();
    var i: Insn = undefined;
    i.addr = addr;
    if (z.ZydisDecoderDecodeFull(&decoder, code.ptr, code.len, &i.zi, &i.zops) != z.ZYAN_STATUS_SUCCESS) return null;
    i.len = i.zi.length;
    return i;
}

/// Zydis's Intel text to MASM's habits, as listings and iced's MASM formatter write them: the condition codes'
/// MASM names (`jne`, `ja`, `sete`), `int 3`, `wait`, `retf`, `call 0x10:0x1000`; the x87 stack as `st` / `st(1)`
/// (`st(0)` alone or beside `st`) and the implicit forms bare (`faddp`, `fxch`, `fcomp`); spaces around a memory
/// operand's `+` and `-`; `*1` only for an index without a base (the SIB form, which `[eax + 4]` is not); numbers
/// below 10 in decimal; `lea` without a size; `mmword ptr` beside an MMX register.
fn masm(insn: *const Insn, raw: []const u8, out: []u8) []const u8 {
    var w: std.Io.Writer = .fixed(out);
    var s = raw;
    // the prefixes (`rep`, `lock`)
    while (std.mem.indexOfScalar(u8, s, ' ')) |sp| {
        if (!isPrefix(s[0..sp])) break;
        w.writeAll(s[0 .. sp + 1]) catch {};
        s = s[sp + 1 ..];
    }
    const end = std.mem.indexOfScalar(u8, s, ' ') orelse s.len;
    var m = s[0..end];
    var ops = s[end..];
    // `ret far 8` -> `retf 8`, `call far 0x10:0x1000` -> `call 0x10:0x1000`
    if (std.mem.startsWith(u8, ops, " far")) {
        ops = ops[4..];
        if (std.mem.eql(u8, m, "ret")) m = "retf";
    }
    // `d3 30` (reg field 6) is `sal`, which Zydis names `shl` like `d3 20`
    if (insn.zi.mnemonic == z.ZYDIS_MNEMONIC_SHL and insn.zi.raw.modrm.reg == 6) m = "sal";
    w.writeAll(mnemonicName(m)) catch {};
    if (implicitSt1(m, ops)) return w.buffered();

    var o: Opts = .{};
    o.st0_long = std.mem.eql(u8, ops, " st0") or std.mem.eql(u8, ops, " st0, st0");
    var mmx = false;
    for (insn.zops[0..insn.zi.operand_count_visible]) |*op| switch (op.type) {
        z.ZYDIS_OPERAND_TYPE_REGISTER => mmx = mmx or z.ZydisRegisterGetClass(op.unnamed_0.reg.value) == z.ZYDIS_REGCLASS_MMX,
        z.ZYDIS_OPERAND_TYPE_MEMORY => o.drop_scale_one = op.unnamed_0.mem.base != z.ZYDIS_REGISTER_NONE,
        else => {},
    };
    var tmp: [128]u8 = undefined;
    if (insn.zi.mnemonic == z.ZYDIS_MNEMONIC_LEA) {
        // `lea eax, dword ptr [..]` -> `lea eax, [..]`
        if (std.mem.indexOf(u8, ops, " ptr ")) |p| {
            const sz = std.mem.lastIndexOfScalar(u8, ops[0..p], ' ').?;
            ops = std.fmt.bufPrint(&tmp, "{s}{s}", .{ ops[0..sz], ops[p + 4 ..] }) catch ops;
        }
    } else if (mmx) {
        if (std.mem.indexOf(u8, ops, "qword ptr")) |p|
            ops = std.fmt.bufPrint(&tmp, "{s}mmword{s}", .{ ops[0..p], ops[p + 5 ..] }) catch ops;
    }
    operands(ops, o, &w);
    return w.buffered();
}

const Opts = struct { st0_long: bool = false, drop_scale_one: bool = false };

fn operands(s: []const u8, o: Opts, w: *std.Io.Writer) void {
    var in_mem = false;
    var st0_seen = false;
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c == '[') in_mem = true;
        if (c == ']') in_mem = false;
        if (in_mem and (c == '+' or c == '-')) {
            w.print(" {c} ", .{c}) catch {};
            i += 1;
        } else if (c == '*' and o.drop_scale_one and i + 1 < s.len and s[i + 1] == '1' and (i + 2 == s.len or !std.ascii.isDigit(s[i + 2]))) {
            i += 2;
        } else if (c == '0' and i + 1 < s.len and s[i + 1] == 'x') {
            var e = i + 2;
            while (e < s.len and std.ascii.isHex(s[e])) e += 1;
            const v = std.fmt.parseInt(u64, s[i + 2 .. e], 16) catch 10;
            if (v < 10) w.print("{d}", .{v}) catch {} else w.print("0x{x}", .{v}) catch {};
            i = e;
        } else if (c == 's' and i + 2 < s.len and s[i + 1] == 't' and std.ascii.isDigit(s[i + 2]) and
            (i == 0 or !std.ascii.isAlphanumeric(s[i - 1])))
        {
            if (s[i + 2] != '0') {
                w.print("st({c})", .{s[i + 2]}) catch {};
            } else if (o.st0_long and !st0_seen) {
                w.writeAll("st(0)") catch {};
            } else w.writeAll("st") catch {};
            st0_seen = s[i + 2] == '0' or st0_seen;
            i += 3;
        } else {
            w.writeByte(c) catch {};
            i += 1;
        }
    }
}

/// The x87 forms MASM writes without operands: `faddp` (st(1), st), `fxch` / `fcom` / `fcomp` (st(1)).
fn implicitSt1(m: []const u8, ops: []const u8) bool {
    const pop = [_][]const u8{ "faddp", "fsubp", "fsubrp", "fmulp", "fdivp", "fdivrp" };
    const one = [_][]const u8{ "fxch", "fcom", "fcomp" };
    if (std.mem.eql(u8, ops, " st1, st0")) {
        for (pop) |p| if (std.mem.eql(u8, m, p)) return true;
    } else if (std.mem.eql(u8, ops, " st1")) {
        for (one) |p| if (std.mem.eql(u8, m, p)) return true;
    }
    return false;
}

fn isPrefix(word: []const u8) bool {
    for ([_][]const u8{ "rep", "repe", "repz", "repne", "repnz", "lock", "bnd", "xacquire", "xrelease", "notrack" }) |p|
        if (std.mem.eql(u8, word, p)) return true;
    return false;
}

/// Zydis names a condition by its first spelling (`jnz`, `jnbe`, `setnl`); MASM listings use `jne`, `ja`, `setge`.
fn mnemonicName(m: []const u8) []const u8 {
    const map = [_][2][]const u8{
        .{ "int3", "int 3" },    .{ "fwait", "wait" },
        .{ "jz", "je" },         .{ "jnz", "jne" },
        .{ "jnbe", "ja" },       .{ "jnb", "jae" },
        .{ "jnle", "jg" },       .{ "jnl", "jge" },
        .{ "setz", "sete" },     .{ "setnz", "setne" },
        .{ "setnbe", "seta" },   .{ "setnb", "setae" },
        .{ "setnle", "setg" },   .{ "setnl", "setge" },
        .{ "cmovz", "cmove" },   .{ "cmovnz", "cmovne" },
        .{ "cmovnbe", "cmova" }, .{ "cmovnb", "cmovae" },
        .{ "cmovnle", "cmovg" }, .{ "cmovnl", "cmovge" },
    };
    for (map) |e| if (std.mem.eql(u8, m, e[0])) return e[1];
    return m;
}

// ------------------------------------------------------------------------------------------------ tests

fn expectText(code: []const u8, want: []const u8) !void {
    const i = decode(code, 0x401000) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(code.len, i.len);
    var buf: [96]u8 = undefined;
    try std.testing.expectEqualStrings(want, i.text(&buf));
}

test "text: MASM style" {
    try expectText(&.{ 0x8b, 0x45, 0xfc }, "mov eax, dword ptr [ebp - 4]");
    try expectText(&.{ 0x8b, 0x85, 0x7c, 0xff, 0xff, 0xff }, "mov eax, dword ptr [ebp - 0x84]");
    try expectText(&.{ 0x6a, 0xff }, "push -1");
    try expectText(&.{ 0x68, 0xff, 0xff, 0xff, 0xff }, "push 0xffffffff");
    try expectText(&.{ 0x83, 0xc4, 0xf8 }, "add esp, -8");
    try expectText(&.{ 0x66, 0x83, 0x3a, 0xff }, "cmp word ptr [edx], -1");
    try expectText(&.{ 0x66, 0x81, 0x3a, 0xff, 0xff }, "cmp word ptr [edx], 0xffff");
    try expectText(&.{ 0x3c, 0xff }, "cmp al, 0xff");
    try expectText(&.{ 0xd9, 0xc1 }, "fld st(1)");
    try expectText(&.{ 0xd9, 0xc0 }, "fld st(0)");
    try expectText(&.{ 0xd8, 0xc9 }, "fmul st, st(1)");
    try expectText(&.{ 0xd8, 0xc0 }, "fadd st(0), st");
    try expectText(&.{ 0xde, 0xc1 }, "faddp");
    try expectText(&.{ 0xde, 0xc2 }, "faddp st(2), st");
    try expectText(&.{ 0xd9, 0xc9 }, "fxch");
    try expectText(&.{0xcc}, "int 3");
    try expectText(&.{ 0xd3, 0x30 }, "sal dword ptr [eax], cl");
    try expectText(&.{ 0xd3, 0x20 }, "shl dword ptr [eax], cl");
    try expectText(&.{ 0x8b, 0x04, 0x05, 0x10, 0x20, 0x40, 0x00 }, "mov eax, dword ptr [eax*1 + 0x402010]");
    try expectText(&.{ 0x8b, 0x04, 0x01 }, "mov eax, dword ptr [ecx + eax]");
    try expectText(&.{ 0xdb, 0x2d, 0x10, 0x20, 0x40, 0x00 }, "fld tbyte ptr [0x402010]");
    try expectText(&.{ 0xf3, 0xa5 }, "rep movsd");
    try expectText(&.{ 0x64, 0xa1, 0, 0, 0, 0 }, "mov eax, dword ptr fs:[0]");
    try expectText(&.{ 0x8d, 0x81, 0xb4, 0x01, 0, 0 }, "lea eax, [ecx + 0x1b4]");
    try expectText(&.{ 0xff, 0x24, 0x85, 0x10, 0x20, 0x40, 0x00 }, "jmp dword ptr [eax*4 + 0x402010]");
    try expectText(&.{ 0x75, 0xfe }, "jne 0x401000");
    try expectText(&.{ 0x0f, 0x87, 0, 0, 0, 0 }, "ja 0x401006");
    try expectText(&.{ 0xe8, 0x00, 0x00, 0x00, 0x00 }, "call 0x401005");
    try expectText(&.{ 0x0f, 0x94, 0xc0 }, "sete al");
    try expectText(&.{ 0xc2, 0x08, 0x00 }, "ret 8");
    try expectText(&.{ 0xf0, 0x0f, 0xc1, 0x01 }, "lock xadd dword ptr [ecx], eax");
}

test "decode: fields, operands, targets" {
    // mov dword ptr [ecx + 0x1c0], 0xffffffff: disp32 at 2, imm32 at 6
    const i = decode(&.{ 0xc7, 0x81, 0xc0, 0x01, 0, 0, 0xff, 0xff, 0xff, 0xff }, 0x47e96f).?;
    try std.testing.expectEqual(@as(u8, 10), i.len);
    try std.testing.expectEqualStrings("mov", i.mnemonic());
    try std.testing.expectEqual(Field{ .offset = 2, .size = 4, .value = 0x1c0 }, i.disp().?);
    try std.testing.expectEqual(@as(u8, 6), i.imm(0).?.offset);
    try std.testing.expectEqual(@as(u8, 4), i.imm(0).?.size);
    try std.testing.expect(i.imm(1) == null);
    try std.testing.expectEqual(@as(u8, 6), i.fieldAt(6).?.offset);
    try std.testing.expect(i.fieldAt(3) == null);
    try std.testing.expectEqual(@as(usize, 2), i.operandCount());
    const m = i.operand(0).mem;
    try std.testing.expectEqualStrings("ecx", m.base.name());
    try std.testing.expectEqual(Reg.none, m.index);
    try std.testing.expectEqual(@as(u16, 32), m.size);
    try std.testing.expectEqual(@as(i64, 0x1c0), m.disp.?);
    try std.testing.expect(i.target() == null);

    // call rel32: the field at 1, the target absolute
    const c = decode(&.{ 0xe8, 0x10, 0x00, 0x00, 0x00 }, 0x401000).?;
    try std.testing.expectEqual(@as(u32, 0x401015), c.target().?);
    try std.testing.expectEqual(@as(u8, 1), c.imm(0).?.offset);
    try std.testing.expect(c.operand(0).imm.relative);
    try std.testing.expect(!c.isTerminator());
    try std.testing.expect(decode(&.{0xc3}, 0).?.isTerminator());

    // a disp8 is signed; an incomplete instruction does not decode
    try std.testing.expectEqual(@as(i64, -4), decode(&.{ 0x8b, 0x45, 0xfc }, 0).?.disp().?.value);
    try std.testing.expect(decode(&.{ 0x8b, 0x85, 0x7c }, 0) == null);
}
