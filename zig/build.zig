const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Zydis (decoder and formatter, no encoder) with Zycore's headers, compiled from source; no libc.
    const zydis_src = b.dependency("zydis", .{});
    const zycore_src = b.dependency("zycore", .{});
    const zydis_mod = b.createModule(.{ .target = target, .optimize = optimize });
    const macros = [_][2][]const u8{
        .{ "ZYAN_NO_LIBC", "1" },
        .{ "ZYDIS_STATIC_BUILD", "1" },
        .{ "ZYCORE_STATIC_BUILD", "1" },
        .{ "ZYDIS_DISABLE_ENCODER", "1" },
        .{ "ZYDIS_DISABLE_AVX512", "1" },
        .{ "ZYDIS_DISABLE_KNC", "1" },
    };
    for (macros) |m| zydis_mod.addCMacro(m[0], m[1]);
    zydis_mod.addIncludePath(zydis_src.path("include"));
    zydis_mod.addIncludePath(zydis_src.path("src"));
    zydis_mod.addIncludePath(zycore_src.path("include"));
    zydis_mod.addCSourceFiles(.{
        .root = zydis_src.path("src"),
        .files = &.{
            "Decoder.c",         "DecoderData.c",    "Formatter.c",    "FormatterBase.c",
            "FormatterBuffer.c", "FormatterIntel.c", "FormatterATT.c", "MetaInfo.c",
            "Mnemonic.c",        "Register.c",       "Segment.c",      "SharedData.c",
            "String.c",          "Utils.c",          "Zydis.c",
        },
        .flags = &.{"-std=c99"},
    });
    const zydis_lib = b.addLibrary(.{ .name = "zydis", .root_module = zydis_mod });

    const zydis_h = b.addTranslateC(.{
        .root_source_file = b.path("src/zydis.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    for (macros) |m| zydis_h.defineCMacro(m[0], m[1]);
    zydis_h.addIncludePath(zydis_src.path("include"));
    zydis_h.addIncludePath(zycore_src.path("include"));

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod.addImport("zydis", zydis_h.createModule());
    mod.linkLibrary(zydis_lib);

    // the binary's name: `dcp`; another (`-Dname=dcpz`) installs it beside a `dcp` already on the PATH
    const name = b.option([]const u8, "name", "the binary's name (default dcp)") orelse "dcp";
    const exe = b.addExecutable(.{ .name = name, .root_module = mod });
    b.installArtifact(exe);

    const run = b.addRunArtifact(exe);
    run.addPassthruArgs();
    b.step("run", "run dcp").dependOn(&run.step);

    const tests = b.addTest(.{ .root_module = mod });
    const run_tests = b.addRunArtifact(tests);
    // the opt-in cross-check (src/xcheck.zig) reads outside files: with it on, the tests run every time (inherited
    // stdio: a step with side effects; has_side_effects is not read by this Zig's build runner)
    if (b.graph.environ_map.get("DCP_XCHECK_ROOT") != null) run_tests.stdio = .inherit;
    const test_step = b.step("test", "run the unit tests (and the e2e test when DCP_VC6 and DCP_NINJA are set)");
    test_step.dependOn(&run_tests.step);

    // the end-to-end test (src/e2e.zig): a tiny VC6 project driven through the binary; skipped without its tools
    const e2e = b.addExecutable(.{ .name = "dcp-e2e", .root_module = b.createModule(.{
        .root_source_file = b.path("src/e2e.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    const run_e2e = b.addRunArtifact(e2e);
    run_e2e.addArtifactArg(exe);
    run_e2e.stdio = .inherit;
    b.step("e2e", "run the end-to-end test (DCP_VC6, DCP_NINJA)").dependOn(&run_e2e.step);
    if (b.graph.environ_map.get("DCP_VC6") != null and b.graph.environ_map.get("DCP_NINJA") != null) test_step.dependOn(&run_e2e.step);
}
