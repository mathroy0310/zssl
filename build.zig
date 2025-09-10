const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});

    const optimize = b.standardOptimizeOption(.{});

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "ft_ssl",
        .root_module = exe_mod,
    });

    // Command Line Argument Parser
    const clap = b.dependency("clap", .{});
    exe.root_module.addImport("clap", clap.module("clap"));

    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);

    run_cmd.step.dependOn(b.getInstallStep());

    if (b.args) |args| {
        run_cmd.addArgs(args);
    }

    const run_step = b.step("run", "Run the app");
    run_step.dependOn(&run_cmd.step);

    const exe_unit_tests = b.addTest(.{
        .root_module = exe_mod,
    });

    const run_exe_unit_tests = b.addRunArtifact(exe_unit_tests);

    // Add MD5 tests
    const md5_tests = b.addTest(.{
        .root_source_file = b.path("test/md5.zig"),
        .target = target,
        .optimize = optimize,
    });
    md5_tests.root_module.addImport("md5", b.createModule(.{
        .root_source_file = b.path("src/md5.zig"),
        .target = target,
        .optimize = optimize,
    }));

    const run_md5_tests = b.addRunArtifact(md5_tests);

    // Add SHA-256 tests
    const sha256_tests = b.addTest(.{
        .root_source_file = b.path("test/sha256.zig"),
        .target = target,
        .optimize = optimize,
    });
    sha256_tests.root_module.addImport("sha256", b.createModule(.{
        .root_source_file = b.path("src/sha256.zig"),
        .target = target,
        .optimize = optimize,
    }));

    const run_sha256_tests = b.addRunArtifact(sha256_tests);

    // Add Base64 tests
    const base64_tests = b.addTest(.{
        .root_source_file = b.path("test/base64.zig"),
        .target = target,
        .optimize = optimize,
    });
    base64_tests.root_module.addImport("base64", b.createModule(.{
        .root_source_file = b.path("src/base64.zig"),
        .target = target,
        .optimize = optimize,
    }));

    const run_base64_tests = b.addRunArtifact(base64_tests);

    // Add DES tests
    const des_tests = b.addTest(.{
        .root_source_file = b.path("test/des.zig"),
        .target = target,
        .optimize = optimize,
    });
    des_tests.root_module.addImport("des", b.createModule(.{
        .root_source_file = b.path("src/des.zig"),
        .target = target,
        .optimize = optimize,
    }));

    const run_des_tests = b.addRunArtifact(des_tests);

    // Add PBKDF tests
    const pbkdf_tests = b.addTest(.{
        .root_source_file = b.path("test/pbkdf.zig"),
        .target = target,
        .optimize = optimize,
    });
    pbkdf_tests.root_module.addImport("pbkdf", b.createModule(.{
        .root_source_file = b.path("src/pbkdf.zig"),
        .target = target,
        .optimize = optimize,
    }));

    const run_pbkdf_tests = b.addRunArtifact(pbkdf_tests);

    // Add RSA tests
    const rsa_tests = b.addTest(.{
        .root_source_file = b.path("test/rsa.zig"),
        .target = target,
        .optimize = optimize,
    });
    rsa_tests.root_module.addImport("rsa", b.createModule(.{
        .root_source_file = b.path("src/rsa.zig"),
        .target = target,
        .optimize = optimize,
    }));

    const run_rsa_tests = b.addRunArtifact(rsa_tests);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_exe_unit_tests.step);
    test_step.dependOn(&run_md5_tests.step);
    test_step.dependOn(&run_sha256_tests.step);
    test_step.dependOn(&run_base64_tests.step);
    test_step.dependOn(&run_des_tests.step);
    test_step.dependOn(&run_pbkdf_tests.step);
    test_step.dependOn(&run_rsa_tests.step);
}
