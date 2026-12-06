//! zig build test    every vector of vectors/*.json
//! Module "lease" (src/lease.zig): b.dependency("lease_lib", .{}).module("lease").

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    _ = b.addModule("lease", .{ .root_source_file = b.path("src/lease.zig"), .target = target, .optimize = optimize });

    const tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("vectors_test.zig"),
        .target = target,
        .optimize = optimize,
    }) });
    b.step("test", "Run vector and unit tests").dependOn(&b.addRunArtifact(tests).step);
}
