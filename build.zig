const std = @import("std");
const builtin = @import("builtin");

const zig_version_required = std.SemanticVersion{
    .major = 0,
    .minor = 16,
    .patch = 0,
};

comptime {
    const matches =
        zig_version_required.major == builtin.zig_version.major and
        zig_version_required.minor == builtin.zig_version.minor and
        zig_version_required.patch == builtin.zig_version.patch;
    if (!matches) {
        @compileError(std.fmt.comptimePrint(
            "unsupported zig version: expected {f}, found {f}",
            .{ zig_version_required, builtin.zig_version },
        ));
    }
}

const Modules = struct {
    stdx: *std.Build.Module,
    testing: *std.Build.Module,
    merkle: *std.Build.Module,
    rlp: *std.Build.Module,
    leanudp: *std.Build.Module,
    raptor: *std.Build.Module,
    crypto: *std.Build.Module,
    wireauth: *std.Build.Module,
    dataplane: *std.Build.Module,
    peer_discovery: *std.Build.Module,
    raptorcast: *std.Build.Module,
    router: *std.Build.Module,
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });
    const mods = create_modules(b, target, optimize);

    const test_step = add_test_step(b, &.{
        mods.stdx,
        mods.testing,
        mods.merkle,
        mods.rlp,
        mods.leanudp,
        mods.raptor,
        mods.crypto,
        mods.wireauth,
        mods.dataplane,
        mods.peer_discovery,
        mods.raptorcast,
        mods.router,
    });
    const check_style_step = add_check_style_step(b);
    const fuzz_step = add_fuzz_step(b, target, optimize, &mods);
    const sim_step = add_sim_step(b, target, optimize, &mods);
    const oracle_step = add_oracle_step(b, target, optimize, &mods);
    const interop_step = add_interop_step(b, target, optimize, &mods);
    const node_smoke_step = add_node_step(b, target, optimize, &mods);
    _ = add_connect_step(b, target, optimize, &mods);
    _ = add_bench_step(b, target, optimize, &mods);
    _ = add_viz_step(b, target, optimize, &mods);

    const verify_step = b.step("verify", "Run all verification layers");
    verify_step.dependOn(check_style_step);
    verify_step.dependOn(test_step);
    verify_step.dependOn(oracle_step);
    verify_step.dependOn(fuzz_step);
    verify_step.dependOn(sim_step);
    verify_step.dependOn(interop_step);
    verify_step.dependOn(node_smoke_step);
}

fn create_modules(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) Modules {
    const stdx_mod = add_mod(b, "common/src/stdx.zig", target, optimize, &.{});
    const testing_mod = add_mod(b, "common/src/testing.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
    });
    const rlp_mod = add_mod(b, "common/src/rlp.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
    });
    const merkle_mod = add_mod(b, "raptorcast/src/merkle.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
    });
    const leanudp_mod = add_mod(b, "raptorcast/src/leanudp.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
    });
    const raptor_mod = add_mod(b, "raptorcast/src/raptor.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
    });
    const crypto_mod = add_mod(b, "raptorcast/src/crypto.zig", target, optimize, &.{});
    const wireauth_mod = add_mod(b, "raptorcast/src/wireauth.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
        .{ .name = "crypto", .module = crypto_mod },
    });
    const dataplane_mod = add_mod(b, "raptorcast/src/dataplane.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
    });
    const peer_discovery_mod = add_mod(b, "raptorcast/src/peer_discovery.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
        .{ .name = "rlp", .module = rlp_mod },
        .{ .name = "crypto", .module = crypto_mod },
    });
    const raptorcast_mod = add_mod(b, "raptorcast/src/raptorcast.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
        .{ .name = "merkle", .module = merkle_mod },
        .{ .name = "raptor", .module = raptor_mod },
        .{ .name = "crypto", .module = crypto_mod },
        .{ .name = "rlp", .module = rlp_mod },
        .{ .name = "peer_discovery", .module = peer_discovery_mod },
    });
    const router_mod = add_mod(b, "raptorcast/src/router.zig", target, optimize, &.{
        .{ .name = "stdx", .module = stdx_mod },
        .{ .name = "crypto", .module = crypto_mod },
        .{ .name = "rlp", .module = rlp_mod },
        .{ .name = "wireauth", .module = wireauth_mod },
        .{ .name = "leanudp", .module = leanudp_mod },
        .{ .name = "dataplane", .module = dataplane_mod },
        .{ .name = "peer_discovery", .module = peer_discovery_mod },
        .{ .name = "raptorcast", .module = raptorcast_mod },
    });
    return .{
        .stdx = stdx_mod,
        .testing = testing_mod,
        .merkle = merkle_mod,
        .rlp = rlp_mod,
        .leanudp = leanudp_mod,
        .raptor = raptor_mod,
        .crypto = crypto_mod,
        .wireauth = wireauth_mod,
        .dataplane = dataplane_mod,
        .peer_discovery = peer_discovery_mod,
        .raptorcast = raptorcast_mod,
        .router = router_mod,
    };
}

fn add_mod(
    b: *std.Build,
    path: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    imports: []const std.Build.Module.Import,
) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path(path),
        .target = target,
        .optimize = optimize,
        .imports = imports,
    });
}

fn add_test_step(
    b: *std.Build,
    modules: []const *std.Build.Module,
) *std.Build.Step {
    const test_step = b.step("test", "Run unit tests");
    for (modules) |mod| {
        const unit_tests = b.addTest(.{ .root_module = mod });
        test_step.dependOn(&b.addRunArtifact(unit_tests).step);
    }
    return test_step;
}

fn add_check_style_step(b: *std.Build) *std.Build.Step {
    const fmt_check = b.addFmt(.{
        .paths = &.{ "build.zig", "common/src", "raptorcast/src", "monaddb/src", "tools" },
        .check = true,
    });
    const tidy_mod = b.createModule(.{
        .root_source_file = b.path("tools/tidy.zig"),
        .target = b.graph.host,
        .optimize = .ReleaseSafe,
    });
    const tidy_exe = b.addExecutable(.{ .name = "tidy", .root_module = tidy_mod });

    const step = b.step("check-style", "Enforce zig fmt and TigerStyle rules");
    step.dependOn(&fmt_check.step);
    step.dependOn(&b.addRunArtifact(tidy_exe).step);
    return step;
}

fn add_fuzz_step(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mods: *const Modules,
) *std.Build.Step {
    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("raptorcast/src/fuzz.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "stdx", .module = mods.stdx },
            .{ .name = "testing", .module = mods.testing },
            .{ .name = "merkle", .module = mods.merkle },
            .{ .name = "leanudp", .module = mods.leanudp },
            .{ .name = "raptor", .module = mods.raptor },
            .{ .name = "crypto", .module = mods.crypto },
            .{ .name = "wireauth", .module = mods.wireauth },
            .{ .name = "dataplane", .module = mods.dataplane },
            .{ .name = "peer_discovery", .module = mods.peer_discovery },
            .{ .name = "raptorcast", .module = mods.raptorcast },
        },
    });
    const fuzz_exe = b.addExecutable(.{ .name = "fuzz", .root_module = fuzz_mod });
    const run_fuzz = b.addRunArtifact(fuzz_exe);
    if (b.args) |args| run_fuzz.addArgs(args);

    const step = b.step("fuzz", "Run deterministic fuzz targets");
    step.dependOn(&run_fuzz.step);
    return step;
}

fn add_sim_step(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mods: *const Modules,
) *std.Build.Step {
    const sim_mod = b.createModule(.{
        .root_source_file = b.path("raptorcast/src/sim.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "stdx", .module = mods.stdx },
            .{ .name = "testing", .module = mods.testing },
            .{ .name = "crypto", .module = mods.crypto },
            .{ .name = "wireauth", .module = mods.wireauth },
            .{ .name = "leanudp", .module = mods.leanudp },
            .{ .name = "peer_discovery", .module = mods.peer_discovery },
            .{ .name = "raptorcast", .module = mods.raptorcast },
        },
    });
    const sim_exe = b.addExecutable(.{ .name = "sim", .root_module = sim_mod });
    const run_sim = b.addRunArtifact(sim_exe);
    if (b.args) |args| run_sim.addArgs(args);

    const step = b.step("sim", "Run deterministic network simulator");
    step.dependOn(&run_sim.step);
    return step;
}

fn add_oracle_step(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mods: *const Modules,
) *std.Build.Step {
    const build_oracle = b.addSystemCommand(&.{
        "cargo",
        "build",
        "--release",
        "--manifest-path",
        "raptorcast/tools/oracle/Cargo.toml",
    });
    const oracle_test_mod = b.createModule(.{
        .root_source_file = b.path("raptorcast/src/oracle_self_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "stdx", .module = mods.stdx },
            .{ .name = "testing", .module = mods.testing },
            .{ .name = "merkle", .module = mods.merkle },
            .{ .name = "leanudp", .module = mods.leanudp },
            .{ .name = "raptor", .module = mods.raptor },
            .{ .name = "crypto", .module = mods.crypto },
            .{ .name = "wireauth", .module = mods.wireauth },
            .{ .name = "raptorcast", .module = mods.raptorcast },
        },
    });
    const oracle_test_exe = b.addExecutable(.{
        .name = "oracle_self_test",
        .root_module = oracle_test_mod,
    });
    const run_oracle_test = b.addRunArtifact(oracle_test_exe);
    run_oracle_test.step.dependOn(&build_oracle.step);

    const step = b.step("test-oracle", "Build Rust oracle and run live differential checks");
    step.dependOn(&run_oracle_test.step);
    return step;
}

fn add_interop_step(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mods: *const Modules,
) *std.Build.Step {
    const build_oracle = b.addSystemCommand(&.{
        "cargo",
        "build",
        "--release",
        "--manifest-path",
        "raptorcast/tools/oracle/Cargo.toml",
    });
    const interop_mod = b.createModule(.{
        .root_source_file = b.path("raptorcast/src/interop_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "stdx", .module = mods.stdx },
            .{ .name = "crypto", .module = mods.crypto },
            .{ .name = "wireauth", .module = mods.wireauth },
            .{ .name = "leanudp", .module = mods.leanudp },
            .{ .name = "raptor", .module = mods.raptor },
            .{ .name = "dataplane", .module = mods.dataplane },
        },
    });
    const interop_exe = b.addExecutable(.{
        .name = "interop_test",
        .root_module = interop_mod,
    });
    const run_interop = b.addRunArtifact(interop_exe);
    run_interop.step.dependOn(&build_oracle.step);

    const step = b.step("test-interop", "Run live kernel UDP loopback Zig <-> Rust interop");
    step.dependOn(&run_interop.step);
    return step;
}

fn add_connect_step(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mods: *const Modules,
) *std.Build.Step {
    const connect_mod = b.createModule(.{
        .root_source_file = b.path("raptorcast/src/connect_monad.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "stdx", .module = mods.stdx },
            .{ .name = "crypto", .module = mods.crypto },
            .{ .name = "wireauth", .module = mods.wireauth },
            .{ .name = "dataplane", .module = mods.dataplane },
            .{ .name = "peer_discovery", .module = mods.peer_discovery },
            .{ .name = "raptorcast", .module = mods.raptorcast },
        },
    });
    const connect_exe = b.addExecutable(.{
        .name = "connect_monad",
        .root_module = connect_mod,
    });
    const run_connect = b.addRunArtifact(connect_exe);
    if (b.args) |args| run_connect.addArgs(args);

    const step = b.step("connect", "Connect live to Monad Mainnet bootstrap peers");
    step.dependOn(&run_connect.step);
    return step;
}

fn add_bench_step(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mods: *const Modules,
) *std.Build.Step {
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("raptorcast/src/bench.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "stdx", .module = mods.stdx },
            .{ .name = "merkle", .module = mods.merkle },
            .{ .name = "raptor", .module = mods.raptor },
            .{ .name = "crypto", .module = mods.crypto },
            .{ .name = "wireauth", .module = mods.wireauth },
            .{ .name = "raptorcast", .module = mods.raptorcast },
        },
    });
    const bench_exe = b.addExecutable(.{
        .name = "bench",
        .root_module = bench_mod,
    });
    const run_bench = b.addRunArtifact(bench_exe);
    if (b.args) |args| run_bench.addArgs(args);

    const step = b.step("bench", "Run R10 SIMD and end-to-end RaptorCast benchmarks");
    step.dependOn(&run_bench.step);
    return step;
}

fn add_node_step(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mods: *const Modules,
) *std.Build.Step {
    const node_mod = b.createModule(.{
        .root_source_file = b.path("raptorcast/src/node.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "stdx", .module = mods.stdx },
            .{ .name = "crypto", .module = mods.crypto },
            .{ .name = "wireauth", .module = mods.wireauth },
            .{ .name = "dataplane", .module = mods.dataplane },
            .{ .name = "peer_discovery", .module = mods.peer_discovery },
            .{ .name = "raptorcast", .module = mods.raptorcast },
            .{ .name = "router", .module = mods.router },
        },
    });
    const node_exe = b.addExecutable(.{
        .name = "node",
        .root_module = node_mod,
    });
    const run_node = b.addRunArtifact(node_exe);
    if (b.args) |args| run_node.addArgs(args);

    const node_step = b.step("node", "Run standalone Linux io_uring RaptorCast node");
    node_step.dependOn(&run_node.step);

    const run_smoke = b.addRunArtifact(node_exe);
    run_smoke.addArg("--smoke");
    const smoke_step = b.step("node-smoke", "Run 2-node Linux io_uring loopback smoke test");
    smoke_step.dependOn(&run_smoke.step);
    return smoke_step;
}

fn add_viz_step(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mods: *const Modules,
) *std.Build.Step {
    const viz_mod = b.createModule(.{
        .root_source_file = b.path("raptorcast/src/viz.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "stdx", .module = mods.stdx },
            .{ .name = "merkle", .module = mods.merkle },
            .{ .name = "raptor", .module = mods.raptor },
        },
    });
    viz_mod.addAnonymousImport("viz_html", .{
        .root_source_file = b.path("raptorcast/viz/index.html"),
    });
    const viz_exe = b.addExecutable(.{
        .name = "viz",
        .root_module = viz_mod,
    });
    const run_viz = b.addRunArtifact(viz_exe);
    if (b.args) |args| run_viz.addArgs(args);

    const step = b.step("viz", "Serve interactive RaptorCast visualizer on http://127.0.0.1:8787");
    step.dependOn(&run_viz.step);
    return step;
}
