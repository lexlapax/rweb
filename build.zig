const std = @import("std");
const builtin = @import("builtin");
const zon = @import("build.zig.zon");

/// A module `git_commit` with `pub const commit`: the -Dcommit value when given (setup-repo and release
/// builds pass it: they build from a `git archive` export, which has no .git); otherwise the checkout's
/// commit, read by a step that runs on every build, or "unknown" outside a git checkout. Not read while
/// configuring: Zig caches the configure step, so a commit read there goes stale after a `git pull`.
fn commitFile(b: *std.Build, given: ?[]const u8) std.Build.LazyPath {
    if (given) |c| {
        const wf = b.addWriteFiles();
        return wf.add("git_commit.zig", b.fmt("pub const commit = \"{f}\";\n", .{std.zig.fmtString(c)}));
    }
    // A working tree that differs from the commit (edits, new files) says so: `<commit>-dirty`.
    // Built as a small host executable so Windows builds need no POSIX shell.
    const mod = b.createModule(.{ .root_source_file = b.path("tools/gitcommit.zig"), .target = b.graph.host, .optimize = .safe });
    const stamp = b.addRunArtifact(b.addExecutable(.{ .name = "gitcommit", .root_module = mod }));
    stamp.setCwd(b.path("."));
    stamp.has_side_effects = true;
    return stamp.captureStdOut(.{ .basename = "git_commit.zig" });
}

/// The Rex library and the bridge for one target, each built on Ghostty for that target in the same mode
/// (a Debug Ghostty is ~400x slower). The one place the bridge's modules are made: the host build, its
/// tests and every release target use it.
const Modules = struct { rex: *std.Build.Module, bridge: *std.Build.Module };

fn bridgeModules(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, opts: *std.Build.Step.Options, commit: std.Build.LazyPath, asset_gen: std.Build.LazyPath, strip: ?bool, with_fake: bool) Modules {
    const ghostty = b.dependency("ghostty", .{
        .target = target,
        .optimize = optimize,
        .@"app-runtime" = .none,
    });
    const rex = b.createModule(.{ .root_source_file = b.path("src/rex/root.zig"), .target = target, .optimize = optimize });
    rex.addImport("ghostty-vt", ghostty.module("ghostty-vt"));
    // libc: the bridge calls it directly (getpwuid, umask, ACLs on macOS); said here, not left to the
    // dependencies.
    const m = b.createModule(.{ .root_source_file = b.path("src/bridge/main.zig"), .target = target, .optimize = optimize, .strip = strip, .link_libc = true });
    m.addImport("rex", rex);
    m.addImport("ghostty-vt", ghostty.module("ghostty-vt"));
    m.addOptions("build_options", opts);
    m.addAnonymousImport("git_commit", .{ .root_source_file = commit });
    m.addAnonymousImport("asset_gen", .{ .root_source_file = asset_gen });
    if (with_fake) {
        const rex_fake = b.createModule(.{ .root_source_file = b.path("src/rex_fake.zig"), .target = target, .optimize = optimize });
        rex_fake.addImport("rex", rex);
        rex_fake.addImport("ghostty-vt", ghostty.module("ghostty-vt"));
        rex.addImport("rex_fake", rex_fake);
        m.addImport("rex_fake", rex_fake);
    }
    return .{ .rex = rex, .bridge = m };
}

/// The page assets' ETags and gzip bodies, made once per build on the build machine by
/// `tools/assetgen.zig` (the same for every target), for `src/bridge/assets.zig` to embed.
fn assetGen(b: *std.Build) std.Build.LazyPath {
    const table = b.createModule(.{ .root_source_file = b.path("src/bridge/asset_table.zig"), .target = b.graph.host, .optimize = .safe });
    const gen_mod = b.createModule(.{ .root_source_file = b.path("tools/assetgen.zig"), .target = b.graph.host, .optimize = .safe });
    gen_mod.addImport("asset_table", table);
    const run = b.addRunArtifact(b.addExecutable(.{ .name = "assetgen", .root_module = gen_mod }));
    return run.addOutputDirectoryArg("assets").path(b, "asset_gen.zig");
}

fn bridgeExe(b: *std.Build, m: *std.Build.Module) *std.Build.Step.Compile {
    const exe = b.addExecutable(.{ .name = "rweb", .root_module = m });
    // Linux: position independent, so the static musl binary is static-pie and its addresses are
    // randomized at every start like a dynamic one's.
    if (m.resolved_target.?.result.os.tag == .linux) exe.pie = true;
    return exe;
}

/// Extract the vt-* tag from Ghostty's archive URL in build.zig.zon.
fn ghosttyTag(url: []const u8) []const u8 {
    const start = (std.mem.indexOf(u8, url, "/tags/") orelse return url) + "/tags/".len;
    const end = std.mem.indexOfPos(u8, url, start, ".tar.gz") orelse url.len;
    return url[start..end];
}

/// Ensure a local `zig-pkg/` checkout cache is private (`0700`) and has no group- or
/// world-writable entries (`mode & 0o022 == 0`). Zig 0.17 extracts fetched dependency tarballs
/// into `zig-pkg/` with `0666`/`0777` file modes and trusts package directories by hash name
/// without re-hashing, so another local account could tamper with dependency sources. Locking
/// `zig-pkg/` to `0700` and stripping `go-w` repairs fresh fetches automatically; if repairing
/// fails (for example because another user owns an entry), the build panics and refuses to run.
fn checkZigPkgPermissions(b: *std.Build) void {
    // Decided at compile time: the build script runs on the machine that compiles it, and the POSIX
    // mode calls below do not exist in Windows' `Io.File.Permissions`, so they must not be analysed there.
    if (comptime builtin.os.tag == .windows) return;
    const io = b.graph.io;
    var dir = b.root.root_dir.handle.openDir(io, "zig-pkg", .{ .iterate = true }) catch return;
    defer dir.close(io);
    const root_stat = dir.stat(io) catch return;
    const root_mode = root_stat.permissions.toMode();
    if ((root_mode & 0o077) != 0) {
        dir.setPermissions(io, .fromMode(0o700)) catch |err| {
            std.debug.panic("rweb build refused: zig-pkg is mode 0o{o} and could not be locked to 0700 ({s}); inspect ownership and permissions", .{ root_mode & 0o777, @errorName(err) });
        };
    }
    var walker = dir.walk(b.graph.arena) catch @panic("OOM");
    defer walker.deinit();
    while (walker.next(io) catch @panic("failed to walk zig-pkg")) |entry| {
        if (entry.kind == .sym_link) continue;
        const st = entry.dir.statFile(io, entry.basename, .{ .follow_symlinks = false }) catch continue;
        if (st.kind == .sym_link) continue;
        const mode = st.permissions.toMode();
        if ((mode & 0o022) != 0) {
            const cleaned: std.Io.File.Permissions = .fromMode(mode & ~@as(std.posix.mode_t, 0o022));
            entry.dir.setFilePermissions(io, entry.basename, cleaned, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.OperationUnsupported => entry.dir.setFilePermissions(io, entry.basename, cleaned, .{ .follow_symlinks = true }) catch |err2| {
                    std.debug.panic("rweb build refused: zig-pkg/{s} is group- or world-writable (mode 0o{o}) and could not be repaired ({s})", .{ entry.path, mode & 0o777, @errorName(err2) });
                },
                else => std.debug.panic("rweb build refused: zig-pkg/{s} is group- or world-writable (mode 0o{o}) and could not be repaired ({s})", .{ entry.path, mode & 0o777, @errorName(err) }),
            };
        }
    }
}

pub fn build(b: *std.Build) void {
    checkZigPkgPermissions(b);
    // On Windows, default to Zig's bundled GNU ABI so native `zig build` works without a Visual
    // Studio / Windows SDK installation (callers may still override with `-Dtarget=...`).
    const target = b.standardTargetOptions(.{
        .default_target = if (b.graph.host.result.os.tag == .windows) .{ .abi = .gnu } else .{},
    });
    // Not `standardOptimizeOption`: its preferred mode would take `-Doptimize` away, which every
    // build of this repository passes. `--release` alone means ReleaseSafe, the mode releases ship.
    const optimize_help = "Debug (the default: Ghostty runs ~400x slower, for tests only) or ReleaseSafe (what releases ship; also --release); ReleaseFast and ReleaseSmall are refused when rweb compiles, since its allocator decision assumes std's SafeAllocator";
    const optimize: std.lang.Optimize = b.option(std.lang.Optimize, "optimize", optimize_help) orelse switch (b.graph.release_mode) {
        .off => .debug,
        .any, .safe => .safe,
        .fast => .fast,
        .small => .small,
    };

    const filters = b.option([]const []const u8, "test-filter", "Only run tests whose name contains this") orelse &.{};
    // What `rweb --version` reports (the commit: see `commitFile`).
    const opts = b.addOptions();
    opts.addOption([]const u8, "version", zon.version);
    opts.addOption([]const u8, "ghostty", ghosttyTag(zon.dependencies.ghostty.url));
    const commit = commitFile(b, b.option([]const u8, "commit", "Commit this build is from (default: git rev-parse HEAD at build time)"));

    const asset_gen = assetGen(b);
    const host = bridgeModules(b, target, optimize, opts, commit, asset_gen, null, false);
    const test_mods = bridgeModules(b, target, optimize, opts, commit, asset_gen, null, true);
    // The Rex library, for a package that depends on this one (without the test double).
    b.modules.put(b.graph.arena, "rex", host.rex) catch @panic("OOM");
    const tests = b.addTest(.{ .root_module = test_mods.rex, .filters = filters });
    const run_tests = b.addRunArtifact(tests);
    run_tests.has_side_effects = true; // live tests read REX_SOCKET, which the cache cannot see
    b.step("rex-test", "Run Rex client library tests").dependOn(&run_tests.step);
    const install_rex_tests = b.addInstallArtifact(tests, .{});
    b.step("rex-test-bin", "Build Rex client library test binary").dependOn(&install_rex_tests.step);
    const exe = bridgeExe(b, host.bridge);
    b.installArtifact(exe);
    const run_exe = b.addRunArtifact(exe);
    run_exe.addPassthruArgs();
    b.step("run", "Run the bridge").dependOn(&run_exe.step);

    // Standalone development fixture. The name and install step keep it out of release archives.
    const smoke = b.createModule(.{
        .root_source_file = b.path("src/bridge/windows_smoke.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    smoke.addImport("rex", test_mods.rex);
    smoke.addImport("rex_fake", test_mods.rex.import_table.get("rex_fake").?);
    smoke.addOptions("build_options", opts);
    smoke.addAnonymousImport("asset_gen", .{ .root_source_file = asset_gen });
    const smoke_exe = b.addExecutable(.{ .name = "rweb-windows-smoke", .root_module = smoke });
    const install_smoke = b.addInstallArtifact(smoke_exe, .{});
    b.step("windows-smoke", "Build the native Windows smoke fixture with a synthetic Rex").dependOn(&install_smoke.step);
    const smoke_tests = b.addTest(.{ .root_module = smoke, .filters = &.{"native smoke terminal round trip"} });
    b.step("windows-smoke-test", "Run the native smoke bridge protocol test on this host").dependOn(&b.addRunArtifact(smoke_tests).step);
    const install_smoke_tests = b.addInstallArtifact(smoke_tests, .{ .dest_sub_path = "rweb-windows-smoke-test.exe" });
    b.step("windows-smoke-test-bin", "Build the native smoke bridge protocol test binary").dependOn(&install_smoke_tests.step);

    // Release archives (Phase 5): ReleaseSafe and stripped (debug info would carry the build
    // folder's path, so the same commit built elsewhere would differ), one per platform the owner
    // runs. Linux is static musl, so it runs on any distribution. tools/dist.sh packs them.
    const dist_targets = [_]struct { name: []const u8, query: std.Target.Query }{
        .{ .name = "macos-arm64", .query = .{ .cpu_arch = .aarch64, .os_tag = .macos } },
        .{ .name = "linux-x86_64", .query = .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl } },
        .{ .name = "windows-x86_64", .query = .{ .cpu_arch = .x86_64, .os_tag = .windows, .abi = .gnu } },
    };
    const pack = b.addSystemCommand(&.{ "sh", "tools/dist.sh", zon.version });
    pack.addDirectoryArg(b.graph.path(.install_prefix, "dist"));
    pack.has_side_effects = true;
    for (dist_targets) |t| {
        const resolved = b.resolveTargetQuery(t.query);
        const d = bridgeExe(b, bridgeModules(b, resolved, .safe, opts, commit, asset_gen, true, false).bridge);
        const inst = b.addInstallArtifact(d, .{ .dest_dir = .{ .override = .{ .custom = b.fmt("dist/stage/{s}", .{t.name}) } } });
        pack.step.dependOn(&inst.step);
    }
    b.step("dist", "Release archives for macOS ARM64, Linux x86-64 and Windows x86-64 in zig-out/dist").dependOn(&pack.step);

    const bridge_tests = b.addTest(.{ .root_module = test_mods.bridge, .filters = filters });
    const run_bridge_tests = b.addRunArtifact(bridge_tests);
    run_bridge_tests.has_side_effects = true;
    const install_bridge_tests = b.addInstallArtifact(bridge_tests, .{ .dest_sub_path = "rweb-bridge-test.exe" });
    b.step("bridge-test-bin", "Build bridge test binary").dependOn(&install_bridge_tests.step);

    // Fuzz targets for the byte parsers. A separate module without Ghostty: its C++ is not
    // instrumented for fuzzing, so linking it into a fuzz build fails.
    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("src/fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    const fuzz_tests = b.addTest(.{ .root_module = fuzz_mod, .filters = filters });
    const run_fuzz = b.addRunArtifact(fuzz_tests);
    b.step("fuzz", "Fuzz the parsers: zig build fuzz --fuzz[=N] [-Dtest-filter=NAME]").dependOn(&run_fuzz.step);

    // The page's pure logic (needs Node). Not part of `test`, so a machine without Node still builds.
    const web_tests = b.addSystemCommand(&.{ "node", "--test", "tests/web/keys.test.mjs" });
    b.step("web-test", "Test the page's key logic with Node").dependOn(&web_tests.step);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);
    test_step.dependOn(&run_bridge_tests.step);
    test_step.dependOn(&run_fuzz.step);
}
