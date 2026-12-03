//! Run a program and collect what it prints, with one deadline for all of it: the program's output
//! and its exit together. The standard library's `std.process.run` (Zig 0.17.1) does not give that:
//! its timeout restarts with every read, it then waits for the exit without any limit (a program that
//! closes its output and stays is waited for forever), and its cleanup sends SIGTERM and waits again
//! without limit (so is a program that ignores SIGTERM). Here a program that is still there at the
//! deadline is killed with SIGKILL, which it cannot refuse, and reaped.

const std = @import("std");
const sys = @import("sys.zig");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const is_windows = builtin.os.tag == .windows;
const proc_win = if (is_windows) @import("proc_win.zig") else struct {};

comptime {
    if (builtin.os.tag != .linux and !builtin.os.tag.isDarwin() and builtin.os.tag != .windows)
        @compileError("proc.zig is written for Linux, macOS and Windows");
    if (!is_windows and !builtin.link_libc) @compileError("proc.zig on Linux/macOS requires libc");
}

pub const Options = struct {
    argv: []const []const u8,
    /// From the start of the call to the program's exit, reaped.
    timeout_ms: u32,
    /// The most the program may print on standard output, and the most on standard error.
    output_max: usize,
};

pub const Result = struct {
    term: std.process.Child.Term,
    /// The caller's to free, as is `stderr`.
    stdout: []u8,
    stderr: []u8,
};

pub const Error = error{ Timeout, StreamTooLong, WaitFailed } || std.process.SpawnError || Io.File.MultiReader.UnendingError || Allocator.Error || Io.Cancelable;

pub fn run(gpa: Allocator, io: Io, options: Options) Error!Result {
    if (comptime is_windows) return proc_win.run(gpa, io, options, Result, Error);
    const end_ms = nowMs(io) + options.timeout_ms;
    var child = try std.process.spawn(io, .{
        .argv = options.argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        // Own process group (`pgid = 0` -> child's own PID), so killing `-pid` stops any
        // descendants a wrapper script left holding the pipes open.
        .pgid = 0,
    });
    defer end(&child, io);

    var buffer: Io.File.MultiReader.Buffer(2) = undefined;
    var readers: Io.File.MultiReader = undefined;
    readers.init(gpa, io, buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer readers.deinit();
    while (true) {
        const left = end_ms - nowMs(io);
        if (left <= 0) return error.Timeout;
        readers.fill(64, .{ .duration = .{ .raw = .fromMilliseconds(left), .clock = .awake } }) catch |e| switch (e) {
            error.EndOfStream => break,
            error.Timeout, error.Canceled, error.ConcurrencyUnavailable => |other| return other,
        };
        try readers.checkAnyError();
        if (readers.reader(0).buffered().len > options.output_max or readers.reader(1).buffered().len > options.output_max) return error.StreamTooLong;
    }
    try readers.checkAnyError();

    const term = try waitUntil(&child, io, end_ms);
    const stdout = try readers.toOwnedSlice(0);
    errdefer gpa.free(stdout);
    const stderr = try readers.toOwnedSlice(1);
    return .{ .term = term, .stdout = stdout, .stderr = stderr };
}

fn nowMs(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

/// The child's exit, asked for without blocking until it has exited or `end_ms` has come. Its output
/// is closed by now, so it has usually exited already; the pauses start at a millisecond.
fn waitUntil(child: *std.process.Child, io: Io, end_ms: i64) error{ Timeout, WaitFailed, Canceled }!std.process.Child.Term {
    const pid = child.id.?;
    var pause_ms: i64 = 1;
    while (true) {
        const got = sys.waitNoHang(pid) catch |e| {
            child.id = null; // not ours to wait for any more
            return e;
        };
        if (got) |status| {
            child.id = null;
            return Io.Threaded.statusToTerm(status);
        }
        const left = end_ms - nowMs(io);
        if (left <= 0) return error.Timeout;
        try io.sleep(.fromMilliseconds(@min(pause_ms, left)), .awake);
        pause_ms = @min(pause_ms * 2, 50);
    }
}

/// Leave nothing behind: a child that is still there is killed (with its process group, so
/// descendants of a wrapper script do not outlive it) and reaped, and the pipes are closed.
fn end(child: *std.process.Child, io: Io) void {
    if (child.id) |pid| {
        // SIGKILL cannot be caught or ignored, so the wait that follows ends.
        // Either may find nothing there (the group or the child gone already): fine.
        sys.kill(-pid, .KILL) catch {};
        sys.kill(pid, .KILL) catch {};
        sys.reap(pid);
        child.id = null;
    }
    inline for (.{ "stdin", "stdout", "stderr" }) |name| {
        if (@field(child, name)) |f| {
            f.close(io);
            @field(child, name) = null;
        }
    }
}

const testing = std.testing;

fn sh(script: []const u8, timeout_ms: u32, output_max: usize) Error!Result {
    return run(testing.allocator, testing.io, .{ .argv = &.{ "/bin/sh", "-c", script }, .timeout_ms = timeout_ms, .output_max = output_max });
}

fn free(r: Result) void {
    testing.allocator.free(r.stdout);
    testing.allocator.free(r.stderr);
}

test "run: output, standard error and the exit code of a program that ends" {
    if (comptime is_windows) {
        const ok = try run(testing.allocator, testing.io, .{ .argv = &.{ "cmd.exe", "/c", "echo out& echo err 1>&2" }, .timeout_ms = 10_000, .output_max = 1024 });
        defer free(ok);
        try testing.expect(std.mem.indexOf(u8, ok.stdout, "out") != null);
        try testing.expect(std.mem.indexOf(u8, ok.stderr, "err") != null);
        try testing.expect(ok.term == .exited and ok.term.exited == 0);
        const failed = try run(testing.allocator, testing.io, .{ .argv = &.{ "cmd.exe", "/c", "exit /b 3" }, .timeout_ms = 10_000, .output_max = 1024 });
        defer free(failed);
        try testing.expect(failed.term == .exited and failed.term.exited == 3);
        return;
    }
    const ok = try sh("printf out; printf err >&2", 10_000, 1024);
    defer free(ok);
    try testing.expectEqualStrings("out", ok.stdout);
    try testing.expectEqualStrings("err", ok.stderr);
    try testing.expect(ok.term == .exited and ok.term.exited == 0);
    const failed = try sh("exit 3", 10_000, 1024);
    defer free(failed);
    try testing.expect(failed.term == .exited and failed.term.exited == 3);
}

/// `script` must not end within the deadline; the call must, soon after it.
fn expectCut(script: []const u8) !void {
    const start = nowMs(testing.io);
    try testing.expectError(error.Timeout, sh(script, 300, 1 << 20));
    const took = nowMs(testing.io) - start;
    // Not early (a timer may fire a few milliseconds short), and not long after.
    if (took < 250 or took >= 5_000) {
        std.debug.print("cut after {d} ms, for a deadline of 300 ms\n", .{took});
        return error.TestUnexpectedResult;
    }
}

test "run: a program that prints nothing and stays is cut at the deadline" {
    if (comptime is_windows) {
        const start = nowMs(testing.io);
        try testing.expectError(error.Timeout, run(testing.allocator, testing.io, .{ .argv = &.{ "cmd.exe", "/c", "ping -n 30 127.0.0.1 >nul" }, .timeout_ms = 400, .output_max = 1 << 20 }));
        const took = nowMs(testing.io) - start;
        try testing.expect(took >= 300 and took < 10_000);
        return;
    }
    try expectCut("exec sleep 30");
}

test "run: a program that closes its output and stays is cut at the deadline" {
    if (comptime is_windows) return error.SkipZigTest;
    try expectCut("exec >&- 2>&-; exec sleep 30");
}

test "run: a program that ignores SIGTERM is cut at the deadline" {
    if (comptime is_windows) return error.SkipZigTest;
    try expectCut("trap '' TERM; exec sleep 30");
}

test "run: a program that keeps printing a little is cut at the deadline, not at each silence" {
    if (comptime is_windows) return error.SkipZigTest;
    try expectCut("while :; do printf x; sleep 0.05; done");
}

test "run: a wrapper script's hung grandchild is killed with its process group at the deadline" {
    if (comptime is_windows) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const root = try tmp.dir.realPathFileAlloc(testing.io, ".", arena_state.allocator());
    const pid_path = try std.fs.path.join(arena_state.allocator(), &.{ root, "child.pid" });
    const script = try arena_state.allocator().print("sleep 30 & echo $! > '{s}'; wait", .{pid_path});
    try expectCut(script);
    const raw = try tmp.dir.readFileAlloc(testing.io, "child.pid", arena_state.allocator(), .limited(64));
    const gpid = try std.fmt.parseInt(std.c.pid_t, std.mem.trim(u8, raw, " \t\r\n"), 10);
    // Give the kernel a brief moment to clear the killed grandchild from the process table.
    var dead = false;
    for (0..50) |_| {
        if (sys.kill(gpid, @fromBackingInt(0)) == error.ProcessNotFound) {
            dead = true;
            break;
        }
        try testing.io.sleep(.fromMilliseconds(10), .awake);
    }
    try testing.expect(dead);
}

test "run: a program that prints more than the limit is stopped" {
    if (comptime is_windows) {
        try testing.expectError(error.StreamTooLong, run(testing.allocator, testing.io, .{ .argv = &.{ "powershell.exe", "-NoProfile", "-Command", "while($true){Write-Output ('x'*512)}" }, .timeout_ms = 10_000, .output_max = 4096 }));
        return;
    }
    try testing.expectError(error.StreamTooLong, sh("exec yes", 10_000, 4096));
    try testing.expectError(error.StreamTooLong, sh("exec yes >&2", 10_000, 4096));
}

fn runAndFree(gpa: Allocator) !void {
    const argv: []const []const u8 = if (comptime is_windows) &.{ "cmd.exe", "/c", "echo out" } else &.{ "/bin/sh", "-c", "printf out; printf err >&2" };
    const r = try run(gpa, testing.io, .{ .argv = argv, .timeout_ms = 10_000, .output_max = 1024 });
    gpa.free(r.stdout);
    gpa.free(r.stderr);
}

test "run: a failed allocation leaks nothing and leaves no child" {
    try testing.checkAllAllocationFailures(testing.allocator, runAndFree, .{});
}

test "run: a program that is not there is an error" {
    if (run(testing.allocator, testing.io, .{ .argv = &.{"/nonexistent/rweb-test-program"}, .timeout_ms = 1000, .output_max = 16 })) |r| {
        free(r);
        return error.TestUnexpectedResult;
    } else |_| {}
}
