//! Windows subprocess runner with one hard overall deadline and output cap, using a Windows Job
//! Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so the child and every descendant it spawned are
//! terminated on timeout, output overflow, or cleanup. Imported at comptime by `proc.zig` on Windows.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const windows = std.os.windows;
const HANDLE = windows.HANDLE;
const DWORD = windows.DWORD;
const BOOL = windows.BOOL;

comptime {
    if (builtin.os.tag != .windows) @compileError("proc_win.zig is compiled on Windows only");
    if (@sizeOf(usize) != 8) @compileError("proc_win.zig targets 64-bit Windows");
}

const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: DWORD = 0x0000_2000;
const JobObjectExtendedLimitInformation: DWORD = 9;
const WAIT_OBJECT_0: DWORD = 0;
const WAIT_TIMEOUT: DWORD = 0x0000_0102;

const JOBOBJECT_BASIC_LIMIT_INFORMATION = extern struct {
    PerProcessUserTimeLimit: i64 = 0,
    PerJobUserTimeLimit: i64 = 0,
    LimitFlags: DWORD = 0,
    MinimumWorkingSetSize: usize = 0,
    MaximumWorkingSetSize: usize = 0,
    ActiveProcessLimit: DWORD = 0,
    Affinity: usize = 0,
    PriorityClass: DWORD = 0,
    SchedulingClass: DWORD = 0,
};

const IO_COUNTERS = extern struct {
    ReadOperationCount: u64 = 0,
    WriteOperationCount: u64 = 0,
    OtherOperationCount: u64 = 0,
    ReadTransferCount: u64 = 0,
    WriteTransferCount: u64 = 0,
    OtherTransferCount: u64 = 0,
};

const JOBOBJECT_EXTENDED_LIMIT_INFORMATION = extern struct {
    BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION = .{},
    IoInfo: IO_COUNTERS = .{},
    ProcessMemoryLimit: usize = 0,
    JobMemoryLimit: usize = 0,
    PeakProcessMemoryUsed: usize = 0,
    PeakJobMemoryUsed: usize = 0,
};

comptime {
    std.debug.assert(@sizeOf(JOBOBJECT_BASIC_LIMIT_INFORMATION) == 64);
    std.debug.assert(@sizeOf(IO_COUNTERS) == 48);
    std.debug.assert(@sizeOf(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 144);
}

extern "kernel32" fn CreateJobObjectW(lpJobAttributes: ?*anyopaque, lpName: ?[*:0]const u16) callconv(.winapi) ?HANDLE;
extern "kernel32" fn SetInformationJobObject(hJob: HANDLE, JobObjectInformationClass: DWORD, lpJobObjectInformation: *const anyopaque, cbJobObjectInformationLength: DWORD) callconv(.winapi) BOOL;
extern "kernel32" fn AssignProcessToJobObject(hJob: HANDLE, hProcess: HANDLE) callconv(.winapi) BOOL;
extern "kernel32" fn TerminateJobObject(hJob: HANDLE, uExitCode: u32) callconv(.winapi) BOOL;
extern "kernel32" fn TerminateProcess(hProcess: HANDLE, uExitCode: u32) callconv(.winapi) BOOL;
extern "kernel32" fn ResumeThread(hThread: HANDLE) callconv(.winapi) DWORD;
extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
extern "kernel32" fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *DWORD) callconv(.winapi) BOOL;
extern "kernel32" fn ReadFile(hFile: HANDLE, lpBuffer: [*]u8, nNumberOfBytesToRead: DWORD, lpNumberOfBytesRead: *DWORD, lpOverlapped: ?*anyopaque) callconv(.winapi) BOOL;
extern "kernel32" fn CloseHandle(hObject: HANDLE) callconv(.winapi) BOOL;

const StopState = struct {
    job: HANDLE,
    proc: HANDLE,
    done: std.atomic.Value(bool) = .init(false),
    timed_out: std.atomic.Value(bool) = .init(false),
    too_long: std.atomic.Value(bool) = .init(false),

    fn killAll(st: *StopState) void {
        _ = TerminateJobObject(st.job, 1);
        _ = TerminateProcess(st.proc, 1);
    }
};

const PipeOut = struct {
    data: std.ArrayList(u8) = .empty,
    err: ?error{ OutOfMemory, StreamTooLong } = null,
};

fn drainPipe(gpa: Allocator, handle: HANDLE, max_bytes: usize, st: *StopState, out: *PipeOut) void {
    var chunk: [4096]u8 = undefined;
    while (true) {
        var got: DWORD = 0;
        if (ReadFile(handle, &chunk, @intCast(chunk.len), &got, null) == .FALSE or got == 0) return;
        if (out.data.items.len + got > max_bytes) {
            st.too_long.store(true, .release);
            out.err = error.StreamTooLong;
            st.killAll();
            return;
        }
        out.data.appendSlice(gpa, chunk[0..got]) catch {
            out.err = error.OutOfMemory;
            st.killAll();
            return;
        };
    }
}

fn watchdog(io: Io, end_ms: i64, st: *StopState) void {
    while (!st.done.load(.acquire)) {
        const left = end_ms - nowMs(io);
        if (left <= 0) {
            st.timed_out.store(true, .release);
            st.killAll();
            return;
        }
        io.sleep(.fromMilliseconds(@min(left, 25)), .awake) catch return;
    }
}

pub fn run(gpa: Allocator, io: Io, options: anytype, comptime Result: type, comptime Error: type) Error!Result {
    const end_ms = nowMs(io) + options.timeout_ms;

    // Require a Job Object so the child and every descendant are killed together on timeout,
    // output cap overflow, or cleanup; fail closed if the job cannot be created or configured.
    const job = CreateJobObjectW(null, null) orelse return error.SystemResources;
    defer {
        _ = TerminateJobObject(job, 1);
        _ = CloseHandle(job);
    }
    var info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = .{};
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, @sizeOf(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)) == .FALSE) {
        return error.SystemResources;
    }

    // Spawn suspended so the process joins the job before executing a single instruction (no
    // escaped grandchildren).
    var child = try std.process.spawn(io, .{
        .argv = options.argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .start_suspended = true,
        .create_no_window = true,
    });
    var thread_handle: ?HANDLE = child.thread_handle;
    defer end(&child, &thread_handle, io, job);

    const proc_handle = child.id orelse return error.SystemResources;
    if (AssignProcessToJobObject(job, proc_handle) == .FALSE) return error.SystemResources;
    if (ResumeThread(thread_handle.?) == 0xffff_ffff) return error.SystemResources;
    _ = CloseHandle(thread_handle.?);
    thread_handle = null;

    var st: StopState = .{ .job = job, .proc = proc_handle };
    var out_buf: PipeOut = .{};
    defer out_buf.data.deinit(gpa);
    var err_buf: PipeOut = .{};
    defer err_buf.data.deinit(gpa);

    var dog = try io.concurrent(watchdog, .{ io, end_ms, &st });
    var t_out = io.concurrent(drainPipe, .{ gpa, child.stdout.?.handle, options.output_max, &st, &out_buf }) catch |e| {
        st.done.store(true, .release);
        st.killAll();
        dog.cancel(io);
        return e;
    };
    var t_err = io.concurrent(drainPipe, .{ gpa, child.stderr.?.handle, options.output_max, &st, &err_buf }) catch |e| {
        st.done.store(true, .release);
        st.killAll();
        t_out.await(io);
        dog.cancel(io);
        return e;
    };

    t_out.await(io);
    t_err.await(io);

    // Wait while keeping `child.id` open until `dog` has joined; `end()` closes `child.id` once,
    // eliminating any handle-reuse race with `watchdog`'s `TerminateProcess`.
    const term = waitUntil(proc_handle, io, end_ms, &st);
    st.done.store(true, .release);
    dog.cancel(io);

    if (st.too_long.load(.acquire)) return error.StreamTooLong;
    if (out_buf.err) |e| return e;
    if (err_buf.err) |e| return e;
    if (st.timed_out.load(.acquire)) return error.Timeout;

    const final_term = try term;
    const stdout = try out_buf.data.toOwnedSlice(gpa);
    errdefer gpa.free(stdout);
    const stderr = try err_buf.data.toOwnedSlice(gpa);
    return .{ .term = final_term, .stdout = stdout, .stderr = stderr };
}

fn nowMs(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

fn waitUntil(h: HANDLE, io: Io, end_ms: i64, st: *StopState) error{ Timeout, WaitFailed, Canceled }!std.process.Child.Term {
    var pause_ms: i64 = 1;
    while (true) {
        const w = WaitForSingleObject(h, 0);
        if (w == WAIT_OBJECT_0) {
            var code: DWORD = 0;
            if (GetExitCodeProcess(h, &code) == .FALSE) return error.WaitFailed;
            return .{ .exited = @truncate(code) };
        }
        if (w != WAIT_TIMEOUT) return error.WaitFailed;
        if (st.timed_out.load(.acquire) or st.too_long.load(.acquire)) return error.Timeout;
        const left = end_ms - nowMs(io);
        if (left <= 0) {
            st.timed_out.store(true, .release);
            st.killAll();
            return error.Timeout;
        }
        try io.sleep(.fromMilliseconds(@min(pause_ms, left)), .awake);
        pause_ms = @min(pause_ms * 2, 25);
    }
}

fn end(child: *std.process.Child, thread_handle: *?HANDLE, io: Io, job: HANDLE) void {
    _ = TerminateJobObject(job, 1);
    if (thread_handle.*) |th| {
        _ = CloseHandle(th);
        thread_handle.* = null;
    }
    if (child.id) |h| {
        if (WaitForSingleObject(h, 0) == WAIT_TIMEOUT) {
            _ = TerminateProcess(h, 1);
            _ = WaitForSingleObject(h, 2000);
        }
        _ = CloseHandle(h);
        child.id = null;
    }
    inline for (.{ "stdin", "stdout", "stderr" }) |name| {
        if (@field(child, name)) |f| {
            f.close(io);
            @field(child, name) = null;
        }
    }
}
