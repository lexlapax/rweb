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
extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
extern "kernel32" fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *DWORD) callconv(.winapi) BOOL;
extern "kernel32" fn ReadFile(hFile: HANDLE, lpBuffer: [*]u8, nNumberOfBytesToRead: DWORD, lpNumberOfBytesRead: *DWORD, lpOverlapped: ?*anyopaque) callconv(.winapi) BOOL;
extern "kernel32" fn CloseHandle(hObject: HANDLE) callconv(.winapi) BOOL;

const StopState = struct {
    job: ?HANDLE,
    proc: ?HANDLE,
    done: std.atomic.Value(bool) = .init(false),
    timed_out: std.atomic.Value(bool) = .init(false),
    too_long: std.atomic.Value(bool) = .init(false),

    fn killAll(st: *StopState) void {
        if (st.job) |j| _ = TerminateJobObject(j, 1);
        if (st.proc) |h| _ = TerminateProcess(h, 1);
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

    // A Job Object ensures any grandchildren are killed together at the deadline, on output cap
    // overflow, or on cleanup.
    const job: ?HANDLE = blk: {
        const j = CreateJobObjectW(null, null) orelse break :blk null;
        var info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = .{};
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (SetInformationJobObject(j, JobObjectExtendedLimitInformation, &info, @sizeOf(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)) == .FALSE) {
            _ = CloseHandle(j);
            break :blk null;
        }
        break :blk j;
    };
    defer if (job) |j| {
        _ = TerminateJobObject(j, 1);
        _ = CloseHandle(j);
    };

    var child = try std.process.spawn(io, .{
        .argv = options.argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .create_no_window = true,
    });
    defer end(&child, io, job);

    if (job) |j| {
        if (child.id) |h| _ = AssignProcessToJobObject(j, h); // best effort if already in a nested job
    }

    var st: StopState = .{ .job = job, .proc = child.id };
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

    const term = waitUntil(&child, io, end_ms, &st);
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

fn waitUntil(child: *std.process.Child, io: Io, end_ms: i64, st: *StopState) error{ Timeout, WaitFailed, Canceled }!std.process.Child.Term {
    const h = child.id orelse return error.WaitFailed;
    var pause_ms: i64 = 1;
    while (true) {
        const w = WaitForSingleObject(h, 0);
        if (w == WAIT_OBJECT_0) {
            var code: DWORD = 0;
            const ok = GetExitCodeProcess(h, &code) != .FALSE;
            _ = CloseHandle(h);
            child.id = null;
            if (!ok) return error.WaitFailed;
            return .{ .exited = @truncate(code) };
        }
        if (w != WAIT_TIMEOUT) {
            _ = CloseHandle(h);
            child.id = null;
            return error.WaitFailed;
        }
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

fn end(child: *std.process.Child, io: Io, job: ?HANDLE) void {
    if (job) |j| _ = TerminateJobObject(j, 1);
    if (child.id) |h| {
        _ = TerminateProcess(h, 1);
        _ = WaitForSingleObject(h, 2000);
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
