//! Windows Named Pipe transport for the Rex client library (and fake server on Windows).
//!
//! Rex Server on Windows listens on `\\.\pipe\rex-<USER-SID>` and authenticates clients through
//! `ImpersonateNamedPipeClient`, which requires the client to open the pipe with
//! `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. Clients also verify the server process's
//! token SID matches the current user's SID before sending a byte, matching the Unix `SO_PEERCRED`
//! / `getpeereid` check.
//!
//! All pipe I/O uses `FILE_FLAG_OVERLAPPED` so reading and writing from concurrent tasks never
//! serialize, and `shutdown()` sets an atomic flag and calls `CancelIoEx` to wake blocked reads or
//! writes immediately.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;

/// Whether `path` names a local Windows named pipe (`\\.\pipe\<name>` with a single non-empty name
/// segment and no NUL or path traversal). Pure.
pub fn isValidPipePath(path: []const u8) bool {
    const prefix = "\\\\.\\pipe\\";
    if (path.len <= prefix.len) return false;
    if (!std.ascii.eqlIgnoreCase(path[0..prefix.len], prefix)) return false;
    const name = path[prefix.len..];
    if (name.len == 0 or name.len > 240) return false;
    for (name) |c| {
        if (c == 0 or c == '\\' or c == '/') return false;
    }
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    return true;
}

/// Normalize a Rex Windows pipe endpoint: `npipe:////./pipe/<name>` becomes `\\.\pipe\<name>`;
/// anything else is returned as a copy. Pure.
pub fn normalizePipePath(arena: Allocator, raw: []const u8) Allocator.Error![]const u8 {
    const scheme = "npipe://";
    if (raw.len > scheme.len and std.ascii.eqlIgnoreCase(raw[0..scheme.len], scheme)) {
        const rest = raw[scheme.len..];
        const out = try arena.alloc(u8, rest.len);
        for (rest, 0..) |c, i| out[i] = if (c == '/') '\\' else c;
        return out;
    }
    return arena.dupe(u8, raw);
}

// ---- Windows implementation ----

const win = if (builtin.os.tag == .windows) struct {
    const windows = std.os.windows;
    const HANDLE = windows.HANDLE;
    const DWORD = windows.DWORD;
    const BOOL = windows.BOOL;
    const LPCWSTR = windows.LPCWSTR;
    const LPVOID = windows.LPVOID;
    const INVALID_HANDLE_VALUE = windows.INVALID_HANDLE_VALUE;
    const SECURITY_ATTRIBUTES = windows.SECURITY_ATTRIBUTES;

    const GENERIC_READ: DWORD = 0x8000_0000;
    const GENERIC_WRITE: DWORD = 0x4000_0000;
    const READ_CONTROL: DWORD = 0x0002_0000;
    const OPEN_EXISTING: DWORD = 3;
    const FILE_FLAG_OVERLAPPED: DWORD = 0x4000_0000;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: DWORD = 0x0008_0000;
    const SECURITY_SQOS_PRESENT: DWORD = 0x0010_0000;
    const SECURITY_IDENTIFICATION: DWORD = 1 << 16;

    const FILE_TYPE_PIPE: DWORD = 3;
    const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
    const TOKEN_QUERY: DWORD = 0x0008;
    const TokenUser: DWORD = 1;
    const SE_KERNEL_OBJECT: DWORD = 6;
    const OWNER_SECURITY_INFORMATION: DWORD = 0x0000_0001;
    const WinBuiltinAdministratorsSid: DWORD = 26;

    const PIPE_ACCESS_DUPLEX: DWORD = 0x3;
    const PIPE_TYPE_BYTE: DWORD = 0x0;
    const PIPE_READMODE_BYTE: DWORD = 0x0;
    const PIPE_WAIT: DWORD = 0x0;
    const PIPE_REJECT_REMOTE_CLIENTS: DWORD = 0x8;
    const PIPE_UNLIMITED_INSTANCES: DWORD = 255;

    const SDDL_REVISION_1: DWORD = 1;
    const WAIT_OBJECT_0: DWORD = 0;
    const INFINITE: DWORD = 0xffff_ffff;

    const ERROR_FILE_NOT_FOUND: DWORD = 2;
    const ERROR_ACCESS_DENIED: DWORD = 5;
    const ERROR_BROKEN_PIPE: DWORD = 109;
    const ERROR_PIPE_BUSY: DWORD = 231;
    const ERROR_NO_DATA: DWORD = 232;
    const ERROR_PIPE_NOT_CONNECTED: DWORD = 233;
    const ERROR_PIPE_CONNECTED: DWORD = 535;
    const ERROR_OPERATION_ABORTED: DWORD = 995;
    const ERROR_IO_PENDING: DWORD = 997;

    const OVERLAPPED = extern struct {
        Internal: usize = 0,
        InternalHigh: usize = 0,
        Offset: DWORD = 0,
        OffsetHigh: DWORD = 0,
        hEvent: ?HANDLE = null,
    };

    const SID_AND_ATTRIBUTES = extern struct {
        Sid: *anyopaque,
        Attributes: DWORD,
    };

    const TOKEN_USER = extern struct {
        User: SID_AND_ATTRIBUTES,
    };

    comptime {
        if (@sizeOf(usize) != 8) @compileError("pipe_win.zig targets 64-bit Windows");
        std.debug.assert(@sizeOf(OVERLAPPED) == 32 and @offsetOf(OVERLAPPED, "hEvent") == 24);
        std.debug.assert(@sizeOf(TOKEN_USER) == 16 and @offsetOf(SID_AND_ATTRIBUTES, "Sid") == 0);
    }

    extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;

    extern "kernel32" fn CreateFileW(
        lpFileName: LPCWSTR,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: ?*SECURITY_ATTRIBUTES,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: ?HANDLE,
    ) callconv(.winapi) HANDLE;

    extern "kernel32" fn CreateNamedPipeW(
        lpName: LPCWSTR,
        dwOpenMode: DWORD,
        dwPipeMode: DWORD,
        nMaxInstances: DWORD,
        nOutBufferSize: DWORD,
        nInBufferSize: DWORD,
        nDefaultTimeOut: DWORD,
        lpSecurityAttributes: ?*SECURITY_ATTRIBUTES,
    ) callconv(.winapi) HANDLE;

    extern "kernel32" fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;
    extern "kernel32" fn WaitNamedPipeW(lpNamedPipeName: LPCWSTR, nTimeOut: DWORD) callconv(.winapi) BOOL;
    extern "kernel32" fn ReadFile(hFile: HANDLE, lpBuffer: [*]u8, nNumberOfBytesToRead: DWORD, lpNumberOfBytesRead: ?*DWORD, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;
    extern "kernel32" fn WriteFile(hFile: HANDLE, lpBuffer: [*]const u8, nNumberOfBytesToWrite: DWORD, lpNumberOfBytesWritten: ?*DWORD, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;
    extern "kernel32" fn GetOverlappedResult(hFile: HANDLE, lpOverlapped: *OVERLAPPED, lpNumberOfBytesTransferred: *DWORD, bWait: BOOL) callconv(.winapi) BOOL;
    extern "kernel32" fn CancelIoEx(hFile: HANDLE, lpOverlapped: ?*OVERLAPPED) callconv(.winapi) BOOL;
    extern "kernel32" fn CreateEventW(lpEventAttributes: ?*SECURITY_ATTRIBUTES, bManualReset: BOOL, bInitialState: BOOL, lpName: ?LPCWSTR) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn SetEvent(hEvent: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn WaitForMultipleObjects(nCount: DWORD, lpHandles: [*]const HANDLE, bWaitAll: BOOL, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
    extern "kernel32" fn CloseHandle(hObject: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn GetLastError() callconv(.winapi) DWORD;
    extern "kernel32" fn GetFileType(hFile: HANDLE) callconv(.winapi) DWORD;
    extern "kernel32" fn GetNamedPipeServerProcessId(Pipe: HANDLE, ServerProcessId: *DWORD) callconv(.winapi) BOOL;
    extern "kernel32" fn GetCurrentProcess() callconv(.winapi) HANDLE;
    extern "kernel32" fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn LocalFree(hMem: ?*anyopaque) callconv(.winapi) ?*anyopaque;

    const SRWLOCK = extern struct { ptr: ?*anyopaque = null };
    comptime {
        std.debug.assert(@sizeOf(SRWLOCK) == @sizeOf(usize));
    }
    extern "kernel32" fn AcquireSRWLockExclusive(lock: *SRWLOCK) callconv(.winapi) void;
    extern "kernel32" fn ReleaseSRWLockExclusive(lock: *SRWLOCK) callconv(.winapi) void;

    extern "advapi32" fn OpenProcessToken(ProcessHandle: HANDLE, DesiredAccess: DWORD, TokenHandle: *HANDLE) callconv(.winapi) BOOL;
    extern "advapi32" fn GetTokenInformation(TokenHandle: HANDLE, TokenInformationClass: DWORD, TokenInformation: ?*anyopaque, TokenInformationLength: DWORD, ReturnLength: *DWORD) callconv(.winapi) BOOL;
    extern "advapi32" fn GetSecurityInfo(
        handle: HANDLE,
        ObjectType: DWORD,
        SecurityInfo: DWORD,
        ppsidOwner: ?*?*anyopaque,
        ppsidGroup: ?*?*anyopaque,
        ppDacl: ?*?*anyopaque,
        ppSacl: ?*?*anyopaque,
        ppSecurityDescriptor: ?*?*anyopaque,
    ) callconv(.winapi) DWORD;
    extern "advapi32" fn CreateWellKnownSid(WellKnownSidType: DWORD, DomainSid: ?*anyopaque, pSid: [*]u8, cbSid: *DWORD) callconv(.winapi) BOOL;
    extern "advapi32" fn EqualSid(pSid1: *anyopaque, pSid2: *anyopaque) callconv(.winapi) BOOL;
    extern "advapi32" fn ConvertSidToStringSidA(Sid: *anyopaque, StringSid: *?[*:0]u8) callconv(.winapi) BOOL;
    extern "advapi32" fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: LPCWSTR,
        StringSDRevision: DWORD,
        SecurityDescriptor: *?*anyopaque,
        SecurityDescriptorSize: ?*DWORD,
    ) callconv(.winapi) BOOL;

    fn toUtf16Z(path: []const u8, buf: []u16) error{NameTooLong}!LPCWSTR {
        const n = std.unicode.utf8ToUtf16Le(buf[0 .. buf.len - 1], path) catch return error.NameTooLong;
        buf[n] = 0;
        return @ptrCast(buf[0..n :0].ptr);
    }

    fn processUserSid(proc: HANDLE, buf: []align(@alignOf(TOKEN_USER)) u8) ?*anyopaque {
        var tok: HANDLE = undefined;
        if (OpenProcessToken(proc, TOKEN_QUERY, &tok) == .FALSE) return null;
        defer _ = CloseHandle(tok); // cleanup
        var need: DWORD = 0;
        if (GetTokenInformation(tok, TokenUser, buf.ptr, @intCast(buf.len), &need) == .FALSE) return null;
        const tu: *const TOKEN_USER = @ptrCast(buf.ptr);
        return tu.User.Sid;
    }

    /// Verify BOTH the kernel pipe object's owner SID (prevents PID-reuse spoofing where another
    /// local account creates the pipe, hands off the handle and exits before the PID is reused)
    /// AND the live pipe server process's user SID. Fails closed if either check cannot be read.
    fn verifyPeerSid(h: HANDLE) bool {
        if (GetFileType(h) != FILE_TYPE_PIPE) return false;
        var my_buf: [256]u8 align(@alignOf(TOKEN_USER)) = undefined;
        const my_sid = processUserSid(GetCurrentProcess(), &my_buf) orelse return false;

        // 1. Kernel pipe object owner SID via the connected handle.
        var owner_sid: ?*anyopaque = null;
        var sd: ?*anyopaque = null;
        if (GetSecurityInfo(h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner_sid, null, null, null, &sd) != 0)
            return false;
        defer _ = LocalFree(sd);
        const pipe_owner = owner_sid orelse return false;
        var owner_ok = EqualSid(pipe_owner, my_sid) != .FALSE;
        if (!owner_ok) {
            // An elevated admin user creates kernel objects owned by BUILTIN\Administrators.
            var adm_buf: [68]u8 align(4) = undefined;
            var adm_len: DWORD = @intCast(adm_buf.len);
            if (CreateWellKnownSid(WinBuiltinAdministratorsSid, null, &adm_buf, &adm_len) != .FALSE) {
                owner_ok = EqualSid(pipe_owner, @ptrCast(&adm_buf)) != .FALSE;
            }
        }
        if (!owner_ok) return false;

        // 2. Pipe server process user SID.
        var server_pid: DWORD = 0;
        if (GetNamedPipeServerProcessId(h, &server_pid) == .FALSE or server_pid == 0) return false;
        const proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, .FALSE, server_pid) orelse return false;
        defer _ = CloseHandle(proc); // cleanup
        var peer_buf: [256]u8 align(@alignOf(TOKEN_USER)) = undefined;
        const peer_sid = processUserSid(proc, &peer_buf) orelse return false;
        return EqualSid(peer_sid, my_sid) != .FALSE;
    }
} else struct {};

pub const ConnectError = error{
    BadPipePath,
    NameTooLong,
    FileNotFound,
    AccessDenied,
    ConnectionRefused,
    WrongPeer,
    OutOfMemory,
};

pub const IoError = error{
    Canceled,
    BrokenPipe,
    Unexpected,
};

const PipeState = if (builtin.os.tag == .windows) struct {
    gpa: Allocator,
    lock: win.SRWLOCK = .{},
    handle: ?std.os.windows.HANDLE,
    in_flight: u32 = 0,
    shut: bool = false,
    closed: bool = false,

    fn closeHandleLocked(s: *PipeState) void {
        if (s.handle) |h| {
            s.handle = null;
            // Close without DisconnectNamedPipe so the peer drains any buffered bytes before
            // observing ERROR_BROKEN_PIPE (DisconnectNamedPipe discards unread kernel buffer data).
            _ = win.CloseHandle(h);
        }
    }

    fn beginOp(s: *PipeState) error{Canceled}!std.os.windows.HANDLE {
        win.AcquireSRWLockExclusive(&s.lock);
        defer win.ReleaseSRWLockExclusive(&s.lock);
        if (s.shut or s.closed or s.handle == null) return error.Canceled;
        s.in_flight += 1;
        return s.handle.?;
    }

    fn endOp(s: *PipeState) void {
        var destroy_now = false;
        {
            win.AcquireSRWLockExclusive(&s.lock);
            defer win.ReleaseSRWLockExclusive(&s.lock);
            std.debug.assert(s.in_flight > 0);
            s.in_flight -= 1;
            if (s.in_flight == 0) {
                if (s.shut or s.closed) s.closeHandleLocked();
                if (s.closed) destroy_now = true;
            }
        }
        if (destroy_now) s.gpa.destroy(s);
    }

    fn isShut(s: *PipeState) bool {
        win.AcquireSRWLockExclusive(&s.lock);
        defer win.ReleaseSRWLockExclusive(&s.lock);
        return s.shut;
    }
} else struct {};

/// A connected Windows Named Pipe handle with cancelable overlapped I/O.
pub const Pipe = struct {
    state: if (builtin.os.tag == .windows) *PipeState else void,

    /// Cancel any in-flight overlapped I/O and close the OS handle as soon as no operation holds it,
    /// matching POSIX `shutdown(SHUT_RDWR)` so the peer immediately observes EOF.
    pub fn shutdown(p: Pipe) void {
        if (comptime builtin.os.tag != .windows) return;
        const s = p.state;
        win.AcquireSRWLockExclusive(&s.lock);
        defer win.ReleaseSRWLockExclusive(&s.lock);
        s.shut = true;
        if (s.handle) |h| {
            if (s.in_flight == 0) {
                s.closeHandleLocked();
            } else {
                _ = win.CancelIoEx(h, null); // best-effort wake; last endOp closes the handle
            }
        }
    }

    pub fn close(p: Pipe) void {
        if (comptime builtin.os.tag != .windows) return;
        const s = p.state;
        var destroy_now = false;
        {
            win.AcquireSRWLockExclusive(&s.lock);
            defer win.ReleaseSRWLockExclusive(&s.lock);
            s.shut = true;
            s.closed = true;
            if (s.in_flight == 0) {
                s.closeHandleLocked();
                destroy_now = true;
            } else if (s.handle) |h| {
                _ = win.CancelIoEx(h, null); // best-effort wake; last endOp closes handle & frees state
            }
        }
        if (destroy_now) s.gpa.destroy(s);
    }

    pub fn readSome(p: Pipe, dst: []u8) IoError!usize {
        if (comptime builtin.os.tag != .windows) return error.Unexpected;
        if (dst.len == 0) return 0;
        const h = try p.state.beginOp();
        defer p.state.endOp();
        const ev = win.CreateEventW(null, .TRUE, .FALSE, null) orelse return error.Unexpected;
        defer _ = win.CloseHandle(ev);
        var ov: win.OVERLAPPED = .{ .hEvent = ev };
        const want: win.DWORD = @intCast(@min(dst.len, std.math.maxInt(win.DWORD)));
        var got: win.DWORD = 0;
        if (win.ReadFile(h, dst.ptr, want, &got, &ov) == .FALSE) {
            const err = win.GetLastError();
            if (err == win.ERROR_BROKEN_PIPE or err == win.ERROR_PIPE_NOT_CONNECTED or err == win.ERROR_NO_DATA) return 0;
            if (err == win.ERROR_OPERATION_ABORTED) return error.Canceled;
            if (err != win.ERROR_IO_PENDING) return error.Unexpected;
            if (p.state.isShut()) _ = win.CancelIoEx(h, &ov);
            if (win.GetOverlappedResult(h, &ov, &got, .TRUE) == .FALSE) {
                const err2 = win.GetLastError();
                if (err2 == win.ERROR_BROKEN_PIPE or err2 == win.ERROR_PIPE_NOT_CONNECTED or err2 == win.ERROR_NO_DATA) return 0;
                if (err2 == win.ERROR_OPERATION_ABORTED) return error.Canceled;
                return error.Unexpected;
            }
        }
        return @intCast(got);
    }

    pub fn writeSome(p: Pipe, src: []const u8) IoError!usize {
        if (comptime builtin.os.tag != .windows) return error.Unexpected;
        if (src.len == 0) return 0;
        const h = try p.state.beginOp();
        defer p.state.endOp();
        const ev = win.CreateEventW(null, .TRUE, .FALSE, null) orelse return error.Unexpected;
        defer _ = win.CloseHandle(ev);
        var ov: win.OVERLAPPED = .{ .hEvent = ev };
        const want: win.DWORD = @intCast(@min(src.len, std.math.maxInt(win.DWORD)));
        var put: win.DWORD = 0;
        if (win.WriteFile(h, src.ptr, want, &put, &ov) == .FALSE) {
            const err = win.GetLastError();
            if (err == win.ERROR_BROKEN_PIPE or err == win.ERROR_PIPE_NOT_CONNECTED or err == win.ERROR_NO_DATA) return error.BrokenPipe;
            if (err == win.ERROR_OPERATION_ABORTED) return error.Canceled;
            if (err != win.ERROR_IO_PENDING) return error.Unexpected;
            if (p.state.isShut()) _ = win.CancelIoEx(h, &ov);
            if (win.GetOverlappedResult(h, &ov, &put, .TRUE) == .FALSE) {
                const err2 = win.GetLastError();
                if (err2 == win.ERROR_BROKEN_PIPE or err2 == win.ERROR_PIPE_NOT_CONNECTED or err2 == win.ERROR_NO_DATA) return error.BrokenPipe;
                if (err2 == win.ERROR_OPERATION_ABORTED) return error.Canceled;
                return error.Unexpected;
            }
        }
        return @intCast(put);
    }

    pub fn reader(p: Pipe, buffer: []u8) Reader {
        return Reader.init(p, buffer);
    }

    pub fn writer(p: Pipe, buffer: []u8) Writer {
        return Writer.init(p, buffer);
    }

    pub const Reader = struct {
        interface: Io.Reader,
        pipe: Pipe,
        err: ?IoError = null,

        pub fn init(pipe: Pipe, buffer: []u8) Reader {
            return .{
                .interface = .{
                    .vtable = &.{
                        .stream = streamImpl,
                        .readVec = readVec,
                    },
                    .buffer = buffer,
                    .seek = 0,
                    .end = 0,
                },
                .pipe = pipe,
            };
        }

        fn streamImpl(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            const dest = limit.slice(try io_w.writableSliceGreedy(1));
            var data: [1][]u8 = .{dest};
            const n = try readVec(io_r, &data);
            io_w.advance(n);
            return n;
        }

        fn readVec(io_r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
            const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r));
            var iovecs_buffer: [4][]u8 = undefined;
            const dest_n, const data_size = try io_r.writableVector(&iovecs_buffer, data);
            const dest = iovecs_buffer[0..dest_n];
            std.debug.assert(dest[0].len > 0);
            const n = r.pipe.readSome(dest[0]) catch |e| {
                r.err = e;
                return error.ReadFailed;
            };
            if (n == 0) return error.EndOfStream;
            if (n > data_size) {
                r.interface.end += n - data_size;
                return data_size;
            }
            return n;
        }
    };

    pub const Writer = struct {
        interface: Io.Writer,
        pipe: Pipe,
        err: ?IoError = null,

        pub fn init(pipe: Pipe, buffer: []u8) Writer {
            return .{
                .interface = .{
                    .vtable = &.{
                        .drain = drain,
                    },
                    .buffer = buffer,
                },
                .pipe = pipe,
            };
        }

        fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const w: *Writer = @alignCast(@fieldParentPtr("interface", io_w));
            const buffered = io_w.buffered();
            if (buffered.len > 0) {
                const n = w.pipe.writeSome(buffered) catch |e| {
                    w.err = e;
                    return error.WriteFailed;
                };
                return io_w.consume(n);
            }
            for (data[0 .. data.len - 1]) |slice| {
                if (slice.len == 0) continue;
                const n = w.pipe.writeSome(slice) catch |e| {
                    w.err = e;
                    return error.WriteFailed;
                };
                return io_w.consume(n);
            }
            const last = data[data.len - 1];
            if (last.len == 0 or splat == 0) return 0;
            const n = w.pipe.writeSome(last) catch |e| {
                w.err = e;
                return error.WriteFailed;
            };
            return io_w.consume(n);
        }
    };
};

/// Abortively disconnect a Windows AFD socket so pending receives wake cleanly with
/// `STATUS_LOCAL_DISCONNECT` (not `STATUS_CANCELLED`, which `Io.Threaded` treats as unreachable).
pub fn abortAfdSocket(handle: if (builtin.os.tag == .windows) std.os.windows.HANDLE else *anyopaque) void {
    if (comptime builtin.os.tag != .windows) return;
    const windows = std.os.windows;
    const ev = win.CreateEventW(null, .TRUE, .FALSE, null) orelse return;
    defer _ = win.CloseHandle(ev);
    const info: windows.AFD.PARTIAL_DISCONNECT_INFO = .{
        .DisconnectMode = .{ .SEND = true, .RECEIVE = true, .ABORTIVE = true },
        .Timeout = -1,
    };
    var iosb: windows.IO_STATUS_BLOCK = undefined;
    const status = windows.ntdll.NtDeviceIoControlFile(
        handle,
        ev,
        null,
        null,
        &iosb,
        windows.IOCTL.AFD.PARTIAL_DISCONNECT,
        &info,
        @sizeOf(windows.AFD.PARTIAL_DISCONNECT_INFO),
        null,
        0,
    );
    if (status == .PENDING) _ = win.WaitForSingleObject(ev, win.INFINITE);
}

/// Connect to a local Windows Named Pipe (`\\.\pipe\...`), passing `SECURITY_IDENTIFICATION` so
/// Rex can verify our SID, and verify the server process's SID matches ours before returning.
pub fn connect(gpa: Allocator, raw_path: []const u8) ConnectError!Pipe {
    if (comptime builtin.os.tag != .windows) return error.BadPipePath;
    var path_buf: [512]u8 = undefined;
    var path = raw_path;
    const scheme = "npipe://";
    if (raw_path.len > scheme.len and std.ascii.eqlIgnoreCase(raw_path[0..scheme.len], scheme)) {
        const rest = raw_path[scheme.len..];
        if (rest.len > path_buf.len) return error.NameTooLong;
        for (rest, 0..) |c, i| path_buf[i] = if (c == '/') '\\' else c;
        path = path_buf[0..rest.len];
    }
    if (!isValidPipePath(path)) return error.BadPipePath;
    var wbuf: [512]u16 = undefined;
    const wpath = try win.toUtf16Z(path, &wbuf);

    const flags = win.FILE_FLAG_OVERLAPPED | win.SECURITY_SQOS_PRESENT | win.SECURITY_IDENTIFICATION;
    var h: std.os.windows.HANDLE = win.INVALID_HANDLE_VALUE;
    var tries: u32 = 0;
    while (tries < 25) : (tries += 1) {
        h = win.CreateFileW(wpath, win.GENERIC_READ | win.GENERIC_WRITE | win.READ_CONTROL, 0, null, win.OPEN_EXISTING, flags, null);
        if (h != win.INVALID_HANDLE_VALUE) break;
        const err = win.GetLastError();
        if (err == win.ERROR_PIPE_BUSY) {
            _ = win.WaitNamedPipeW(wpath, 100);
            continue;
        }
        return switch (err) {
            win.ERROR_FILE_NOT_FOUND => error.FileNotFound,
            win.ERROR_ACCESS_DENIED => error.AccessDenied,
            else => error.ConnectionRefused,
        };
    }
    if (h == win.INVALID_HANDLE_VALUE) return error.ConnectionRefused;
    errdefer _ = win.CloseHandle(h);

    if (!win.verifyPeerSid(h)) return error.WrongPeer;

    const state = try gpa.create(PipeState);
    state.* = .{ .gpa = gpa, .handle = h };
    return .{ .state = state };
}

/// The current user's SID string (e.g. `S-1-5-21-...`), or null outside Windows / on failure.
pub fn currentUserSidString(arena: Allocator) Allocator.Error!?[]const u8 {
    if (comptime builtin.os.tag != .windows) return null;
    var buf: [256]u8 align(@alignOf(win.TOKEN_USER)) = undefined;
    const sid = win.processUserSid(win.GetCurrentProcess(), &buf) orelse return null;
    var ptr: ?[*:0]u8 = null;
    if (win.ConvertSidToStringSidA(sid, &ptr) == .FALSE) return null;
    const s = ptr orelse return null;
    defer _ = win.LocalFree(@ptrCast(s));
    return try arena.dupe(u8, std.mem.span(s));
}

/// Rex Server's default named pipe path for the current user (`\\.\pipe\rex-<SID>`).
pub fn defaultRexPipe(arena: Allocator) Allocator.Error!?[]const u8 {
    const sid = (try currentUserSidString(arena)) orelse return null;
    return try arena.print("\\\\.\\pipe\\rex-{s}", .{sid});
}

/// A local Windows Named Pipe server (used by `rex.fake.Fake` on Windows), restricted to the
/// current user via an owner-only DACL and rejecting remote clients.
pub const PipeServer = struct {
    gpa: Allocator,
    path: []u8,
    stop_event: if (builtin.os.tag == .windows) std.os.windows.HANDLE else void,
    pending: if (builtin.os.tag == .windows) ?std.os.windows.HANDLE else void,

    fn createInstance(gpa: Allocator, path: []const u8, first: bool) !std.os.windows.HANDLE {
        var wbuf: [512]u16 = undefined;
        const wpath = try win.toUtf16Z(path, &wbuf);

        // Explicit current-user protected DACL: SDDL "D:P(A;;GA;;;<SID>)" rather than "OW"
        // (OWNER RIGHTS), ensuring only the current user SID has access.
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const sid = (try currentUserSidString(arena_state.allocator())) orelse return error.Unexpected;
        const sddl = try arena_state.allocator().print("D:P(A;;GA;;;{s})", .{sid});
        var sddl_buf: [256]u16 = undefined;
        const sddl_w = try win.toUtf16Z(sddl, &sddl_buf);
        var sd: ?*anyopaque = null;
        if (win.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w, win.SDDL_REVISION_1, &sd, null) == .FALSE)
            return error.Unexpected;
        defer _ = win.LocalFree(sd);
        var sa: win.SECURITY_ATTRIBUTES = .{
            .nLength = @sizeOf(win.SECURITY_ATTRIBUTES),
            .lpSecurityDescriptor = sd,
            .bInheritHandle = .FALSE,
        };

        var open_mode: win.DWORD = win.PIPE_ACCESS_DUPLEX | win.FILE_FLAG_OVERLAPPED;
        if (first) open_mode |= win.FILE_FLAG_FIRST_PIPE_INSTANCE;
        const pipe_mode: win.DWORD = win.PIPE_TYPE_BYTE | win.PIPE_READMODE_BYTE | win.PIPE_WAIT | win.PIPE_REJECT_REMOTE_CLIENTS;
        const h = win.CreateNamedPipeW(wpath, open_mode, pipe_mode, win.PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &sa);
        if (h == win.INVALID_HANDLE_VALUE) return error.ListenFailed;
        return h;
    }

    pub fn init(gpa: Allocator, path: []const u8) !PipeServer {
        if (comptime builtin.os.tag != .windows) return error.Unsupported;
        if (!isValidPipePath(path)) return error.BadPipePath;
        const ev = win.CreateEventW(null, .TRUE, .FALSE, null) orelse return error.Unexpected;
        errdefer _ = win.CloseHandle(ev);
        const dup = try gpa.dupe(u8, path);
        errdefer gpa.free(dup);
        // Create the first listening instance synchronously so a client connecting right after
        // `init` returns never races with the accept task starting.
        const first = try createInstance(gpa, dup, true);
        return .{ .gpa = gpa, .path = dup, .stop_event = ev, .pending = first };
    }

    pub fn stop(s: *PipeServer) void {
        if (comptime builtin.os.tag != .windows) return;
        _ = win.SetEvent(s.stop_event);
    }

    pub fn deinit(s: *PipeServer) void {
        if (comptime builtin.os.tag != .windows) return;
        s.stop();
        if (s.pending) |h| {
            _ = win.CloseHandle(h);
            s.pending = null;
        }
        _ = win.CloseHandle(s.stop_event);
        s.gpa.free(s.path);
    }

    /// Wait for a client on the listening pipe instance (or `stop()`), and immediately create the
    /// next listening instance so back-to-back clients never hit `ERROR_FILE_NOT_FOUND`. Returns
    /// `error.Canceled` when stopped.
    pub fn accept(s: *PipeServer) !Pipe {
        if (comptime builtin.os.tag != .windows) return error.Unsupported;
        while (true) {
            const h = s.pending orelse try createInstance(s.gpa, s.path, false);
            s.pending = null;
            var keep = false;
            defer if (!keep) {
                _ = win.CloseHandle(h);
            };

            const ev = win.CreateEventW(null, .TRUE, .FALSE, null) orelse return error.Unexpected;
            defer _ = win.CloseHandle(ev);
            var ov: win.OVERLAPPED = .{ .hEvent = ev };
            var client_aborted = false;
            if (win.ConnectNamedPipe(h, &ov) == .FALSE) {
                const err = win.GetLastError();
                if (err == win.ERROR_PIPE_CONNECTED) {
                    // Client already connected between CreateNamedPipeW and ConnectNamedPipe.
                } else if (err == win.ERROR_NO_DATA or err == win.ERROR_BROKEN_PIPE or err == win.ERROR_PIPE_NOT_CONNECTED) {
                    // Client connected and closed immediately (e.g., OOM after CreateFileW).
                    client_aborted = true;
                } else if (err == win.ERROR_IO_PENDING) {
                    const handles = [_]std.os.windows.HANDLE{ ev, s.stop_event };
                    const which = win.WaitForMultipleObjects(2, &handles, .FALSE, win.INFINITE);
                    if (which != win.WAIT_OBJECT_0) {
                        _ = win.CancelIoEx(h, &ov);
                        var dummy: win.DWORD = 0;
                        _ = win.GetOverlappedResult(h, &ov, &dummy, .TRUE);
                        return error.Canceled;
                    }
                    var dummy: win.DWORD = 0;
                    if (win.GetOverlappedResult(h, &ov, &dummy, .FALSE) == .FALSE) {
                        const err2 = win.GetLastError();
                        if (err2 == win.ERROR_NO_DATA or err2 == win.ERROR_BROKEN_PIPE or err2 == win.ERROR_PIPE_NOT_CONNECTED) {
                            client_aborted = true;
                        } else {
                            return error.Unexpected;
                        }
                    }
                } else {
                    return error.Unexpected;
                }
            }
            if (client_aborted) {
                // Keep a listening instance open before closing `h` so rapid reconnects never see
                // ERROR_FILE_NOT_FOUND between instances.
                s.pending = createInstance(s.gpa, s.path, false) catch null;
                continue;
            }

            // Pre-create the next listening instance so concurrent dials stay busy rather than missing.
            s.pending = createInstance(s.gpa, s.path, false) catch null;

            const state = try s.gpa.create(PipeState);
            state.* = .{ .gpa = s.gpa, .handle = h };
            keep = true;
            return .{ .state = state };
        }
    }
};

// ---- tests ----

const testing = std.testing;

test "pipe_win: pipe path validation and npipe URL normalization" {
    try testing.expect(isValidPipePath("\\\\.\\pipe\\rex-S-1-5-21-1001"));
    try testing.expect(isValidPipePath("\\\\.\\PIPE\\rweb-test"));
    try testing.expect(!isValidPipePath(""));
    try testing.expect(!isValidPipePath("\\\\.\\pipe\\"));
    try testing.expect(!isValidPipePath("\\\\.\\pipe\\.."));
    try testing.expect(!isValidPipePath("\\\\.\\pipe\\a\\b"));
    try testing.expect(!isValidPipePath("\\\\.\\pipe\\a/b"));
    try testing.expect(!isValidPipePath("\\\\server\\pipe\\rex"));
    try testing.expect(!isValidPipePath("C:\\tmp\\rex.sock"));

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("\\\\.\\pipe\\rex-S-1-5-21-1001", try normalizePipePath(a, "npipe:////./pipe/rex-S-1-5-21-1001"));
    try testing.expectEqualStrings("\\\\.\\pipe\\rex-S-1-5-21-1001", try normalizePipePath(a, "\\\\.\\pipe\\rex-S-1-5-21-1001"));
    try testing.expectEqualStrings("/run/user/1000/rex/server.sock", try normalizePipePath(a, "/run/user/1000/rex/server.sock"));
}

test "pipe_win: overlapped full-duplex named pipe and peer SID check (Windows)" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var rnd: [6]u8 = undefined;
    io.random(&rnd);
    var pbuf: [64]u8 = undefined;
    const path = try std.fmt.bufPrint(&pbuf, "\\\\.\\pipe\\rweb-test-pipe-{x}", .{rnd});
    var srv = try PipeServer.init(gpa, path);
    defer srv.deinit();

    var accept_fut = try io.concurrent(struct {
        fn run(s: *PipeServer) !Pipe {
            return s.accept();
        }
    }.run, .{&srv});

    var client = try connect(gpa, path);
    defer client.close();
    var server_pipe = try accept_fut.await(io);
    defer server_pipe.close();

    // Full-duplex round trip through Io.Reader / Io.Writer.
    var wbuf: [64]u8 = undefined;
    var rbuf: [64]u8 = undefined;
    var cw = client.writer(&wbuf);
    var sr = server_pipe.reader(&rbuf);
    try cw.interface.writeAll("hello pipe\n");
    try cw.interface.flush();
    const line = try sr.interface.takeDelimiterInclusive('\n');
    try testing.expectEqualStrings("hello pipe\n", line);

    // shutdown() cancels a blocked read immediately.
    var crbuf: [64]u8 = undefined;
    var cr = client.reader(&crbuf);
    var killer = try io.concurrent(struct {
        fn run(i: Io, p: Pipe) void {
            i.sleep(.fromMilliseconds(40), .awake) catch {};
            p.shutdown();
        }
    }.run, .{ io, client });
    defer killer.cancel(io);
    try testing.expectError(error.ReadFailed, cr.interface.takeByte());
    try testing.expectEqual(@as(?IoError, error.Canceled), cr.err);

    // Current user SID discovery produces a valid pipe path.
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const def = (try defaultRexPipe(arena.allocator())).?;
    try testing.expect(isValidPipePath(def));
}
