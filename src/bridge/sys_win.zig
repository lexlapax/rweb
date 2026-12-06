//! Windows OS primitives for the bridge, imported at comptime by `sys.zig` when targeting Windows.
//! Every raw Win32 declaration carries explicit target guards and returns a Zig error set or plain
//! value.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const windows = std.os.windows;
const HANDLE = windows.HANDLE;
const DWORD = windows.DWORD;
const BOOL = windows.BOOL;
const LPCWSTR = windows.LPCWSTR;

comptime {
    if (builtin.os.tag != .windows) @compileError("sys_win.zig is compiled on Windows only");
    if (@sizeOf(usize) != 8) @compileError("sys_win.zig targets 64-bit Windows");
}

const CTRL_C_EVENT: DWORD = 0;
const CTRL_BREAK_EVENT: DWORD = 1;
const CTRL_CLOSE_EVENT: DWORD = 2;
const CTRL_LOGOFF_EVENT: DWORD = 5;
const CTRL_SHUTDOWN_EVENT: DWORD = 6;

const ComputerNameDnsHostname: DWORD = 1;
const VOLUME_NAME_DOS: DWORD = 0;

const ConsoleHandler = *const fn (ctrl_type: DWORD) callconv(.winapi) BOOL;

extern "kernel32" fn ExitProcess(uExitCode: u32) callconv(.winapi) noreturn;
extern "kernel32" fn SetConsoleCtrlHandler(HandlerRoutine: ?ConsoleHandler, Add: BOOL) callconv(.winapi) BOOL;
extern "kernel32" fn GetComputerNameExW(NameType: DWORD, lpBuffer: [*]u16, nSize: *DWORD) callconv(.winapi) BOOL;
extern "kernel32" fn FlushFileBuffers(hFile: HANDLE) callconv(.winapi) BOOL;
extern "kernel32" fn GetFinalPathNameByHandleW(hFile: HANDLE, lpszFilePath: [*]u16, cchFilePath: DWORD, dwFlags: DWORD) callconv(.winapi) DWORD;
extern "kernel32" fn CancelIoEx(hFile: HANDLE, lpOverlapped: ?*anyopaque) callconv(.winapi) BOOL;
extern "kernel32" fn CreateEventW(lpEventAttributes: ?*anyopaque, bManualReset: BOOL, bInitialState: BOOL, lpName: ?LPCWSTR) callconv(.winapi) ?HANDLE;
extern "kernel32" fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) callconv(.winapi) DWORD;
extern "kernel32" fn CloseHandle(hObject: HANDLE) callconv(.winapi) BOOL;
extern "advapi32" fn GetUserNameW(lpBuffer: [*]u16, pcbBuffer: *DWORD) callconv(.winapi) BOOL;

/// Abortively disconnect a Windows AFD socket (`AFD_ABORTIVE_DISCONNECT`), waking any pending
/// `IOCTL_AFD_RECEIVE` / `IOCTL_AFD_SEND` cleanly with `STATUS_LOCAL_DISCONNECT` rather than
/// `STATUS_CANCELLED` (which Zig's `Io.Threaded` treats as unreachable on AFD sockets).
pub fn abortSocket(handle: HANDLE) void {
    const info: windows.AFD.PARTIAL_DISCONNECT_INFO = .{
        .DisconnectMode = .{ .SEND = true, .RECEIVE = true, .ABORTIVE = true },
        .Timeout = -1,
    };
    _ = afdIoctl(handle, windows.IOCTL.AFD.PARTIAL_DISCONNECT, std.mem.asBytes(&info), &.{}) catch {};
}

pub fn home() ?[]const u8 {
    return std.mem.span(std.c.getenv("USERPROFILE") orelse return null);
}

pub fn currentAccountName(buf: []u8) ?[]const u8 {
    var wbuf: [257]u16 = undefined;
    var len: DWORD = @intCast(wbuf.len);
    if (GetUserNameW(&wbuf, &len) == .FALSE or len <= 1) return null;
    var tmp: [257 * 3]u8 = undefined;
    const n = std.unicode.utf16LeToUtf8(&tmp, wbuf[0 .. len - 1]) catch return null;
    if (n == 0 or n > buf.len) return null;
    @memcpy(buf[0..n], tmp[0..n]);
    return buf[0..n];
}

pub fn hostname(buf: []u8) ?[]const u8 {
    var wbuf: [256]u16 = undefined;
    var len: DWORD = @intCast(wbuf.len);
    if (GetComputerNameExW(ComputerNameDnsHostname, &wbuf, &len) == .FALSE or len == 0) return null;
    var tmp: [256 * 3]u8 = undefined;
    const n = std.unicode.utf16LeToUtf8(&tmp, wbuf[0..len]) catch return null;
    if (n == 0 or n > buf.len) return null;
    @memcpy(buf[0..n], tmp[0..n]);
    return buf[0..n];
}

pub fn exitNow(code: u8) noreturn {
    ExitProcess(code);
}

fn onConsoleCtrl(ctrl_type: DWORD) callconv(.winapi) BOOL {
    switch (ctrl_type) {
        CTRL_C_EVENT, CTRL_BREAK_EVENT => ExitProcess(130),
        CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT => ExitProcess(0),
        else => return .FALSE,
    }
}

pub fn installStopHandler() void {
    _ = SetConsoleCtrlHandler(onConsoleCtrl, .TRUE); // best effort
}

pub fn flushToDisk(handle: HANDLE) error{FlushFailed}!void {
    if (FlushFileBuffers(handle) == .FALSE) return error.FlushFailed;
}

/// Whether an open Windows file handle is still linked into its directory and not marked for
/// deletion (`NumberOfLinks > 0` and `DeletePending == FALSE`).
pub fn fileIsLinked(handle: HANDLE) error{StatFailed}!bool {
    var iosb: windows.IO_STATUS_BLOCK = undefined;
    var info: windows.FILE.STANDARD_INFORMATION = undefined;
    const status = windows.ntdll.NtQueryInformationFile(
        handle,
        &iosb,
        &info,
        @sizeOf(windows.FILE.STANDARD_INFORMATION),
        .Standard,
    );
    if (status != .SUCCESS) return error.StatFailed;
    return info.NumberOfLinks > 0 and info.DeletePending == .FALSE;
}

/// Strip the extended-length `\\?\` prefix that `GetFinalPathNameByHandleW` returns when the path
/// is a normal drive path (`\\?\C:\...` -> `C:\...`).
pub fn stripExtendedPrefix(path: []const u8) []const u8 {
    if (path.len >= 6 and std.mem.startsWith(u8, path, "\\\\?\\") and std.ascii.isAlphabetic(path[4]) and path[5] == ':') {
        return path[4..];
    }
    return path;
}

/// Resolve an open Windows file or directory handle to its canonical UTF-8 DOS path (without
/// `\\?\` when a normal drive path).
pub fn finalPathOf(handle: HANDLE, out: []u8) error{PathFailed}![]const u8 {
    var wbuf: [1024]u16 = undefined;
    const wn = GetFinalPathNameByHandleW(handle, &wbuf, @intCast(wbuf.len), VOLUME_NAME_DOS);
    if (wn == 0 or wn >= wbuf.len) return error.PathFailed;
    var tmp: [1024 * 3]u8 = undefined;
    const n = std.unicode.utf16LeToUtf8(&tmp, wbuf[0..wn]) catch return error.PathFailed;
    const stripped = stripExtendedPrefix(tmp[0..n]);
    if (stripped.len > out.len) return error.PathFailed;
    @memcpy(out[0..stripped.len], stripped);
    return out[0..stripped.len];
}

const FILE_LINK_INFORMATION_HEADER = extern struct {
    ReplaceIfExists: windows.BOOLEAN,
    RootDirectory: ?HANDLE,
    FileNameLength: windows.ULONG,
    FileName: [1]u16,
};

comptime {
    std.debug.assert(@offsetOf(FILE_LINK_INFORMATION_HEADER, "RootDirectory") == 8);
    std.debug.assert(@offsetOf(FILE_LINK_INFORMATION_HEADER, "FileNameLength") == 16);
    std.debug.assert(@offsetOf(FILE_LINK_INFORMATION_HEADER, "FileName") == 20);
    std.debug.assert(@sizeOf(FILE_LINK_INFORMATION_HEADER) == 24);
}

/// Give `old_dir`'s `old_name` the further name `new_name` in `new_dir` via handle-relative
/// `NtOpenFile` (`OPEN_REPARSE_POINT | NON_DIRECTORY_FILE`) + `NtSetInformationFile(.Link)`.
/// Never re-resolves parent directory paths and never replaces an existing name.
pub fn linkAt(
    old_dir: HANDLE,
    old_name: [*:0]const u8,
    new_dir: HANDLE,
    new_name: [*:0]const u8,
) error{ PathAlreadyExists, AccessDenied, NoSpaceLeft, DiskQuota, ReadOnlyFileSystem, LinkFailed }!void {
    const old_s = std.mem.span(old_name);
    const new_s = std.mem.span(new_name);
    if (old_s.len == 0 or new_s.len == 0) return error.LinkFailed;
    if (std.mem.indexOfAny(u8, old_s, "\\/") != null or std.mem.indexOfAny(u8, new_s, "\\/") != null)
        return error.LinkFailed;

    var old_w: [512]u16 = undefined;
    const old_n = std.unicode.utf8ToUtf16Le(&old_w, old_s) catch return error.LinkFailed;
    if (old_n == 0 or old_n > 255) return error.LinkFailed;
    var old_us: windows.UNICODE_STRING = .{
        .Length = @intCast(old_n * @sizeOf(u16)),
        .MaximumLength = @intCast(old_n * @sizeOf(u16)),
        .Buffer = &old_w,
    };
    const oa: windows.OBJECT.ATTRIBUTES = .{
        .RootDirectory = old_dir,
        .ObjectName = &old_us,
        .Attributes = .{ .CASE_INSENSITIVE = true },
    };
    var file_h: HANDLE = undefined;
    var iosb: windows.IO_STATUS_BLOCK = undefined;
    const open_status = windows.ntdll.NtOpenFile(
        &file_h,
        .{
            .STANDARD = .{ .SYNCHRONIZE = true },
            .SPECIFIC = .{ .FILE = .{ .WRITE_ATTRIBUTES = true } },
        },
        &oa,
        &iosb,
        .{ .READ = true, .WRITE = true, .DELETE = true },
        .{
            .IO = .SYNCHRONOUS_NONALERT,
            .NON_DIRECTORY_FILE = true,
            .OPEN_REPARSE_POINT = true,
        },
    );
    switch (open_status) {
        .SUCCESS => {},
        .ACCESS_DENIED => return error.AccessDenied,
        else => return error.LinkFailed,
    }
    defer _ = CloseHandle(file_h);

    var new_w: [512]u16 = undefined;
    const new_n = std.unicode.utf8ToUtf16Le(&new_w, new_s) catch return error.LinkFailed;
    if (new_n == 0 or new_n > 255) return error.LinkFailed;
    const header_len = @offsetOf(FILE_LINK_INFORMATION_HEADER, "FileName");
    const name_bytes = new_n * @sizeOf(u16);
    // NtSetInformationFile requires at least @sizeOf(FILE_LINK_INFORMATION_HEADER) (24 bytes on
    // 64-bit Windows); a 1-UTF-16-unit name is 22 bytes and would return INFO_LENGTH_MISMATCH.
    const info_len = @max(@sizeOf(FILE_LINK_INFORMATION_HEADER), header_len + name_bytes);
    var buf: [header_len + 512 * @sizeOf(u16)]u8 align(@alignOf(FILE_LINK_INFORMATION_HEADER)) = @splat(0);
    const info: *FILE_LINK_INFORMATION_HEADER = @ptrCast(&buf);
    info.ReplaceIfExists = .FALSE;
    info.RootDirectory = new_dir;
    info.FileNameLength = @intCast(name_bytes);
    @memcpy(buf[header_len .. header_len + name_bytes], std.mem.sliceAsBytes(new_w[0..new_n]));

    const link_status = windows.ntdll.NtSetInformationFile(
        file_h,
        &iosb,
        &buf,
        @intCast(info_len),
        .Link,
    );
    return switch (link_status) {
        .SUCCESS => {},
        .OBJECT_NAME_COLLISION => error.PathAlreadyExists,
        .ACCESS_DENIED => error.AccessDenied,
        .DISK_FULL => error.NoSpaceLeft,
        .QUOTA_EXCEEDED => error.DiskQuota,
        .MEDIA_WRITE_PROTECTED => error.ReadOnlyFileSystem,
        else => error.LinkFailed,
    };
}

const AFD_SHARE_EXCLUSIVE: windows.AFD.BIND_INFO.MODE = @fromBackingInt(@intCast(3));
const AF_INET: i32 = 2;
const AF_INET6: i32 = 23;
const SOCK_STREAM: i32 = 1;
const IPPROTO_TCP: i32 = 6;
const INFINITE: DWORD = 0xFFFF_FFFF;

const SockAddrIn = extern struct {
    family: u16,
    port: u16, // network byte order
    addr: [4]u8,
    zero: [8]u8 = @splat(0),
};

const SockAddrIn6 = extern struct {
    family: u16,
    port: u16, // network byte order
    flowinfo: u32 = 0,
    addr: [16]u8,
    scope_id: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(SockAddrIn) == 16);
    std.debug.assert(@sizeOf(SockAddrIn6) == 28);
}

fn afdIoctl(handle: HANDLE, code: windows.CTL_CODE, in_buf: []const u8, out_buf: []u8) error{SystemResources}!windows.NTSTATUS {
    const ev = CreateEventW(null, .TRUE, .FALSE, null) orelse return error.SystemResources;
    defer _ = CloseHandle(ev);
    var iosb: windows.IO_STATUS_BLOCK = undefined;
    var status = windows.ntdll.NtDeviceIoControlFile(
        handle,
        ev,
        null,
        null,
        &iosb,
        code,
        in_buf.ptr,
        @intCast(in_buf.len),
        if (out_buf.len > 0) out_buf.ptr else null,
        @intCast(out_buf.len),
    );
    if (status == .PENDING) {
        _ = WaitForSingleObject(ev, INFINITE);
        status = iosb.u.Status;
    }
    return status;
}

/// Bind a loopback TCP listener on `127.0.0.1` or `[::1]` using Zig's native AFD backend with
/// `AFD_SHARE_EXCLUSIVE` (`SO_EXCLUSIVEADDRUSE`), preventing any second process — even one passing
/// `SO_REUSEADDR` — from hijacking the port.
pub fn listenLoopback(_: Io, is_v6: bool, port: u16) (Io.net.IpAddress.ListenError || error{ AddressNotAvailable, ListenFailed })!Io.net.Server {
    var handle: HANDLE = undefined;
    var iosb: windows.IO_STATUS_BLOCK = undefined;
    const family: i32 = if (is_v6) AF_INET6 else AF_INET;
    var ea = windows.AFD.OPEN_PACKET.FULL_EA_INFORMATION{ .Value = .{
        .EndpointType = .{ .CONNECTIONLESS = false, .MESSAGEMODE = false, .RAW = false },
        .GroupID = 0,
        .AddressFamily = family,
        .SocketType = SOCK_STREAM,
        .Protocol = IPPROTO_TCP,
        .TransportDeviceNameLength = 0,
        .TransportDeviceName = undefined,
    } };
    const create_status = windows.ntdll.NtCreateFile(
        &handle,
        .{
            .STANDARD = .{ .RIGHTS = .{ .WRITE_DAC = true }, .SYNCHRONIZE = true },
            .GENERIC = .{ .WRITE = true, .READ = true },
        },
        &.{
            .ObjectName = @constCast(&windows.UNICODE_STRING.init(
                windows.AFD.DEVICE_NAME ++ .{ '\\', 'E', 'n', 'd', 'p', 'o', 'i', 'n', 't' },
            )),
        },
        &iosb,
        null,
        .{},
        .{ .READ = true, .WRITE = true },
        .OPEN_IF,
        .{ .IO = .ASYNCHRONOUS },
        &ea,
        @sizeOf(windows.AFD.OPEN_PACKET.FULL_EA_INFORMATION),
    );
    switch (create_status) {
        .SUCCESS => {},
        .PROTOCOL_NOT_SUPPORTED => return error.AddressFamilyUnsupported,
        else => return error.ListenFailed,
    }
    errdefer _ = CloseHandle(handle);

    var bound_port: u16 = 0;
    if (!is_v6) {
        const Storage = extern struct { info: windows.AFD.BIND_INFO, addr: SockAddrIn };
        var st: Storage = .{
            .info = .{ .Mode = AFD_SHARE_EXCLUSIVE },
            .addr = .{ .family = @intCast(AF_INET), .port = std.mem.nativeToBig(u16, port), .addr = .{ 127, 0, 0, 1 } },
        };
        const bind_status = try afdIoctl(handle, windows.IOCTL.AFD.BIND, std.mem.asBytes(&st), std.mem.asBytes(&st.addr));
        switch (bind_status) {
            .SUCCESS => {},
            .SHARING_VIOLATION, .ADDRESS_ALREADY_EXISTS => return error.AddressInUse,
            .ACCESS_DENIED => return if (port != 0) error.AddressInUse else error.AccessDenied,
            .INVALID_ADDRESS_COMPONENT => return error.AddressNotAvailable,
            .INSUFFICIENT_RESOURCES => return error.SystemResources,
            else => return error.ListenFailed,
        }
        bound_port = std.mem.bigToNative(u16, st.addr.port);
    } else {
        const Storage = extern struct { info: windows.AFD.BIND_INFO, addr: SockAddrIn6 };
        var st: Storage = .{
            .info = .{ .Mode = AFD_SHARE_EXCLUSIVE },
            .addr = .{
                .family = @intCast(AF_INET6),
                .port = std.mem.nativeToBig(u16, port),
                .addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
            },
        };
        const bind_status = try afdIoctl(handle, windows.IOCTL.AFD.BIND, std.mem.asBytes(&st), std.mem.asBytes(&st.addr));
        switch (bind_status) {
            .SUCCESS => {},
            .SHARING_VIOLATION, .ADDRESS_ALREADY_EXISTS => return error.AddressInUse,
            .ACCESS_DENIED => return if (port != 0) error.AddressInUse else error.AccessDenied,
            .INVALID_ADDRESS_COMPONENT, .NETWORK_UNREACHABLE => return error.AddressNotAvailable,
            .PROTOCOL_NOT_SUPPORTED => return error.AddressFamilyUnsupported,
            .INSUFFICIENT_RESOURCES => return error.SystemResources,
            else => return error.ListenFailed,
        }
        bound_port = std.mem.bigToNative(u16, st.addr.port);
    }
    if (bound_port == 0) return error.ListenFailed;

    const listen_info: windows.AFD.LISTEN_INFO = .{
        .UseSAN = .FALSE,
        .MaximumConnectionQueue = 128,
        .UseDelayedAcceptance = .FALSE,
    };
    const listen_status = try afdIoctl(handle, windows.IOCTL.AFD.START_LISTEN, std.mem.asBytes(&listen_info), &.{});
    switch (listen_status) {
        .SUCCESS => {},
        .INSUFFICIENT_RESOURCES => return error.SystemResources,
        else => return error.ListenFailed,
    }

    const bound_addr: Io.net.IpAddress = if (is_v6)
        .{ .ip6 = Io.net.Ip6Address.loopback(bound_port) }
    else
        .{ .ip4 = Io.net.Ip4Address.loopback(bound_port) };
    return .{ .socket = .{ .handle = handle, .address = bound_addr }, .options = .{ .mode = .stream, .protocol = .tcp } };
}
