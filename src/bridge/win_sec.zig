//! Windows path/name helpers (cross-platform, pure) and NTFS security verification (compiled on
//! Windows via comptime dispatch from `xfer.zig` and `layout.zig`).
//!
//! Security model on Windows mirrors the Unix walk:
//! - Local fixed drives only (`GetDriveTypeW == DRIVE_FIXED`; rejects network/removable drives).
//! - Component-by-component walk from `X:\` opening every segment with `FILE_FLAG_OPEN_REPARSE_POINT`
//!   so symlinks, junctions and mount points cannot redirect a private file, upload dir or program.
//! - Owner SID and DACL verified on the open handle via `GetSecurityInfo` (zero TOCTOU):
//!   - Ancestors & programs: owner must be current user, `SYSTEM`, `BUILTIN\Administrators`, or
//!     `NT SERVICE\TrustedInstaller`; no other SID may hold any write/modify/ACL-change right.
//!   - Private files & folders: owner must be current user; no SID other than current user,
//!     `SYSTEM`, or `BUILTIN\Administrators` may hold read/write/modify/ACL-change rights.
//! - New private files and directories are created with a protected (`D:P(...)`) SDDL security
//!   descriptor granting Full Control only to the current user, `SYSTEM`, and `Administrators`,
//!   blocking inherited ACEs from parent directories.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;

/// Whether `path` is a Windows absolute drive path (`C:\...` or `C:/...`). Pure.
pub fn isWindowsAbsPath(path: []const u8) bool {
    return path.len >= 3 and std.ascii.isAlphabetic(path[0]) and path[1] == ':' and (path[2] == '\\' or path[2] == '/');
}

/// Whether `name` (bare, with extension, or with an NTFS ADS `:stream` suffix, e.g. `CON`,
/// `nul.txt`, `COM1`, `CON:stream`, `CONIN$`, `COM¹`) is a Windows reserved device name. Pure.
pub fn isReservedDeviceName(name: []const u8) bool {
    const raw_stem = if (std.mem.indexOfAny(u8, name, ".:")) |sep| name[0..sep] else name;
    const stem = std.mem.trimEnd(u8, raw_stem, " .");
    if (stem.len < 3 or stem.len > 7) return false;
    var upper: [7]u8 = undefined;
    for (stem, 0..) |c, i| upper[i] = std.ascii.toUpper(c);
    const u = upper[0..stem.len];
    if (std.mem.eql(u8, u, "CON") or std.mem.eql(u8, u, "PRN") or std.mem.eql(u8, u, "AUX") or std.mem.eql(u8, u, "NUL") or std.mem.eql(u8, u, "CONIN$") or std.mem.eql(u8, u, "CONOUT$"))
        return true;
    if (u.len >= 4 and (std.mem.eql(u8, u[0..3], "COM") or std.mem.eql(u8, u[0..3], "LPT"))) {
        if (u.len == 4 and u[3] >= '1' and u[3] <= '9') return true;
        // Windows also resolves UTF-8 superscript digits ¹ (U+00B9), ² (U+00B2), ³ (U+00B3)
        // on COM/LPT device names.
        if (stem.len == 5 and stem[3] == 0xc2 and (stem[4] == 0xb9 or stem[4] == 0xb2 or stem[4] == 0xb3)) return true;
    }
    return false;
}

/// Whether `s[i..]` begins one of PowerShell's Unicode single-quote delimiters
/// (U+2018..U+201B, UTF-8 `E2 80 98..9B`). PowerShell treats all four identically to `'`.
fn isPsUnicodeSingleQuote(s: []const u8, i: usize) bool {
    return i + 2 < s.len and s[i] == 0xe2 and s[i + 1] == 0x80 and s[i + 2] >= 0x98 and s[i + 2] <= 0x9b;
}

/// Quote `s` as a single-quoted PowerShell literal (`'...'`, doubling internal `'` and Unicode
/// single quotes U+2018..U+201B). Immune to `$()`, backtick, `%VAR%` and operator expansion. Pure.
pub fn powershellQuote(gpa: Allocator, s: []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.append(gpa, '\'');
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '\'') {
            try out.appendSlice(gpa, "''");
            i += 1;
        } else if (isPsUnicodeSingleQuote(s, i)) {
            try out.appendSlice(gpa, s[i .. i + 3]);
            try out.appendSlice(gpa, s[i .. i + 3]);
            i += 3;
        } else {
            try out.append(gpa, s[i]);
            i += 1;
        }
    }
    try out.append(gpa, '\'');
    return out.toOwnedSlice(gpa);
}

/// Write `s` as a single-quoted PowerShell literal to `w`. Pure.
pub fn powershellQuoteInto(w: *Io.Writer, s: []const u8) Io.Writer.Error!void {
    try w.writeByte('\'');
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '\'') {
            try w.writeAll("''");
            i += 1;
        } else if (isPsUnicodeSingleQuote(s, i)) {
            try w.writeAll(s[i .. i + 3]);
            try w.writeAll(s[i .. i + 3]);
            i += 3;
        } else {
            try w.writeByte(s[i]);
            i += 1;
        }
    }
    try w.writeByte('\'');
}

// ---- Windows NTFS implementation (comptime-compiled on Windows only) ----

const impl = if (builtin.os.tag == .windows) struct {
    const windows = std.os.windows;
    const sys_win = @import("sys_win.zig");
    const pipe_win = @import("rex").pipe_win;
    const HANDLE = windows.HANDLE;
    const DWORD = windows.DWORD;
    const WORD = u16;
    const BOOL = windows.BOOL;
    const LPCWSTR = windows.LPCWSTR;
    const INVALID_HANDLE_VALUE = windows.INVALID_HANDLE_VALUE;
    const SECURITY_ATTRIBUTES = windows.SECURITY_ATTRIBUTES;

    const GENERIC_READ: DWORD = 0x8000_0000;
    const GENERIC_WRITE: DWORD = 0x4000_0000;
    const GENERIC_EXECUTE: DWORD = 0x2000_0000;
    const GENERIC_ALL: DWORD = 0x1000_0000;
    const READ_CONTROL: DWORD = 0x0002_0000;
    const DELETE_RIGHT: DWORD = 0x0001_0000;
    const WRITE_DAC: DWORD = 0x0004_0000;
    const WRITE_OWNER: DWORD = 0x0008_0000;

    const FILE_READ_DATA: DWORD = 0x0001;
    const FILE_WRITE_DATA: DWORD = 0x0002;
    const FILE_APPEND_DATA: DWORD = 0x0004;
    const FILE_READ_EA: DWORD = 0x0008;
    const FILE_WRITE_EA: DWORD = 0x0010;
    const FILE_EXECUTE: DWORD = 0x0020;
    const FILE_DELETE_CHILD: DWORD = 0x0040;
    const FILE_READ_ATTRIBUTES: DWORD = 0x0080;
    const FILE_WRITE_ATTRIBUTES: DWORD = 0x0100;

    /// Any access mask bit that lets a trustee alter a file, folder, or its ACL.
    const write_or_acl_mask: DWORD =
        FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
        FILE_DELETE_CHILD | DELETE_RIGHT | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

    /// Any access mask bit that lets a trustee read, list, traverse, probe metadata or alter a
    /// private file or folder.
    const any_data_or_acl_mask: DWORD =
        write_or_acl_mask | FILE_READ_DATA | FILE_READ_EA | FILE_EXECUTE | FILE_READ_ATTRIBUTES | GENERIC_READ | GENERIC_EXECUTE;

    const FILE_SHARE_READ: DWORD = 0x1;
    const FILE_SHARE_WRITE: DWORD = 0x2;
    const FILE_SHARE_DELETE: DWORD = 0x4;
    const OPEN_EXISTING: DWORD = 3;
    const CREATE_NEW: DWORD = 1;
    const FILE_ATTRIBUTE_DIRECTORY: DWORD = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: DWORD = 0x0000_0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: DWORD = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: DWORD = 0x0200_0000;
    const FILE_TYPE_DISK: DWORD = 1;

    const DRIVE_FIXED: DWORD = 3;
    const DRIVE_REMOTE: DWORD = 4;
    const FILE_PERSISTENT_ACLS: DWORD = 0x0000_0008;

    const SE_FILE_OBJECT: DWORD = 1;
    const OWNER_SECURITY_INFORMATION: DWORD = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: DWORD = 0x0000_0004;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 0x1;
    const INHERIT_ONLY_ACE: u8 = 0x8;
    const SDDL_REVISION_1: DWORD = 1;
    const TOKEN_QUERY: DWORD = 0x0008;
    const TokenUser: DWORD = 1;
    const WinLocalSystemSid: DWORD = 22;
    const WinBuiltinAdministratorsSid: DWORD = 26;

    const ERROR_FILE_NOT_FOUND: DWORD = 2;
    const ERROR_PATH_NOT_FOUND: DWORD = 3;
    const ERROR_ACCESS_DENIED: DWORD = 5;
    const ERROR_FILE_EXISTS: DWORD = 80;
    const ERROR_ALREADY_EXISTS: DWORD = 183;

    const FILETIME = extern struct { dwLowDateTime: DWORD, dwHighDateTime: DWORD };

    const BY_HANDLE_FILE_INFORMATION = extern struct {
        dwFileAttributes: DWORD,
        ftCreationTime: FILETIME,
        ftLastAccessTime: FILETIME,
        ftLastWriteTime: FILETIME,
        dwVolumeSerialNumber: DWORD,
        nFileSizeHigh: DWORD,
        nFileSizeLow: DWORD,
        nNumberOfLinks: DWORD,
        nFileIndexHigh: DWORD,
        nFileIndexLow: DWORD,
    };

    const ACL = extern struct {
        AclRevision: u8,
        Sbz1: u8,
        AclSize: WORD,
        AceCount: WORD,
        Sbz2: WORD,
    };

    const ACE_HEADER = extern struct {
        AceType: u8,
        AceFlags: u8,
        AceSize: WORD,
    };

    const ACCESS_ALLOWED_ACE = extern struct {
        Header: ACE_HEADER,
        Mask: DWORD,
        SidStart: DWORD,
    };

    const SID_AND_ATTRIBUTES = extern struct {
        Sid: *anyopaque,
        Attributes: DWORD,
    };

    const TOKEN_USER = extern struct {
        User: SID_AND_ATTRIBUTES,
    };

    comptime {
        if (@sizeOf(usize) != 8) @compileError("win_sec.zig targets 64-bit Windows");
        std.debug.assert(@sizeOf(ACL) == 8);
        std.debug.assert(@sizeOf(ACE_HEADER) == 4);
        std.debug.assert(@offsetOf(ACCESS_ALLOWED_ACE, "SidStart") == 8);
        std.debug.assert(@sizeOf(BY_HANDLE_FILE_INFORMATION) == 52);
    }

    extern "kernel32" fn CreateFileW(
        lpFileName: LPCWSTR,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: ?*SECURITY_ATTRIBUTES,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: ?HANDLE,
    ) callconv(.winapi) HANDLE;

    extern "kernel32" fn CreateDirectoryW(lpPathName: LPCWSTR, lpSecurityAttributes: ?*SECURITY_ATTRIBUTES) callconv(.winapi) BOOL;
    extern "kernel32" fn ReadFile(hFile: HANDLE, lpBuffer: [*]u8, nNumberOfBytesToRead: DWORD, lpNumberOfBytesRead: ?*DWORD, lpOverlapped: ?*anyopaque) callconv(.winapi) BOOL;
    extern "kernel32" fn WriteFile(hFile: HANDLE, lpBuffer: [*]const u8, nNumberOfBytesToWrite: DWORD, lpNumberOfBytesWritten: ?*DWORD, lpOverlapped: ?*anyopaque) callconv(.winapi) BOOL;
    extern "kernel32" fn FlushFileBuffers(hFile: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn DeleteFileW(lpFileName: LPCWSTR) callconv(.winapi) BOOL;
    extern "kernel32" fn GetFileInformationByHandle(hFile: HANDLE, lpFileInformation: *BY_HANDLE_FILE_INFORMATION) callconv(.winapi) BOOL;
    extern "kernel32" fn GetFileType(hFile: HANDLE) callconv(.winapi) DWORD;
    extern "kernel32" fn GetDriveTypeW(lpRootPathName: LPCWSTR) callconv(.winapi) DWORD;
    extern "kernel32" fn GetVolumeInformationW(
        lpRootPathName: LPCWSTR,
        lpVolumeNameBuffer: ?[*]u16,
        nVolumeNameSize: DWORD,
        lpVolumeSerialNumber: ?*DWORD,
        lpMaximumComponentLength: ?*DWORD,
        lpFileSystemFlags: ?*DWORD,
        lpFileSystemNameBuffer: ?[*]u16,
        nFileSystemNameSize: DWORD,
    ) callconv(.winapi) BOOL;
    extern "kernel32" fn GetCurrentProcess() callconv(.winapi) HANDLE;
    extern "kernel32" fn CloseHandle(hObject: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn LocalFree(hMem: ?*anyopaque) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn GetLastError() callconv(.winapi) DWORD;

    extern "advapi32" fn OpenProcessToken(ProcessHandle: HANDLE, DesiredAccess: DWORD, TokenHandle: *HANDLE) callconv(.winapi) BOOL;
    extern "advapi32" fn GetTokenInformation(TokenHandle: HANDLE, TokenInformationClass: DWORD, TokenInformation: ?*anyopaque, TokenInformationLength: DWORD, ReturnLength: *DWORD) callconv(.winapi) BOOL;
    extern "advapi32" fn GetSecurityInfo(
        handle: HANDLE,
        ObjectType: DWORD,
        SecurityInfo: DWORD,
        ppsidOwner: ?*?*anyopaque,
        ppsidGroup: ?*?*anyopaque,
        ppDacl: ?*?*ACL,
        ppSacl: ?*?*ACL,
        ppSecurityDescriptor: ?*?*anyopaque,
    ) callconv(.winapi) DWORD;
    extern "advapi32" fn CreateWellKnownSid(WellKnownSidType: DWORD, DomainSid: ?*anyopaque, pSid: [*]u8, cbSid: *DWORD) callconv(.winapi) BOOL;
    extern "advapi32" fn CopySid(nDestinationSidLength: DWORD, pDestinationSid: [*]u8, pSourceSid: *anyopaque) callconv(.winapi) BOOL;
    extern "advapi32" fn EqualSid(pSid1: *anyopaque, pSid2: *anyopaque) callconv(.winapi) BOOL;
    extern "advapi32" fn IsValidSid(pSid: *anyopaque) callconv(.winapi) BOOL;
    extern "advapi32" fn GetLengthSid(pSid: *anyopaque) callconv(.winapi) DWORD;
    extern "advapi32" fn ConvertStringSidToSidA(StringSid: [*:0]const u8, Sid: *?*anyopaque) callconv(.winapi) BOOL;
    extern "advapi32" fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: LPCWSTR,
        StringSDRevision: DWORD,
        SecurityDescriptor: *?*anyopaque,
        SecurityDescriptorSize: ?*DWORD,
    ) callconv(.winapi) BOOL;

    const TrustedSids = struct {
        user_buf: [68]u8 align(4) = undefined,
        system_buf: [68]u8 align(4) = undefined,
        admins_buf: [68]u8 align(4) = undefined,
        trusted_installer: ?*anyopaque = null,

        fn init() error{AclUnreadable}!TrustedSids {
            var s: TrustedSids = .{};
            var tok: HANDLE = undefined;
            if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) == .FALSE) return error.AclUnreadable;
            defer _ = CloseHandle(tok);
            var tok_buf: [256]u8 align(@alignOf(TOKEN_USER)) = undefined;
            var need: DWORD = 0;
            if (GetTokenInformation(tok, TokenUser, &tok_buf, @intCast(tok_buf.len), &need) == .FALSE) return error.AclUnreadable;
            const tu: *const TOKEN_USER = @ptrCast(&tok_buf);
            if (CopySid(@intCast(s.user_buf.len), &s.user_buf, tu.User.Sid) == .FALSE) return error.AclUnreadable;

            var sys_len: DWORD = @intCast(s.system_buf.len);
            if (CreateWellKnownSid(WinLocalSystemSid, null, &s.system_buf, &sys_len) == .FALSE) return error.AclUnreadable;
            var adm_len: DWORD = @intCast(s.admins_buf.len);
            if (CreateWellKnownSid(WinBuiltinAdministratorsSid, null, &s.admins_buf, &adm_len) == .FALSE) return error.AclUnreadable;
            _ = ConvertStringSidToSidA("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &s.trusted_installer);
            return s;
        }

        fn deinit(s: *TrustedSids) void {
            if (s.trusted_installer) |ti| _ = LocalFree(ti);
            s.trusted_installer = null;
        }

        fn isUser(s: *const TrustedSids, sid: *anyopaque) bool {
            return EqualSid(sid, @ptrCast(@constCast(&s.user_buf))) != .FALSE;
        }

        fn isAdminOrSystem(s: *const TrustedSids, sid: *anyopaque) bool {
            if (EqualSid(sid, @ptrCast(@constCast(&s.system_buf))) != .FALSE) return true;
            if (EqualSid(sid, @ptrCast(@constCast(&s.admins_buf))) != .FALSE) return true;
            return false;
        }

        fn isSystemOrInstaller(s: *const TrustedSids, sid: *anyopaque) bool {
            if (s.isAdminOrSystem(sid)) return true;
            if (s.trusted_installer) |ti| if (EqualSid(sid, ti) != .FALSE) return true;
            return false;
        }
    };

    const CheckRole = enum { drive_root, ancestor, program, private_folder, private_file };

    /// Rights that let a non-privileged user delete, rename or alter an existing child or ACL on a
    /// drive root (`C:\`). Standard Windows grants `Authenticated Users:(AD)` (`FILE_APPEND_DATA`,
    /// create subfolder) on `C:\` without `DELETE_CHILD`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER` or
    /// `FILE_WRITE_DATA`; like POSIX sticky `/tmp`, it cannot replace existing folders (`C:\Users`,
    /// `C:\Program Files`), and every child opened underneath is itself ownership-checked.
    const drive_root_write_mask: DWORD = write_or_acl_mask & ~FILE_APPEND_DATA;

    fn toUtf16Z(path: []const u8, buf: []u16) error{BadPath}!LPCWSTR {
        const n = std.unicode.utf8ToUtf16Le(buf[0 .. buf.len - 1], path) catch return error.BadPath;
        buf[n] = 0;
        return @ptrCast(buf[0..n :0].ptr);
    }

    fn makePrivateSd(arena: Allocator, is_dir: bool) !?*anyopaque {
        const sid = (try pipe_win.currentUserSidString(arena)) orelse return error.AclUnreadable;
        // Protected DACL (current user, SYSTEM, Administrators only) plus a Medium mandatory
        // no-read-up / no-write-up / no-execute-up label so Low-integrity / AppContainer
        // processes running under the same user account cannot read or alter secrets or uploads.
        const sddl = if (is_dir)
            try arena.print("D:P(A;OICI;FA;;;{s})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)S:(ML;OICI;NWNRNX;;;ME)", .{sid})
        else
            try arena.print("D:P(A;;FA;;;{s})(A;;FA;;;SY)(A;;FA;;;BA)S:(ML;;NWNRNX;;;ME)", .{sid});
        var wbuf: [512]u16 = undefined;
        const wsddl = try toUtf16Z(sddl, &wbuf);
        var sd: ?*anyopaque = null;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(wsddl, SDDL_REVISION_1, &sd, null) == .FALSE)
            return error.AclUnreadable;
        return sd;
    }

    fn checkDrive(drive_letter: u8) error{ NetworkFilesystem, UnknownFilesystem, MountIgnoresOwnership }!void {
        const root = [_]u16{ std.ascii.toUpper(drive_letter), ':', '\\', 0 };
        const dt = GetDriveTypeW(@ptrCast(&root));
        if (dt == DRIVE_REMOTE) return error.NetworkFilesystem;
        if (dt != DRIVE_FIXED) return error.UnknownFilesystem;
        var fs_flags: DWORD = 0;
        if (GetVolumeInformationW(@ptrCast(&root), null, 0, null, null, &fs_flags, null, 0) == .FALSE)
            return error.UnknownFilesystem;
        if (fs_flags & FILE_PERSISTENT_ACLS == 0) return error.MountIgnoresOwnership;
    }

    fn checkHandleSecurity(h: HANDLE, role: CheckRole, sids: *const TrustedSids) !void {
        var owner: ?*anyopaque = null;
        var dacl: ?*ACL = null;
        var sd: ?*anyopaque = null;
        if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, null, &dacl, null, &sd) != 0)
            return error.AclUnreadable;
        defer _ = LocalFree(sd);

        const owner_sid = owner orelse return error.AclUnreadable;
        switch (role) {
            .drive_root, .ancestor, .program => {
                if (!sids.isUser(owner_sid) and !sids.isSystemOrInstaller(owner_sid))
                    return if (role == .program) error.NotOwned else error.FolderNotOurs;
            },
            .private_folder, .private_file => {
                // Allow current user, or Administrators when running elevated as an admin.
                if (!sids.isUser(owner_sid) and !sids.isAdminOrSystem(owner_sid)) return error.NotOwned;
            },
        }

        // NULL DACL grants Everyone Full Control: always refuse.
        const acl = dacl orelse return error.TooOpen;
        const base: [*]const u8 = @ptrCast(acl);
        const acl_size: usize = acl.AclSize;
        if (acl_size < @sizeOf(ACL)) return error.AclUnreadable;
        const mask_check: DWORD = switch (role) {
            .drive_root => drive_root_write_mask,
            .ancestor, .program => write_or_acl_mask,
            .private_folder, .private_file => any_data_or_acl_mask,
        };

        var off: usize = @sizeOf(ACL);
        var idx: u16 = 0;
        while (idx < acl.AceCount) : (idx += 1) {
            if (off % 4 != 0 or off + @sizeOf(ACE_HEADER) > acl_size) return error.AclUnreadable;
            const hdr: *const ACE_HEADER = @ptrCast(@alignCast(base + off));
            if (hdr.AceSize < @sizeOf(ACE_HEADER) or off + hdr.AceSize > acl_size) return error.AclUnreadable;
            defer off += hdr.AceSize;

            // Inherit-only ACEs apply only to newly created children: ignore on shared ancestors and
            // programs, but enforce on private folders/files so an inherited ACE cannot expose newly
            // created upload part files or secrets.
            const is_private = role == .private_folder or role == .private_file;
            if (!is_private and (hdr.AceFlags & INHERIT_ONLY_ACE != 0)) continue;

            switch (hdr.AceType) {
                ACCESS_ALLOWED_ACE_TYPE => {
                    if (hdr.AceSize < @sizeOf(ACCESS_ALLOWED_ACE)) return error.AclUnreadable;
                    const ace: *const ACCESS_ALLOWED_ACE = @ptrCast(@alignCast(base + off));
                    const trustee: *anyopaque = @ptrCast(@constCast(&ace.SidStart));
                    if (IsValidSid(trustee) == .FALSE) return error.AclUnreadable;
                    const sid_len: usize = @intCast(GetLengthSid(trustee));
                    if (@offsetOf(ACCESS_ALLOWED_ACE, "SidStart") + sid_len > hdr.AceSize) return error.AclUnreadable;
                    if (ace.Mask & mask_check == 0) continue;
                    const allowed = switch (role) {
                        .drive_root, .ancestor, .program => sids.isUser(trustee) or sids.isSystemOrInstaller(trustee),
                        .private_folder, .private_file => sids.isUser(trustee) or sids.isAdminOrSystem(trustee),
                    };
                    if (!allowed) {
                        return switch (role) {
                            .drive_root, .ancestor, .program => error.AclGivesOthersWrite,
                            .private_folder, .private_file => error.AclGivesOthersAccess,
                        };
                    }
                },
                ACCESS_DENIED_ACE_TYPE => continue,
                // Fail closed on any unfamiliar ACE type (object, callback, compound, etc.).
                else => return error.AclUnreadable,
            }
        }
    }

    fn mapOpenError(err: DWORD) SecError {
        return switch (err) {
            ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND => error.FileNotFound,
            ERROR_ACCESS_DENIED => error.AccessDenied,
            else => error.StatFailed,
        };
    }

    fn openDirNoReparse(path: []const u8, create: bool, arena: Allocator) !HANDLE {
        var wbuf: [1024]u16 = undefined;
        const wpath = try toUtf16Z(path, &wbuf);
        const share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        const flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        var h = CreateFileW(wpath, READ_CONTROL | FILE_READ_DATA, share, null, OPEN_EXISTING, flags, null);
        if (h == INVALID_HANDLE_VALUE and create and (GetLastError() == ERROR_FILE_NOT_FOUND or GetLastError() == ERROR_PATH_NOT_FOUND)) {
            const sd = try makePrivateSd(arena, true);
            defer _ = LocalFree(sd);
            var sa: SECURITY_ATTRIBUTES = .{
                .nLength = @sizeOf(SECURITY_ATTRIBUTES),
                .lpSecurityDescriptor = sd,
                .bInheritHandle = .FALSE,
            };
            if (CreateDirectoryW(wpath, &sa) == .FALSE) {
                const ce = GetLastError();
                if (ce != ERROR_ALREADY_EXISTS) return mapOpenError(ce);
            }
            h = CreateFileW(wpath, READ_CONTROL | FILE_READ_DATA, share, null, OPEN_EXISTING, flags, null);
        }
        if (h == INVALID_HANDLE_VALUE) return mapOpenError(GetLastError());
        errdefer _ = CloseHandle(h);

        var info: BY_HANDLE_FILE_INFORMATION = undefined;
        if (GetFileInformationByHandle(h, &info) == .FALSE) return error.StatFailed;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0) return error.SymLink;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0) return error.NotADirectory;
        return h;
    }

    /// Normalize a Windows absolute path (`C:\a\b`), validate it has no `..`/`.`/empty segments,
    /// check its drive is fixed, and walk+verify every ancestor folder strictly above the final
    /// component (creating missing intermediate folders with a private DACL when `create` is true).
    fn walkAncestors(arena: Allocator, raw_path: []const u8, create: bool, sids: *const TrustedSids, problem: anytype) !struct { normalized: []const u8, parent: []const u8, base: []const u8 } {
        const trimmed = std.mem.trimEnd(u8, raw_path, "\\/");
        if (!isWindowsAbsPath(trimmed)) return error.BadPath;
        try checkDrive(trimmed[0]);

        // Normalize slashes and collect components.
        var norm: std.ArrayList(u8) = .empty;
        try norm.append(arena, std.ascii.toUpper(trimmed[0]));
        try norm.appendSlice(arena, ":\\");

        var parts: std.ArrayList([]const u8) = .empty;
        var it = std.mem.tokenizeAny(u8, trimmed[3..], "\\/");
        while (it.next()) |seg| {
            if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return error.BadPath;
            if (seg[seg.len - 1] == ' ' or seg[seg.len - 1] == '.') return error.BadPath;
            for (seg) |c| {
                if (c < 0x20 or c == 0x7f or std.mem.indexOfScalar(u8, ":<>\"|?*", c) != null) return error.BadPath;
            }
            if (isReservedDeviceName(seg)) return error.BadPath;
            try parts.append(arena, seg);
        }
        if (parts.items.len == 0) return error.BadPath;

        // Check drive root (`X:\`) and ensure it is not a `subst` virtual drive pointing elsewhere.
        const drive_root = try arena.dupe(u8, norm.items);
        problem.setPath(drive_root);
        problem.role = .folder_above;
        {
            const rh = try openDirNoReparse(drive_root, false, arena);
            defer _ = CloseHandle(rh);
            var rbuf: [1024]u8 = undefined;
            const real_root = sys_win.finalPathOf(rh, &rbuf) catch return error.StatFailed;
            if (!std.ascii.eqlIgnoreCase(real_root, drive_root)) return error.SymLink;
            try checkHandleSecurity(rh, .drive_root, sids);
        }

        // Check each ancestor directory strictly above the final component.
        for (parts.items[0 .. parts.items.len - 1], 0..) |seg, idx| {
            if (idx > 0) try norm.append(arena, '\\');
            try norm.appendSlice(arena, seg);
            const cur = try arena.dupe(u8, norm.items);
            problem.setPath(cur);
            problem.role = .folder_above;
            const dh = try openDirNoReparse(cur, create, arena);
            defer _ = CloseHandle(dh);
            try checkHandleSecurity(dh, .ancestor, sids);
        }
        const parent = try arena.dupe(u8, norm.items);
        const base = parts.items[parts.items.len - 1];
        if (parts.items.len > 1) try norm.append(arena, '\\');
        try norm.appendSlice(arena, base);
        return .{ .normalized = try arena.dupe(u8, norm.items), .parent = parent, .base = base };
    }

    pub const SecError = error{
        FolderNotOurs,
        NotADirectory,
        NotARegularFile,
        SymLink,
        NotOwned,
        TooOpen,
        AclGivesOthersWrite,
        AclGivesOthersAccess,
        AclUnreadable,
        NetworkFilesystem,
        UnknownFilesystem,
        MountIgnoresOwnership,
        TooLong,
        BadPath,
        StatFailed,
        ReadFailed,
        WriteFailed,
        FileNotFound,
        AccessDenied,
        OutOfMemory,
    };

    pub fn readPrivateFile(arena: Allocator, io: Io, path: []const u8, limit: usize, problem: anytype) SecError![]u8 {
        problem.setPath(path);
        if (path.len == 0) return error.BadPath;
        const abs = if (isWindowsAbsPath(path)) path else blk: {
            var cwd_buf: [4096]u8 = undefined;
            const n = std.process.currentPath(io, &cwd_buf) catch return error.BadPath;
            break :blk try std.fs.path.join(arena, &.{ cwd_buf[0..n], path });
        };
        var sids = try TrustedSids.init();
        defer sids.deinit();

        const walked = try walkAncestors(arena, abs, false, &sids, problem);
        problem.setPath(walked.normalized);
        problem.role = .private_file;

        var wbuf: [1024]u16 = undefined;
        const wpath = try toUtf16Z(walked.normalized, &wbuf);
        const h = CreateFileW(wpath, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, null, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, null);
        if (h == INVALID_HANDLE_VALUE) return mapOpenError(GetLastError());
        defer _ = CloseHandle(h);

        if (GetFileType(h) != FILE_TYPE_DISK) return error.NotARegularFile;
        var info: BY_HANDLE_FILE_INFORMATION = undefined;
        if (GetFileInformationByHandle(h, &info) == .FALSE) return error.StatFailed;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0) return error.SymLink;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) return error.NotARegularFile;
        try checkHandleSecurity(h, .private_file, &sids);

        const buf = try arena.alloc(u8, limit + 1);
        var total: usize = 0;
        while (total < buf.len) {
            var got: DWORD = 0;
            const want: DWORD = @intCast(@min(buf.len - total, std.math.maxInt(DWORD)));
            if (ReadFile(h, buf.ptr + total, want, &got, null) == .FALSE) return error.ReadFailed;
            if (got == 0) break;
            total += @intCast(got);
        }
        if (total > limit) return error.TooLong;
        return buf[0..total];
    }

    pub fn ensurePrivateFile(arena: Allocator, path: []const u8, data: []const u8, problem: anytype) SecError!bool {
        problem.setPath(path);
        var sids = try TrustedSids.init();
        defer sids.deinit();
        const walked = try walkAncestors(arena, path, true, &sids, problem);

        // Ensure the parent folder itself is private (not just an ancestor).
        problem.setPath(walked.parent);
        problem.role = .private_folder;
        {
            const ph = try openDirNoReparse(walked.parent, false, arena);
            defer _ = CloseHandle(ph);
            try checkHandleSecurity(ph, .private_folder, &sids);
        }

        problem.setPath(walked.normalized);
        problem.role = .private_file;
        const sd = try makePrivateSd(arena, false);
        defer _ = LocalFree(sd);
        var sa: SECURITY_ATTRIBUTES = .{
            .nLength = @sizeOf(SECURITY_ATTRIBUTES),
            .lpSecurityDescriptor = sd,
            .bInheritHandle = .FALSE,
        };
        var wbuf: [1024]u16 = undefined;
        const wpath = try toUtf16Z(walked.normalized, &wbuf);
        const h = CreateFileW(wpath, GENERIC_WRITE | READ_CONTROL, 0, &sa, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, null);
        if (h == INVALID_HANDLE_VALUE) {
            const err = GetLastError();
            if (err == ERROR_FILE_EXISTS or err == ERROR_ALREADY_EXISTS) return false;
            return mapOpenError(err);
        }
        var ok = false;
        defer {
            _ = CloseHandle(h);
            if (!ok) _ = DeleteFileW(wpath);
        }
        var off: usize = 0;
        while (off < data.len) {
            var put: DWORD = 0;
            const want: DWORD = @intCast(data.len - off);
            if (WriteFile(h, data.ptr + off, want, &put, null) == .FALSE) return error.WriteFailed;
            if (put == 0) return error.WriteFailed;
            off += @intCast(put);
        }
        _ = FlushFileBuffers(h);
        ok = true;
        return true;
    }

    pub fn openUploadDir(arena: Allocator, path: []const u8, parts_name: []const u8, create: bool, problem: anytype) SecError!struct { dir: Io.Dir, parts: Io.Dir, real_path: []const u8 } {
        problem.setPath(path);
        var sids = try TrustedSids.init();
        defer sids.deinit();
        const walked = try walkAncestors(arena, path, create, &sids, problem);

        problem.setPath(walked.normalized);
        problem.role = .private_folder;
        const dir_h = try openDirNoReparse(walked.normalized, create, arena);
        errdefer _ = CloseHandle(dir_h);
        try checkHandleSecurity(dir_h, .private_folder, &sids);

        var rbuf: [1024]u8 = undefined;
        const real_path = try arena.dupe(u8, sys_win.finalPathOf(dir_h, &rbuf) catch return error.StatFailed);

        const parts_path = try arena.print("{s}\\{s}", .{ std.mem.trimEnd(u8, real_path, "\\/"), parts_name });
        problem.setPath(parts_path);
        problem.role = .private_folder;
        const parts_h = try openDirNoReparse(parts_path, create, arena);
        errdefer _ = CloseHandle(parts_h);
        try checkHandleSecurity(parts_h, .private_folder, &sids);

        return .{ .dir = .{ .handle = dir_h }, .parts = .{ .handle = parts_h }, .real_path = real_path };
    }

    pub fn checkedProgram(arena: Allocator, path: []const u8, problem: anytype) SecError![]const u8 {
        problem.setPath(path);
        if (!isWindowsAbsPath(path)) return error.BadPath;
        var sids = try TrustedSids.init();
        defer sids.deinit();
        const walked = try walkAncestors(arena, path, false, &sids, problem);
        // Require explicit `.exe` so CreateProcessW never falls back via PATHEXT or extension probing.
        if (!std.ascii.endsWithIgnoreCase(walked.base, ".exe")) return error.BadPath;

        problem.setPath(walked.normalized);
        problem.role = .program;
        var wbuf: [1024]u16 = undefined;
        const wpath = try toUtf16Z(walked.normalized, &wbuf);
        const h = CreateFileW(wpath, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_DELETE, null, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, null);
        if (h == INVALID_HANDLE_VALUE) return mapOpenError(GetLastError());
        defer _ = CloseHandle(h);

        if (GetFileType(h) != FILE_TYPE_DISK) return error.NotARegularFile;
        var info: BY_HANDLE_FILE_INFORMATION = undefined;
        if (GetFileInformationByHandle(h, &info) == .FALSE) return error.StatFailed;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0) return error.SymLink;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) return error.NotARegularFile;
        try checkHandleSecurity(h, .program, &sids);

        var rbuf: [1024]u8 = undefined;
        return try arena.dupe(u8, sys_win.finalPathOf(h, &rbuf) catch return error.StatFailed);
    }
} else struct {};

/// Windows-only NTFS security operations, referenced inside `if (comptime builtin.os.tag == .windows)`.
pub const win = impl;

// ---- tests ----

const testing = std.testing;

test "win_sec: Windows path, reserved device name and PowerShell quoting helpers" {
    try testing.expect(isWindowsAbsPath("C:\\Users\\me"));
    try testing.expect(isWindowsAbsPath("d:/tmp/a"));
    try testing.expect(!isWindowsAbsPath("/etc/passwd"));
    try testing.expect(!isWindowsAbsPath("C:relative"));
    try testing.expect(!isWindowsAbsPath("\\\\server\\share"));
    try testing.expect(!isWindowsAbsPath(""));

    try testing.expect(isReservedDeviceName("CON"));
    try testing.expect(isReservedDeviceName("CON .txt"));
    try testing.expect(isReservedDeviceName("CON:stream"));
    try testing.expect(isReservedDeviceName("CONIN$"));
    try testing.expect(isReservedDeviceName("conout$.txt"));
    try testing.expect(isReservedDeviceName("nul.txt"));
    try testing.expect(isReservedDeviceName("com1"));
    try testing.expect(isReservedDeviceName("COM\xc2\xb9"));
    try testing.expect(isReservedDeviceName("lpt\xc2\xb3.txt"));
    try testing.expect(isReservedDeviceName("LPT9.log"));
    try testing.expect(!isReservedDeviceName("COM0"));
    try testing.expect(!isReservedDeviceName("console.txt"));
    try testing.expect(!isReservedDeviceName("a.txt"));

    const q1 = try powershellQuote(testing.allocator, "C:\\Users\\me\\a (1).txt");
    defer testing.allocator.free(q1);
    try testing.expectEqualStrings("'C:\\Users\\me\\a (1).txt'", q1);
    const q2 = try powershellQuote(testing.allocator, "C:\\it's $env:HOME");
    defer testing.allocator.free(q2);
    try testing.expectEqualStrings("'C:\\it''s $env:HOME'", q2);
    // PowerShell also treats U+2018..U+201B as single-quote delimiters.
    const q3 = try powershellQuote(testing.allocator, "a\u{2018}b\u{2019}c\u{201A}d\u{201B}e");
    defer testing.allocator.free(q3);
    try testing.expectEqualStrings("'a\u{2018}\u{2018}b\u{2019}\u{2019}c\u{201A}\u{201A}d\u{201B}\u{201B}e'", q3);
}

test "win_sec: NTFS private files, upload folders and checked programs on Windows" {
    if (comptime builtin.os.tag != .windows) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = testing.io;
    const xfer = @import("xfer.zig");

    const base_temp = testing.environ.getAlloc(arena, "TEMP") catch "C:\\Windows\\Temp";
    var rnd: [4]u8 = undefined;
    io.random(&rnd);
    const root = try arena.print("{s}\\rweb-winsec-{x}", .{ std.mem.trimEnd(u8, base_temp, "\\/"), rnd });
    defer Io.Dir.cwd().deleteTree(io, root) catch {};

    const secret_path = try arena.print("{s}\\cfg\\secret", .{root});
    var p: xfer.Problem = .{};
    const created = try win.ensurePrivateFile(arena, secret_path, "0123456789abcdef0123456789abcdef\n", &p);
    try testing.expect(created);
    // Second call does not replace an existing file.
    const again = try win.ensurePrivateFile(arena, secret_path, "different\n", &p);
    try testing.expect(!again);
    const got = try win.readPrivateFile(arena, io, secret_path, 4096, &p);
    try testing.expectEqualStrings("0123456789abcdef0123456789abcdef\n", got);

    // Upload dir created with protected DACL and partial folder inside it.
    const up_path = try arena.print("{s}\\uploads", .{root});
    const up = try win.openUploadDir(arena, up_path, xfer.upload_parts_dir, true, &p);
    up.dir.close(io);
    up.parts.close(io);

    // System program check and path-hygiene refusals.
    const cmd = try win.checkedProgram(arena, "C:\\Windows\\System32\\cmd.exe", &p);
    try testing.expect(std.ascii.endsWithIgnoreCase(cmd, "\\cmd.exe"));
    try testing.expectError(error.BadPath, win.checkedProgram(arena, "cmd.exe", &p));
    try testing.expectError(error.BadPath, win.readPrivateFile(arena, io, "C:\\Windows\\..\\Windows\\System32\\cmd.exe", 4096, &p));
    try testing.expectError(error.BadPath, win.readPrivateFile(arena, io, "C:\\Windows\\System32\\CON", 4096, &p));

    // A secret file granted read to Everyone (S-1-1-0) is refused.
    const open_secret = try arena.print("{s}\\cfg\\open-secret", .{root});
    _ = try win.ensurePrivateFile(arena, open_secret, "0123456789abcdef0123456789abcdef\n", &p);
    const proc = @import("proc.zig");
    const g1 = try proc.run(arena, io, .{ .argv = &.{ "C:\\Windows\\System32\\icacls.exe", open_secret, "/grant", "*S-1-1-0:R" }, .timeout_ms = 10_000, .output_max = 65536 });
    try testing.expect(g1.term == .exited and g1.term.exited == 0);
    try testing.expectError(error.AclGivesOthersAccess, win.readPrivateFile(arena, io, open_secret, 4096, &p));

    // An upload folder carrying an inherit-only ACE for Everyone is refused (new uploads would inherit it).
    const io_dir = try arena.print("{s}\\io-uploads", .{root});
    const io_up = try win.openUploadDir(arena, io_dir, xfer.upload_parts_dir, true, &p);
    io_up.dir.close(io);
    io_up.parts.close(io);
    const g2 = try proc.run(arena, io, .{ .argv = &.{ "C:\\Windows\\System32\\icacls.exe", io_dir, "/grant", "*S-1-1-0:(OI)(CI)(IO)R" }, .timeout_ms = 10_000, .output_max = 65536 });
    try testing.expect(g2.term == .exited and g2.term.exited == 0);
    try testing.expectError(error.AclGivesOthersAccess, win.openUploadDir(arena, io_dir, xfer.upload_parts_dir, false, &p));
}
