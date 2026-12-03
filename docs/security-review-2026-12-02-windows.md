# Windows security review (2026-12-02)

Security review of the native Windows x64 implementation on `wt/windows-native` before enabling
Windows release archives (`windows-x86_64.zip`). Covers every Windows-specific trust boundary added
in Phases W0–W4: named-pipe transport to Rex, exclusive loopback TCP binding, NTFS path/ACL
verification, `tailscale.exe` execution and Job Object cleanup, file uploads, and remote-access
layouts (`rweb tailscale` and `rweb ssh`).

## Summary of findings

| ID | Area | Finding | Verdict & fix |
| --- | --- | --- | --- |
| W-1 | Loopback TCP (`sys_win.zig`) | Zig `0.17.1`'s `std.Io.Threaded` `netListenIpWindows` binds AFD sockets with `AFD.BIND_INFO.Mode.Passive` (`AFD_SHARE_REUSE`), allowing another local process to bind the same loopback port and hijack requests. | **Fixed.** `sys_win.listenLoopback` opens `\Device\Afd\Endpoint` directly and binds with `AFD_SHARE_EXCLUSIVE` (`SO_EXCLUSIVEADDRUSE`) on both `127.0.0.1` and `[::1]`. Verified live on Windows 11 that both a second `listenLoopback` and `IpAddress.listen(.{ .reuse_address = true })` are refused. |
| W-2 | Socket shutdown (`sys_win.zig`, `pipe_win.zig`) | Zig `0.17.1`'s `netShutdownWindows` calls `IOCTL_AFD_PARTIAL_DISCONNECT` without `ABORTIVE`, leaving pending `IOCTL_AFD_RECEIVE` reads blocked (defeating idle-connection eviction and silence watchdogs); calling `CancelIoEx` instead hits `Io.Threaded`'s `.CANCELLED => unreachable`. | **Fixed.** `sys_win.abortSocket` and `pipe_win.abortAfdSocket` send `IOCTL_AFD_PARTIAL_DISCONNECT` with `.SEND = true, .RECEIVE = true, .ABORTIVE = true`, completing pending reads cleanly with `STATUS_LOCAL_DISCONNECT` (`error.ConnectionResetByPeer`). Verified by idle-eviction and silent-browser tests on Windows 11. |
| W-3 | NTFS ACL check (`win_sec.zig`) | `TrustedSids.init` returned a struct by value with a self-referential pointer into its own stack buffer, causing `isUser` to misidentify the current user's SID. | **Fixed.** `CopySid` copies the user SID into an inline `[68]u8 align(4)` buffer alongside the well-known `SYSTEM` and `Administrators` SIDs; no self-referential pointer. |
| W-4 | NTFS ACL check (`win_sec.zig`) | `INHERIT_ONLY_ACE` entries were skipped on all roles, including `.private_folder`: an inherit-only ACE granting `Everyone` read access on `--upload-dir` would not match the folder itself but would be inherited by newly created upload part files. | **Fixed.** `INHERIT_ONLY_ACE` is skipped only on shared ancestors and programs (`.drive_root`, `.ancestor`, `.program`), and strictly enforced on `.private_folder` and `.private_file` (matching macOS `checkDarwinAcl`). Regression test added with `icacls /grant *S-1-1-0:(OI)(CI)(IO)R`. |
| W-5 | Volume check (`win_sec.zig`) | `GetDriveTypeW == DRIVE_FIXED` alone accepts fixed partitions formatted as FAT32 or exFAT, which lack persistent NTFS ACLs. | **Fixed.** `checkDrive` now calls `GetVolumeInformationW` and requires `FILE_PERSISTENT_ACLS`, refusing non-ACL volumes with `error.MountIgnoresOwnership`. |
| W-6 | Reserved DOS device names (`win_sec.zig`, `xfer.zig`) | Filenames with spaces before the extension (`CON .txt`) or paths naming DOS devices (`C:\Windows\System32\CON`) could bypass simple stem checks or reach `CreateFileW`. | **Fixed.** `isReservedDeviceName` trims trailing spaces before the first dot, and `walkAncestors` rejects any segment matching `isReservedDeviceName` before `CreateFileW` is invoked. |
| W-7 | Subprocess cleanup (`proc_win.zig`) | `Io.File.MultiReader` `defer readers.deinit()` ran before `defer end(&child, io, job)` on timeout or `output_max` overflow, deadlocking while the child still held pipe write-ends open. | **Fixed.** Replaced with concurrent `ReadFile` pipe drainers plus a deadline watchdog that calls `TerminateJobObject` + `TerminateProcess` immediately on timeout or `output_max` overflow, closing child pipe write-ends cleanly. |

## Verified trust boundaries

1. **Rex Named Pipe (`src/rex/pipe_win.zig`):**
   - Path validation (`isValidPipePath`) allows only local `\\.\pipe\<single-segment>` names (no
     remote UNC servers `\\host\pipe\...`, no path separators, no `.` / `..`, no NUL).
   - Client opens with `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` —
     Rex can verify the caller's SID without receiving full impersonation or delegation privileges.
   - Before sending any HTTP request, the client verifies `GetFileType == FILE_TYPE_PIPE` and
     compares the server process token's user SID (`GetNamedPipeServerProcessId` +
     `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `OpenProcessToken` + `GetTokenInformation` +
     `EqualSid`) against the current process's user SID, failing closed with `error.WrongPeer`.
   - `PipeServer` (fake server in tests) creates pipes with `PIPE_REJECT_REMOTE_CLIENTS` and an
     owner-only SDDL DACL (`D:(A;;GA;;;OW)`).

2. **Loopback TCP listener (`src/bridge/sys_win.zig`, `src/bridge/server.zig`):**
   - Binds both `127.0.0.1` and `[::1]` on the same port with `AFD_SHARE_EXCLUSIVE` so `localhost`
     cannot be split across IPv4 and IPv6 and no local process can hijack the port with
     `SO_REUSEADDR`.
   - Every connection enforces the same access rules as Linux and macOS (backend secret first path
     segment, Tailscale login + own-address refusal + Funnel refusal + strict `Origin` scheme/host/port
     check, or scoped-cookie token form with rate limiting).

3. **NTFS paths, secrets, uploads, and `tailscale.exe` (`src/bridge/win_sec.zig`, `src/bridge/xfer.zig`):**
   - Every path must be an absolute drive path (`C:\...`) on a fixed volume with persistent ACLs
     (`DRIVE_FIXED` + `FILE_PERSISTENT_ACLS`), with no `.`, `..`, or reserved DOS device segments.
   - Component-by-component walk opens every directory and leaf with `FILE_FLAG_OPEN_REPARSE_POINT`
     and refuses `FILE_ATTRIBUTE_REPARSE_POINT` (blocking symlinks, directory junctions, mount
     points, and OneDrive/cloud reparse placeholders).
   - Ancestors and `tailscale.exe` allow ownership/write only by the current user, `SYSTEM`,
     `BUILTIN\Administrators`, or `NT SERVICE\TrustedInstaller`. On the drive root (`C:\`), Windows'
     default `Authenticated Users:(AD)` (create subfolder without `DELETE`, `FILE_DELETE_CHILD`,
     `WRITE_DAC`, `WRITE_OWNER`, or `FILE_WRITE_DATA`) is treated as the Windows equivalent of a
     sticky directory because existing folders (`C:\Users`, `C:\Program Files`) cannot be replaced and
     every child opened underneath is itself ownership-checked.
   - Private files (`backend-secret`, `token`) and private folders (`%LOCALAPPDATA%\rweb`,
     `--upload-dir`, `.rweb-partial`) are created with protected SDDL DACLs
     (`D:P(A;...;FA;;;{user})(A;...;FA;;;SY)(A;...;FA;;;BA)`) disabling inheritance and allowing no
     other principals (including inherit-only ACEs).
   - `tailscale.exe` is searched only in `C:\Program Files\Tailscale\tailscale.exe` and
     `C:\Program Files (x86)\Tailscale\tailscale.exe` (never `PATH`), and executed inside a Windows
     Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) with a 10 s deadline and 1 MiB output cap.
   - Uploads are written into `.rweb-partial` under random `.part` names with exclusive locks,
     flushed with `FlushFileBuffers`, finalized atomically via `CreateHardLinkW` (never replacing an
     existing file), and pasted into PowerShell using single-quoted literals (`'` doubled to `''`),
     neutralizing `$()`, backticks, `%VAR%`, and shell operators.

## Documented limits on Windows

- **Single-user machine assumption for `rweb tailscale` and `rweb ssh`:** Tailscale Serve on Windows
  forwards only to loopback TCP (not Unix sockets or named pipes), and OpenSSH for Windows `ssh -L`
  forwards to loopback TCP. As on macOS `rweb tailscale`, both Windows layouts warn that they are
  intended for a single-user machine: while `rweb` is stopped, another local account could bind the
  loopback port, and the Serve backend secret appears in `tailscale serve status`.
- **Upload folder rename race:** On Windows, `rweb` keeps open directory handles to the upload folder
  and `.rweb-partial`; `CreateHardLinkW` resolves both handles via `GetFinalPathNameByHandleW` so
  uploads always land inside the verified folder handles opened at startup.
