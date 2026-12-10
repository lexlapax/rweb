# Native Windows support

Status: **shipped in 0.4.0 (2026-12-03)**. Plan, progress ledger, and verification record for running
`rweb` natively on Windows x64 alongside Rex Server for Windows.

## Decisions (2026-12-02)

| Decision | Choice |
| --- | --- |
| Remote-access layouts | Support both `rweb tailscale` (loopback TCP + `--backend-secret-file`, matching macOS because Tailscale Serve on Windows forwards to TCP only) and `rweb ssh` (loopback TCP + `--token-file`, with the same single-user local-port warning as advanced TCP mode), plus advanced `--listen-tcp`. |
| Default config directory | `%LOCALAPPDATA%\rweb` (idiomatic Windows, private per-user ACL by default). |
| Build target | `x86_64-windows-gnu` with the repository's pinned Zig (`0.17.1`) and `libghostty-vt` (`vt-1.1.0`), cross-buildable from macOS/Linux and natively buildable on Windows x64. |
| Release gating | Production release archives include Windows only after Phases W0–W4 and the Windows security review pass. |

## Verified Windows Rex facts (2026-12-02)

Observed on Windows 11 (`NT 10.0.28000.0`, x64) against Rex `0.1.0-preview.27` (`windows_amd64`,
API revision 31):

- **Local listener:** Windows Named Pipe `\\.\pipe\rex-<USER-SID>` (`endpoint`:
  `npipe:////./pipe/rex-<USER-SID>`, `transport: "named_pipe"`, `admission: "peer_credentials"`).
- **Client SQOS requirement:** opening the pipe with anonymous security quality of service fails
  with HTTP `403` (`{"error":"connection was not classified by its listener"}`). Opening with
  `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` succeeds (`200 OK`) and lets Rex inspect the
  caller's SID without granting full impersonation.
- **Protocol document:** `GET /llms.txt` over the Windows named pipe matches Linux preview.27
  byte-for-byte (`SHA256 dffe75b15a8bf8220d3186c6d19d1d9d665f3e9812813f04d57e1a417774e425`).
- **Windows path rules in Rex (`list_dir`, `download_begin`):** accepts absolute Windows paths
  (`C:\...`), `~`, relative paths, file-URL paths (`/C:/...`), and drive-relative paths (`\...`).
- **Tailscale Serve on Windows:** Tailscale installs at `C:\Program Files\Tailscale\tailscale.exe`
  and `tailscale serve` forwards to loopback HTTP/HTTPS targets only (no Unix socket or named pipe
  targets).

## Phases and resume checklist

### Phase W0 — Smoke fixture & protocol gate

- [x] Cross-build `rweb-windows-smoke.exe` and `windows-smoke-test` for `x86_64-windows-gnu`
  (`ReleaseSafe`) with Zig `0.17.1` and `libghostty-vt` `vt-1.0.2`.
- [x] Verify Rex `0.1.0-preview.27` (API revision 31) Windows local transport, `SECURITY_IDENTIFICATION`
  requirement, and `llms.txt` hash.
- [x] Run `rweb-windows-smoke-test.exe` natively on Windows x64 (`2/2` passed, exit 0).

### Phase W1 — Rex client library (`src/rex/`)

- [x] **Named-pipe stream transport (`src/rex/pipe_win.zig`, `src/rex/ws.zig`, `src/rex/control.zig`, `src/rex/data.zig`, `src/rex/transfer.zig`):**
  abstracted `ws.Stream` over `Io.net.Stream` and Windows Named Pipes (`CreateFileW` with
  `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, overlapped read/write
  with `SRWLOCK`-guarded handle lifetime + `CancelIoEx` on `shutdown()` so peers see immediate EOF
  without discarding unread buffered data).
- [x] **Windows peer-SID verification:** verifies `GetFileType == FILE_TYPE_PIPE` and checks both
  the kernel pipe object's owner SID (`GetSecurityInfo(SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION)`)
  and the server process SID (`GetNamedPipeServerProcessId` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`
  + `OpenProcessToken` + `GetTokenInformation(TokenUser)` + `EqualSid`) against the current user's
  SID (owner may also be `BUILTIN\Administrators`), failing closed with `error.WrongPeer`.
- [x] **Default pipe discovery helper:** `pipe_win.defaultRexPipe` derives `\\.\pipe\rex-<SID>`
  from the current process token SID; `normalizePipePath` converts `npipe:////./pipe/...`.
- [x] **Windows fake server (`src/rex/fake.zig`):** `Fake.start` and `Silent.start` listen on
  Windows Named Pipes (`PipeServer` with explicit protected user-SID SDDL DACL `D:P(A;;GA;;;{sid})` and
  `PIPE_REJECT_REMOTE_CLIENTS`) so the entire `src/rex/` unit suite exercises real named pipes.
- [x] **Live Rex gate on Windows:** `test.exe` (`ReleaseSafe`, `REX_SOCKET=\\.\pipe\rex-<SID>`)
  passed **137/139 tests (2 skipped, 0 failed)** on Windows 11 x64 against live Rex `0.1.0-preview.27`
  (API revision 31, negotiated 24): control hello, session/block API, PowerShell output/Unicode/ANSI
  mirror parity with Rex capture, ordered input queue, download stream and directory listing in
  disposable `rweb-test-` sessions (all closed). Also replaced `sh -c` in `build.zig` `commitFile`
  with pure-Zig `tools/gitcommit.zig`.

### Phase W2 — Bridge OS & security layer (`src/bridge/`)

- [x] **OS primitives (`src/bridge/sys.zig`, `src/bridge/sys_win.zig`, `src/bridge/win_sec.zig`):**
  comptime-dispatched Windows OS and NTFS security modules with explicit Win32 API bindings and
  comptime struct-layout guards:
  - Native Windows AFD loopback listener (`127.0.0.1` + `[::1]`) using `AFD_SHARE_EXCLUSIVE`
    (`SO_EXCLUSIVEADDRUSE`), preventing any second process — even one passing `SO_REUSEADDR` — from
    hijacking the port; `AFD_ABORTIVE_DISCONNECT` in `sys.shutdownStream` / `ws.Stream.shutdown` so
    idle-slot eviction and silence watchdogs wake blocked readers cleanly without triggering
    `Io.Threaded`'s `STATUS_CANCELLED` panic.
  - Current user SID / account name (`GetUserNameW`), hostname (`GetComputerNameExW`), local
    fixed-drive checks (`GetDriveTypeW == DRIVE_FIXED`), reparse-point / symlink rejection
    (`FILE_FLAG_OPEN_REPARSE_POINT` + `FILE_ATTRIBUTE_REPARSE_POINT`).
  - NTFS security-descriptor / DACL inspection (`GetSecurityInfo` on open handles) and protected
    SDDL (`D:P(...)`) creation for secret files, config folders, and upload folders; allows
    `SYSTEM`, `BUILTIN\Administrators`, and `TrustedInstaller` on ancestors/`tailscale.exe`, and
    treats drive-root `Authenticated Users:(AD)` (create subfolder without delete/rename) like a
    sticky directory while still checking every child's owner.
  - Console stop handler (`SetConsoleCtrlHandler`) replacing `sigaction(SIGTERM/SIGINT)`.
- [x] **Subprocess runner (`src/bridge/proc.zig`, `src/bridge/proc_win.zig`):** deadline- and
  output-cap-enforced child execution on Windows using a Job Object
  (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) with concurrent pipe readers and a watchdog so
  `tailscale.exe` and any descendants are terminated cleanly on timeout, overflow, or cleanup.
- [x] **CLI, layout, discovery, and doctor (`src/bridge/cli.zig`, `src/bridge/layout.zig`, `src/bridge/main.zig`, `src/bridge/doctor.zig`):**
  - Default config directory `%LOCALAPPDATA%\rweb`.
  - Default Tailscale path `C:\Program Files\Tailscale\tailscale.exe` (and `Program Files (x86)`,
    never `PATH`).
  - Default Rex pipe `\\.\pipe\rex-<SID>` (with `--rex-socket` override accepting pipe paths).
  - `rweb tailscale`: loopback TCP (default port `7695`, `--port N` allowed) + `--backend-secret-file`
    under `%LOCALAPPDATA%\rweb\backend-secret`, printing a PowerShell-compatible `tailscale serve`
    command (`(Get-Content -Raw ...).Trim()`).
  - `rweb ssh`: loopback TCP (default port `7696`, `--port N` allowed) + `--token-file` under
    `%LOCALAPPDATA%\rweb\token`, printing the `ssh -L` command and the local-port warning.
  - Accepts Windows absolute paths (`C:\...`, `\\.\pipe\...`), refuses `--listen-unix` cleanly.
  - `rweb doctor` verified natively on `windows-box` (Windows 11 x64): checks Rex named pipe,
    NTFS secret/upload paths, loopback listener, `tailscale.exe`, Tailscale Serve, and SSH tunnel.
- [x] **Windows bridge test suite (`rweb-bridge-test.exe`, `ReleaseSafe`):** verified natively on
  `windows-box` with `REX_SOCKET=\\.\pipe\rex-<SID>`: **233 passed, 27 skipped, 0 failed**
  (including live WebSocket browser round trip against real PowerShell on Rex preview.27, dual-stack
  `AFD_SHARE_EXCLUSIVE` hijack defense, idle eviction, silent browser drop, downloads, uploads,
  Job Object subprocess limits, and NTFS security tests).

### Phase W3 — File transfer & frontend Windows paths

- [x] **Windows filenames & upload quoting (`src/bridge/xfer.zig`, `src/bridge/sys_win.zig`):**
  - Sanitizes Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
    `LPT1`–`LPT9`) and unsafe characters in `safeName`.
  - Atomic upload part-file finalization via handle-relative `NtOpenFile` +
    `NtSetInformationFile(.Link)` (`sys_win.linkAt`, never replacing an existing file and honoring
    the 24-byte `FILE_LINK_INFORMATION` ABI minimum) with Windows close-before-delete cleanup in
    `UploadPart.remove` and `sweepPartEntry`.
  - Quotes pasted upload paths safely with PowerShell single-quote escaping (`win_sec.powershellQuote`).
- [x] **Frontend file picker (`src/bridge/web/app.js`, `src/bridge/web/keys.js`, `tests/web/keys.test.mjs`):**
  - Added pure path helpers in `keys.js` (`isWinPath`, `isRootPath`, `joinPath`, `parentOf`,
    `shortDirPath`, `shortPwd`, `isJumpPath`) wired into `app.js` for Windows paths (`C:\...`,
    `C:/...`, drive roots `C:\`, `file:///C:/...` breadcrumb URIs, case-insensitive home-prefix
    shortening with boundary checks, up-button root disabling, and filter-box drive-path jumps)
    while preserving POSIX behavior. Verified with `zig build web-test` (48/48 passed).

### Phase W4 — Build, verification, security review & packaging

- [x] **Pure-Zig build steps (`build.zig`, `tools/gitcommit.zig`, `tools/assetgen.zig`):** replaced
  `sh -c` in `commitFile` with pure-Zig `tools/gitcommit.zig`, switched `tools/assetgen.zig` to
  `iterateAllocator`, and defaulted native Windows builds in `build.zig` to Zig's bundled GNU ABI
  so `zig build` and `zig build test` work natively in PowerShell with zero POSIX shell and zero
  Visual Studio SDK required.
- [x] **Native Windows test suite (`windows-box`, Windows 11 x64, Zig `0.17.1`, Rex `0.1.0-preview.27`
  API revision 31, negotiated 24):**
  - `zig fmt --check src build.zig tools` — exit 0.
  - `zig build -Doptimize=ReleaseSafe` — exit 0 (native `rweb.exe` built in PowerShell).
  - `zig build web-test` — **48/48 passed, 0 failed**.
  - `zig build test -Doptimize=ReleaseSafe --test-timeout 120s` with `REX_SOCKET=\\.\pipe\rex-<SID>`
    — **exit 0** (all three suites: Rex client, full bridge including live PowerShell browser round
    trip and NTFS `icacls` security-review tests, and parser fuzz suite).
- [x] **Windows security review & Round 8 hardening:** completed and recorded in
  [docs/security-review-2026-12-02-windows.md](security-review-2026-12-02-windows.md) (7 findings
  W-1 through W-7) and [docs/security-review-2026-12-03-round8.md](security-review-2026-12-03-round8.md)
  (kernel pipe owner SID check, `NtSetInformationFile(.Link)`, Medium mandatory integrity labels
  `S:(ML;;NWNRNX;;;ME)`, fail-closed suspended Job Object spawn, `subst`/`CONIN$`/`COM¹..³`/Unicode
  PowerShell quote hardening, `rweb ssh` `7696+7700` host allowlist, and `rweb doctor` HTTP header
  probe; verified natively on `windows-box` with `test.exe` 131/131 and `rweb-bridge-test.exe`
  242/242).
- [x] **Packaging & documentation:** added `windows-x86_64` to `build.zig` `dist_targets`,
  deterministic `.zip` archive packing in `tools/dist.sh`, winget portable-zip manifest templates in
  `packaging/winget/` generated by `tools/packaging.sh` (validated on Windows 11 with `winget validate`
  and submitted to `microsoft/winget-pkgs` as `lexlapax.rweb`, PR `#496491`), and updated
  `tools/release.sh`, `README.md`, `docs/user-guide.md`, `packaging/README.md`, and `CHANGELOG.md`.
- [x] **Live browser & Serve run (`windows-box`, 2026-12-03):** ran `rweb.exe tailscale` behind a
  temporary Tailscale Serve HTTPS endpoint on `windows-box` with file transfer enabled and verified
  from a separate tailnet node (`desktop-mac`):
  - `rweb.exe doctor tailscale`: **7 passed, 0 notes, 0 failed**.
  - `GET https://<windows-box>.<tailnet>.ts.net:<port>/`: HTTP `200`.
  - WebSocket Origin checks: `http://` -> `403`, wrong port -> `403`, matching `https://` -> `101`.
  - Authenticated session over Serve: `mode` (`rex_up: true, download: true, upload: true`), `tree`,
    `open`, `ls ~` (Windows `C:\Users\...`), and live PowerShell Unicode echo round trip on a
    disposable `rweb-test-live` session (temporary Serve entry, process, temp files, and session all
    cleaned up immediately afterwards).

---

## Standalone smoke fixture (Phase W0)

The first Windows build is a standalone smoke fixture (`src/bridge/windows_smoke.zig`). It uses
rweb's browser UI, HTTP and WebSocket server, terminal mirror and Rex control and data clients. A
synthetic Rex in the same process seeds one terminal and echoes input. Both network listeners bind
to kernel-assigned ports on `127.0.0.1`. The browser uses rweb's random sign-in token and Origin
check. The synthetic Rex connection has a separate random token that stays in the process.

### Build and run

Cross-build the x64 console executable with the repository's pinned Zig:

```sh
zig build windows-smoke -Dtarget=x86_64-windows-gnu -Doptimize=ReleaseSafe
```

In a Windows console, run `rweb-windows-smoke.exe` from `zig-out/bin`, then open the loopback URL
printed in the console. Select the synthetic terminal, type a few characters, and confirm the
echo. Use the terminal's fit command to resize, and reload the page to check that it restores the
terminal. Press Ctrl+C in the console to stop the fixture.

The same checkout can run the end-to-end protocol test on Windows or macOS:

```sh
zig build windows-smoke-test -Doptimize=ReleaseSafe --test-timeout 60s
```

### Verification log

- **2026-12-02 (macOS cross-build):** `rweb-windows-smoke.exe` and `windows-smoke-test` compiled
  for `x86_64-windows-gnu` with Zig `0.17.1` and `libghostty-vt` `vt-1.0.2`. On macOS,
  `zig build test windows-smoke-test web-test -Doptimize=ReleaseSafe --test-timeout 60s` passed
  (383 Zig tests passed, 13 skipped, parser suite cached; 47 web tests passed), and headless Chrome
  completed the full snapshot/input/resize/reload round trip.
- **2026-12-02 (Windows Rex probe):** verified Rex `0.1.0-preview.27` (`windows_amd64`, API
  revision 31) named pipe `\\.\pipe\rex-<SID>`, `SECURITY_IDENTIFICATION` requirement, `llms.txt`
  parity with Linux preview.27, and Tailscale Serve TCP-only behavior on Windows 11.
