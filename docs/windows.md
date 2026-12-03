# Native Windows support

Plan and progress ledger for running `rweb` natively on Windows x64 alongside Rex Server for
Windows. Keep the phase checklist below current at every commit so work can pause and resume
cleanly.

## Decisions (2026-12-02)

| Decision | Choice |
| --- | --- |
| Remote-access layouts | Support both `rweb tailscale` (loopback TCP + `--backend-secret-file`, matching macOS because Tailscale Serve on Windows forwards to TCP only) and `rweb ssh` (loopback TCP + `--token-file`, with the same single-user local-port warning as advanced TCP mode), plus advanced `--listen-tcp`. |
| Default config directory | `%LOCALAPPDATA%\rweb` (idiomatic Windows, private per-user ACL by default). |
| Build target | `x86_64-windows-gnu` with the repository's pinned Zig (`0.17.1`) and `libghostty-vt` (`vt-1.0.2`), cross-buildable from macOS/Linux and natively buildable on Windows x64. |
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
- [x] **Windows peer-SID verification:** verifies `GetFileType == FILE_TYPE_PIPE` and matches
  server process SID (`GetNamedPipeServerProcessId` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`
  + `OpenProcessToken` + `GetTokenInformation(TokenUser)` + `EqualSid`) against the current user's
  SID, failing closed with `error.WrongPeer`.
- [x] **Default pipe discovery helper:** `pipe_win.defaultRexPipe` derives `\\.\pipe\rex-<SID>`
  from the current process token SID; `normalizePipePath` converts `npipe:////./pipe/...`.
- [x] **Windows fake server (`src/rex/fake.zig`):** `Fake.start` and `Silent.start` listen on
  Windows Named Pipes (`PipeServer` with owner-only SDDL DACL `D:(A;;GA;;;OW)` and
  `PIPE_REJECT_REMOTE_CLIENTS`) so the entire `src/rex/` unit suite exercises real named pipes.
- [x] **Live Rex gate on Windows:** `test.exe` (`ReleaseSafe`, `REX_SOCKET=\\.\pipe\rex-<SID>`)
  passed **137/139 tests (2 skipped, 0 failed)** on Windows 11 x64 against live Rex `0.1.0-preview.27`
  (API revision 31, negotiated 24): control hello, session/block API, PowerShell output/Unicode/ANSI
  mirror parity with Rex capture, ordered input queue, download stream and directory listing in
  disposable `rweb-test-` sessions (all closed). Also replaced `sh -c` in `build.zig` `commitFile`
  with pure-Zig `tools/gitcommit.zig`.

### Phase W2 — Bridge OS & security layer (`src/bridge/`)

- [ ] **OS primitives (`src/bridge/sys.zig`):** lift the Linux/macOS `@compileError` and implement
  Windows equivalents with explicit Win32 API bindings and comptime target guards:
  - Winsock2 loopback listener (`127.0.0.1` + `[::1]`) using `SO_EXCLUSIVEADDRUSE` (never
    `SO_REUSEADDR` on Windows, which allows local port hijacking).
  - Current user SID / account name (`LookupAccountSidW`), local-drive checks
    (`GetDriveTypeW == DRIVE_FIXED`), reparse-point / symlink rejection (`FILE_ATTRIBUTE_REPARSE_POINT`).
  - NTFS security-descriptor / DACL inspection (`GetSecurityInfo` on open handles) and restrictive
    DACL creation (owner-only explicit ACEs for secret files, config dir, and upload dirs; allow
    `SYSTEM` and `BUILTIN\Administrators` on ancestors and `tailscale.exe`).
  - Console stop handler (`SetConsoleCtrlHandler`) replacing `sigaction(SIGTERM/SIGINT)`.
- [ ] **Subprocess runner (`src/bridge/proc.zig`):** implement deadline-enforced child execution on
  Windows using a Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so `tailscale.exe` and any
  descendant processes are terminated cleanly at the deadline.
- [ ] **CLI, layout, discovery, and doctor (`src/bridge/cli.zig`, `src/bridge/layout.zig`, `src/bridge/main.zig`, `src/bridge/doctor.zig`):**
  - Default config directory `%LOCALAPPDATA%\rweb`.
  - Default Tailscale path `C:\Program Files\Tailscale\tailscale.exe` (never `PATH`).
  - Default Rex pipe `\\.\pipe\rex-<SID>` (with `--rex-socket` override accepting pipe paths).
  - `rweb tailscale`: loopback TCP (default port `7695`, `--port N` allowed) + `--backend-secret-file`
    under `%LOCALAPPDATA%\rweb\backend-secret`, printing a PowerShell-compatible `tailscale serve`
    command (`(Get-Content -Raw ...).Trim()`).
  - `rweb ssh`: loopback TCP (default port `7696` or `--port N`) + `--token-file` under
    `%LOCALAPPDATA%\rweb\token`, printing the `ssh -L` command and the local-port warning.
  - Accept Windows absolute paths (`C:\...`, `\\.\pipe\...`) where CLI validation checks for leading `/`.
  - `rweb doctor` checks Rex named pipe, secrets, uploads, loopback listener, Tailscale Serve, and
    updates on Windows.

### Phase W3 — File transfer & frontend Windows paths

- [ ] **Windows filenames & upload quoting (`src/bridge/xfer.zig`):**
  - Sanitize Windows-illegal characters (`< > : " / \ | ? *`) and reserved device names (`CON`,
    `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`) in `safeName`.
  - Atomic upload part-file finalization on Windows (`MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`
    / unique target name, handle-safe cleanup on error).
  - Quote pasted upload paths safely for PowerShell / Windows shells.
- [ ] **Frontend file picker (`src/bridge/web/app.js`, `src/bridge/web/keys.js`, `tests/web/keys.test.mjs`):**
  - Handle Windows paths (`C:\...`, drive roots `C:\`, backslash separators, `file:///C:/...` links)
    in `joinPath`, `parentOf`, home-prefix shortening, up-button root disabling, and filter-box
    path jumps, while preserving POSIX behavior on Linux/macOS. Add Node unit tests.

### Phase W4 — Build, verification, security review & packaging

- [ ] **Pure-Zig build steps (`build.zig`):** replace `sh -c` in `commitFile` with direct `git`
  invocation so `zig build` and `zig build test` work natively in PowerShell without POSIX `sh`.
- [ ] **Native Windows test suite:** run `zig fmt --check`, `zig build test -Doptimize=ReleaseSafe`,
  `zig build web-test`, and live tests against Windows Rex (`rweb-test-` sessions) on `windows-box`.
- [ ] **Windows security review:** dedicated pass covering Winsock `SO_EXCLUSIVEADDRUSE`, named-pipe
  peer-SID verification and pipe-squatting defenses, NTFS DACLs and reparse-point checks,
  `tailscale.exe` trust, Job Object process cleanup, and upload path quoting. Record in `docs/`.
- [ ] **Live browser & Serve run:** run `rweb tailscale` on `windows-box` behind Tailscale Serve and
  verify from desktop Chrome and mobile simulators from another node (page 200, Origin 101/403,
  PowerShell typing, Unicode, resize, reconnect, file download/upload, `rweb doctor`).
- [ ] **Packaging & release integration:** add `windows-x86_64` `.zip` archive to `zig build dist`
  and `tools/release.sh` (with `SHA256SUMS.sig`), update `docs/user-guide.md`, `README.md`, and
  `CHANGELOG.md`.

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
