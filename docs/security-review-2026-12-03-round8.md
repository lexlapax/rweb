# Security review — Round 8 (2026-12-03, `0.4.0` pre-release)

Pre-release consolidated security audit of `rweb` `0.4.0` at commit `de46d76dff7565a4ccc0f4993a38035d64859bc8`.

Three independent reviews were consolidated before remediation:
1. **Internal adversarial audit** (4 parallel areas: HTTP/auth/WS, protocol/hub/mirror, POSIX/Windows OS & transfers, browser UI/alerts/build tooling) — 26 actionable findings (`IA-01`–`IA-26`) and 10 investigated/refuted candidates (`IR-01`–`IR-10`).
2. **External static scan (Daybreak)** — 2 Medium findings (`DB-1`, `DB-2`), 0 High/Critical.
3. **Independent static review** — 6 Medium (`M1`–`M6`), 19 Low (`L1`–`L19`), 13 Hardening notes (`H1`–`H13`), and 2 local checkout hygiene items (`Local-1`, `Local-2`).

No Critical or High findings were found by any reviewer.

## Summary of verdicts and remediations

### Batch 1 — Paste, terminal replies, alerts, and Web UI

| IDs | Area | Verdict | Fix |
| --- | --- | --- | --- |
| `DB-1`, `IA-01` | Paste control characters (`protocol.zig`, `hub.zig`, `keys.js`, `fuzz.zig`) | Remediated | `cleanPaste` (bridge + browser + `hub.pasteUpload`) strips all C0 controls except `\t`, `\n`, `\r`, plus `0x7f` (DEL), C1 (`U+0080..U+009F`), and BiDi overrides (`U+061C`, `U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`). Exhaustive unit + fuzz tests added. |
| `IA-16` | Multiline paste dialog preview (`app.js`) | Remediated | Raised `#mldlg` preview cap from 4 KB to 32 KB and normalized `\r\n`/`\r` to `\n` so CR-hidden commands are visually separated. |
| `IA-03`, `L4`, `L5`, `H4` | Terminal output-driven replies & OSC 8 links (`wterm-shim.js`, `app.js`, `keys.js`) | Remediated | Added synchronous `writing` guard in `wterm-shim.js`; suppressed `xterm.js` focus-reporting (`CSI ? 1004 h`) replies; stripped `DECXCPR`, `APC`, `PM`, `SOS` replies in `stripTerminalReplies`; gated OSC 8 `http:`/`https:` links behind an explicit confirmation dialog with full URL display. |
| `M5`, `IA-04`, `IA-07`, `IA-19`, `L9`, `L10`, `L11`, `L12`, `H5`, `H10` | Alert toasts, tracker, and queue (`alert.zig`, `hub.zig`, `app.js`, `app.css`, `keys.js`) | Remediated | Bridge: temporary parse arena (no retained JSON DOM), strict `creator_name`, BiDi/zero-width/U+2028..2029 stripping, per-terminal text-independent cooldown (1 escalation, `.clear` keeps `last_ms`), `max_global_alerts_per_sec = 16`, priority eviction, per-terminal queue coalescing with preserved `.clear`/reset, unknown-block filter, and `reset` on reconnect/drop. Browser: top-anchored distinct `.alert-toast` with fixed rweb framing, explicit `Open` button, 600 ms click guard, no auto-focus on toast switch (`openedFromAlert`), rAF coalesced renders, bounded `alertLastFire` (256), `JSON.stringify` alert keys, passive focus/mouse-motion alert-clear guard, and `cleanAlertText` on `renderInfo`/`drawDir`. |
| `IA-16`, `H6`, `H7`, `H9`, `H11` | Frontend robustness (`app.js`, `keys.js`) | Remediated | `pendingNew` 5s expiry + `viewGen` guard; `onXfer` hex-token + `dlPending` guard; `deriveRexChrome` `Object.hasOwn`/`Array.isArray` + contrast >= 2.2 fallback. |

### Batch 2 — Windows and POSIX OS, filesystem, and transfer security

| IDs | Area | Verdict | Fix |
| --- | --- | --- | --- |
| `DB-2` | Linux OverlayFS trust (`xfer.zig`) | Remediated | Removed `F.overlay` (`0x794c7630`) from `linuxFsIsLocal` so security-sensitive paths on OverlayFS fail closed (`error.UntrustedFilesystem`). |
| `M3`, `IA-05`, `IA-26` | Windows Rex named pipe (`pipe_win.zig`) | Remediated | `verifyPeerSid` verifies BOTH kernel pipe object owner SID via `GetSecurityInfo(SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION)` (current user or Administrators) AND `GetNamedPipeServerProcessId` token SID (with `READ_CONTROL`); `PipeServer` uses explicit `D:P(A;;GA;;;{sid})`; `PipeState` defers `gpa.destroy` until `in_flight == 0`. |
| `M4` | Windows `rweb ssh` defaults & doctor (`layout.zig`, `main.zig`, `doctor.zig`) | Remediated | `layout.tokenHostsFor` includes both listen port (`7696`) and tunnel port (`7700`) for TCP `rweb ssh`; Windows prints accurate TCP single-user warning; `doctor.zig` probes HTTP GET headers (`X-Frame-Options: DENY` + `Content-Security-Policy: default-src 'none'`) before claiming a bridge is listening. |
| `IA-02`, `IA-09`, `IA-10`, `IA-11`, `IA-17`, `IA-24`, `H1`, `H2`, `H13` | Windows & POSIX security primitives (`win_sec.zig`, `proc_win.zig`, `sys_win.zig`, `sys.zig`, `fsparse.zig`, `xfer.zig`, `protocol.zig`, `hub.zig`) | Remediated | `win_sec.zig`: PowerShell quoting doubles `'` and `U+2018..U+201B`; `isReservedDeviceName` catches `CONIN$`/`CONOUT$`, `COM`/`LPT` + `¹²³`, ADS `:`, trailing dots/spaces; `walkAncestors` rejects `subst` drives and invalid component chars; exhaustive ACE switch + `IsValidSid`/`GetLengthSid` bounds + `FILE_EXECUTE`/`FILE_READ_ATTRIBUTES`; Medium integrity label `S:(ML;;NWNRNX;;;ME)`; `.exe` required in `checkedProgram`. `proc_win.zig`: suspended spawn + fail-closed Job Object + `thread_handle` close + single close after watchdog joins. `sys_win.zig`: handle-relative `NtOpenFile` + `NtSetInformationFile(.Link)`. POSIX: `fsparse.parseMountInfoLine` uses `splitScalar(' ')`; Linux default ACL stripping (`system.posix_acl_default`) + verification; macOS `read_extattributes` / `write_*attributes` ACL masks; `xfer.Registry` uses `io.randomSecure`; `safeName` prefixes leading `-`; `protocol.pathField` rejects `\\`/`//` UNC paths; `openUploadDir` rejects unsafe chars; Windows `icacls` `Fix:` uses `powershellQuoteInto` and SIDs `*S-1-5-18`/`*S-1-5-32-544`. |

### Batch 3 — HTTP, Auth, WebSocket, Hub, and Mirror

| IDs | Area | Verdict | Fix |
| --- | --- | --- | --- |
| `L1`, `IA-12` | Token & cookie rate limiting (`access.zig`, `server.zig`) | Remediated | Direct header/query attempts are gated on `limiter.isExhausted` before `constantTimeEql` (blocking unlimited brute force while keeping valid cookies working); wrong cookies on non-login paths count against a separate `cookie_limiter` (`max_cookie_failures = 30`); `checkToken` scans all `Cookie` headers with a 4-value cap (`max_cookie_token_checks = 4`). |
| `L2`, `IA-12` | Cookie `Secure` attribute & `/s/<id>/?token=` (`server.zig`) | Remediated | Derived `; Secure` strictly from `access.pageScheme(cfg) == .https` (removed `behindHttps` `X-Forwarded-Proto` trust); redirected `/s/<id>/?token=...` with `303 See Other` to `/s/<id>/` stripping `?token=` from the URL bar/history. |
| `IA-20`, `IA-23`, `IA-25`, `L13`, `IA-06`, `IA-13`, `IA-22`, `H3`, `H8` | HTTP/WS server hardening (`access.zig`, `assets.zig`, `cli.zig`, `main.zig`, `server.zig`) | Remediated | Loopback/link-local `X-Forwarded-For` refused as `own_address`; `single_headers` includes `Upgrade`/`Sec-WebSocket-Key`/`Sec-WebSocket-Version`; strict RFC 9110 `Accept-Encoding` `q=` parsing; distinct `-gz` ETag; `Expect: 100-continue` suppressed until upload auth/size pass; RFC 9110 header validation + CL+TE rejection; strict RFC 6455 WS upgrade validation on `/ws` and `/labws`; plain HTTP write watchdog; `labSession` liveness/rate limits; `viewerSession` 256 KB arena cap + `Clean` debug logs + `1007` UTF-8 close; 30-min transfer duration cap; refusal log rate limit; `startBound`/`stop`/`handleConn` teardown fixes; `max_token_len = 256`; absolute path checks on secret/socket CLI flags; `defer releaseListener()` + `StopSocket.dir_fd` reset. |
| `L3`, `IA-08`, `IA-14`, `IA-21`, `IA-22` | Rex WebSocket, transfer, mirror, rex1 (`ws.zig`, `transfer.zig`, `mirror.zig`, `rex1.zig`) | Remediated | Control frames excluded from `max_frames_per_message` and `max_len`; UTF-8 validation on `.text` frames; strict `Conn.upgrade` status/header-count/subprotocol checks; `transfer.Stream.next` skips 0-byte binary frames (bounded) and fails on non-binary frames; `mirror.zig` checks `decoded.terminal orelse error.BadSnapshot`; `rex1.zig` validates theme hex colors, `scheme`, `palette`, and `resize.owner` length. |
| `L6`, `L7`, `IA-15`, `IA-21`, `IA-25`, `H3` | Hub lifecycle & rate bounds (`hub.zig`, `xfer.zig`) | Remediated | `minInt` rate-window init; `xfers.hasCapacity` pre-check before `downloadBegin`; observer attached only after `Terminal` init / under `t.tmu` swap; `RedrawTooLarge` keeps terminal open and subscribed so `fit` works; unchanged-tree broadcast skip + `attached` pruning; supervisor 64-event batch drain; stack-buffered `eventTypeBuf`; `closeTerminalLocked` bumps `view_gen` + revokes uploads; exhaustive `Kind` switches + `.exited` coalescing. |

### Batch 4 — Build, scripts, and launchd packaging

| IDs | Area | Verdict | Fix |
| --- | --- | --- | --- |
| `M6` | World-writable `zig-pkg/` (`build.zig`, `upstream-intake/SKILL.md`) | Remediated | `build.zig` locks local `zig-pkg/` to `0700` and strips group/world write bits (`go-w`) on POSIX fetches (Zig 0.17 extracts tarballs with `0666`/`0777`), refusing the build if any entry cannot be repaired; `upstream-intake` skill uses private `mktemp -d` (`0700`) clones. |
| `L8`, `L14`, `L15`, `IA-18`, `H12` | Release, vendor, upstream scripts & launchd (`release.sh`, `packaging.sh`, `rebuild.sh`, `upstream-check.sh`, `local.rweb.plist`) | Remediated | Pinned `rweb-release` Ed25519 pubkey in `release.sh` and `packaging.sh` (test overrides require `RWEB_TEST_SIGNERS=1`); validated `version`/`want` format; `upstream-check.sh` uses `mktemp` + `trap`; `rebuild.sh` adds curl timeouts, JSON `dist.integrity` parsing, tar member/path validation, and refuses to unpack/run unpinned packages; added `<key>Umask</key><integer>63</integer>` to `contrib/launchd/local.rweb.plist`. |

### Batch 5 — Public hygiene, governance, and documentation

| IDs | Area | Verdict | Fix |
| --- | --- | --- | --- |
| `M1`, `M2` | Public history & signing procedure (`repostate/machine.json`, `context-map.md`, `packaging/README.md`, `docs/PLAN.md`) | Remediated (forward-only per owner decision) | Published tags `v0.1.1`–`v0.3.1` kept immutable for Homebrew/AUR provenance; redacted operational signing vault/agent/key details on `HEAD` to `"signed with a key the owner approves per signature"`; expanded `repostate/machine.json` `forbidden_public_patterns` with generic leak regexes; purged local `.git/refs/codex/*` and reflogs. *(Note: `v0.1.1` tagger email is refuted as a leak because `README.md` intentionally publishes the maintainer email.)* |
| `L16`, `L17`, `L18`, `L19` | `SECURITY.md`, `repostate`, docs (`SECURITY.md`, `repostate/`, `.githooks/commit-msg`, `AGENTS.md`, `README.md`, `docs/user-guide.md`, `docs/vendored-browser-code.md`) | Remediated | Added root `SECURITY.md`; bound `repostate` approval receipts to `head_sha`/`tree_sha` with 24h TTL and added `.githooks/commit-msg` (attribution + `<area>: <change>`); stripped personal control-plane names from `repostate/repostate.py`, `repostate/cluster.json`, and `AGENTS.md`; updated docs for Windows `rweb ssh`, `0.4.0` features, and `wterm` `0.6.1`. |

### Refuted / Explained items (no code change required)

- **`IR-01`–`IR-10` (internal false positives verified safe):**
  - `server.zig` `req.head.target` control-byte/header injection (`targetIsClean` + `writeQueryPart` percent-encoding already block raw injection).
  - `hub.zig` viewer/terminal lock order (`Hub.mu -> Terminal.tmu -> Mirror.mu -> Terminal.vmu -> Viewer.mu` is strictly upheld).
  - `xfer.zig` POSIX symlink/TOCTOU on upload finalization (directory fds opened with `O_NOFOLLOW` + `openat`/`linkat` prevent path swap).
  - `access.zig` `Tailscale-Funnel-*` bypass (prefix match catches entire header family).
  - `app.js` XSS via terminal metadata/theme/alerts (`textContent` only, zero `innerHTML`, strict `default-src 'none'` CSP, `deriveRexChrome` validates hex RGB).
  - `ws.zig` server-to-client masking / client-to-server unmasked frame smuggling (RFC 6455 §5.1 strictly enforced).
  - `rex1.zig` nonce forgery by terminal output (64-bit random per-stream nonce from Rex; splitter falls back to plain output on mismatch/overflow).
  - `update.zig` MITM/redirect SSRF (HTTPS-only hardcoded GitHub API host, redirects disabled, 64 KiB cap, 10 s timeout).
  - `v0.1.1` tagger email (`M1` sub-item): `README.md` intentionally publishes the maintainer email per `AGENTS.md`.
  - `rweb tailscale` on macOS/Windows backend secret visibility & `rweb ssh` on Windows TCP listener: documented single-user host trade-offs (Tailscale Serve lacks unix-socket upstream on macOS/Windows; Windows `rweb ssh` uses exclusive loopback TCP).

## Verification

- `zig fmt --check src build.zig tools`: pass
- `zig build web-test`: 50/50 pass
- `zig build test -Doptimize=ReleaseSafe --test-timeout 60s`: pass (all rex, bridge, and fuzz unit tests; 136 hub OOM rounds)
- `zig build fuzz -Doptimize=ReleaseSafe --fuzz=100K`: pass across all fuzz targets (0 crashes; `parseHeader` 1,505,091 runs; caught and fixed `.close` frame payload assertion in `src/fuzz.zig` after control frames were exempted from data `max_len`)
- `sh tools/upstream-check.test.sh` (9/9 ok) and `sh tools/release-base.test.sh` (pass, 1 root-only skip): pass
- `python3 repostate/repostate.py verify` + `guard pre-commit` + `guard commit-msg`: pass
- Native Windows 11 live test (`x86_64-windows-gnu` `ReleaseSafe` run on `windows-box`):
  - `test.exe` (Rex): 131 passed, 9 skipped (live/measure), 0 failed (verified `pipe_win.verifyPeerSid` kernel owner SID + server PID check and explicit user SID DACL)
  - `rweb-bridge-test.exe` (bridge): 242 passed, 28 skipped (POSIX-only/bench), 0 failed (verified `S:(ML;;NWNRNX;;;ME)` mandatory labels, `proc_win` suspended Job Object, `sys_win.linkAt` `NtSetInformationFile` including 24-byte minimum `FILE_LINK_INFORMATION` length for 1-char names, `win_sec`, and `doctor`)
