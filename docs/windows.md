# Native Windows development

The first Windows build is a standalone smoke fixture. It uses rweb's browser UI, HTTP and
WebSocket server, terminal mirror and Rex control and data clients. A synthetic Rex in the same
process seeds one terminal and echoes input. Both network listeners bind to kernel-assigned
ports on `127.0.0.1`. The browser uses rweb's random sign-in token and Origin check. The
synthetic Rex connection has a separate random token that stays in the process.

## Build and run

Cross-build the x64 console executable with the repository's pinned Zig:

```sh
zig build windows-smoke -Dtarget=x86_64-windows-gnu -Doptimize=ReleaseSafe
```

In a Windows console, run `rweb-windows-smoke.exe` from `zig-out/bin`, then open the loopback URL
printed in the console. Select the synthetic terminal, type a few characters, and confirm the
echo. Use the terminal's fit command to resize, and reload the page to check that it restores the
terminal. Press Ctrl+C in the console to stop the fixture. It runs directly on Windows with the
built-in synthetic Rex.

The same checkout can run the end-to-end protocol test on Windows or macOS:

```sh
zig build windows-smoke-test -Doptimize=ReleaseSafe --test-timeout 60s
```

The test checks the page's token requirement and WebSocket Origin check, opens a terminal, reads
the snapshot, sends input and opens a new browser connection to recover the echoed text.

## Verification

On 2026-12-02, the x64 fixture cross-built on macOS with Zig 0.17.1 and libghostty-vt
`vt-1.0.2`. The protocol test also compiled for Windows x64. Its Windows run is pending.
Synthetic Rex spoke API revision 18.

On macOS, `zig build test windows-smoke-test web-test -Doptimize=ReleaseSafe --test-timeout 60s`
passed. The final run reported 383 Zig tests passed and 13 skipped, with the parser suite cached.
All 47 web tests passed. In headless Chrome against the macOS build, the session appeared in the
list, the browser rendered its snapshot and echoed keyboard input, a viewport resize triggered a
terminal resize with automatic fit enabled, and a page reload restored the terminal and its text.

## Live Rex

Native Rex integration starts with the beta's supported local API and peer authentication.
Record the beta version and API revision and check how a native client discovers the endpoint
and verifies the server's Windows identity. Then connect both the control channel and terminal
stream, and verify PowerShell output, Unicode, input, resize and reconnect in a disposable
`rweb-test-` session. That run is the gate for Windows packaging, login startup, remote access
and file transfer work.

The fixture is installed by its own build step. Production builds and releases continue to
target Linux and macOS.
