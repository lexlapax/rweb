<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/lockup.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo/lockup-light.svg">
    <img alt="rweb" src="assets/logo/lockup-light.svg" width="253" height="80">
  </picture>
</h1>

**A web client for [Rex](https://www.superlogical.com/rex), the terminal multiplexer, for when you are
away from your Rex machines.** Open your Rex sessions in a phone, tablet or laptop browser, answer a
waiting prompt, run a quick command, and go. Not affiliated with Superlogical.

<p align="center">
  <img src="assets/screenshots/desktop.png" alt="rweb in a desktop browser: Sessions sidebar, live split window, and Terminal alert toast" width="600">
  &nbsp;
  <img src="assets/screenshots/phone.png" alt="rweb on a phone: terminal, pane switcher pill, and touch key row with arrow joystick" width="200">
</p>

More screenshots: [phone list](assets/screenshots/phone-list.png), [switcher](assets/screenshots/phone-switcher.png),
[tablet](assets/screenshots/tablet.png), [light theme](assets/screenshots/desktop-light.png), [menu](assets/screenshots/menu.png).

## What it does

- **Three views (phone, tablet, desktop):** the phone view mirrors Rex for iOS (session list, pane pill,
  switcher with live thumbnails, swipes, touch key row with `Esc`/`^C`, `Enter` + modifiers, and arrow
  joystick); tablet and desktop draw live split windows and floating layers where every pane stays legible.
- **Full pane & window control:** create, rename, split, resize, move, swap and close panes; reorder tabs;
  float, raise, move, resize, minimize (to chips), restore and dock floating panes; opt-in `Follow Rex focus`
  with an active-typing guard.
- **Live awareness:** live Rex theme sync (with dark/light presets), running program/folder/ports, and
  waiting-for-input alerts (badges, background toasts, optional chime and browser notifications) across
  all sessions.
- **Optional file transfer:** download files from the Rex machine or upload into one private folder
  (`--enable-file-transfer`, off by default).
- **Private by design:** one static binary per machine, talking only to Rex's local socket/pipe and
  reached through Tailscale Serve (your own Tailscale login) or an SSH tunnel (random token).

## Quick start

Requires Rex (`0.1.0-preview.25`–`preview.27`, API revisions 18–31) on Linux (x86-64), macOS (Apple
silicon), or Windows (x86-64).

**Install:**

- **Homebrew (macOS / Linux):** `brew tap lexlapax/rweb && brew trust lexlapax/rweb && brew install rweb`
- **Arch Linux (AUR):** `yay -S rweb-bin`
- **Windows (winget, once published):** `winget install lexlapax.rweb`
- **Signed release archives:** download from GitHub Releases and verify `SHA256SUMS.sig` against the
  pinned signing key (`tools/release-signers`):
  ```text
  rweb-release namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB0wc9eAtN/xCGWv2pru3OpgCrJd6mUNNxhHU7ht0RdW
  ```

**Run behind Tailscale:**

```sh
rweb tailscale
```

`rweb` sets up its private config and prints the single `tailscale serve` line to run once (`sudo` on
Linux), plus the `https://<machine>.<tailnet>.ts.net:12443/` URL to open from another device. For SSH
tunnels (`rweb ssh`), boot services (`systemd` / `launchd` / `brew services`), Windows setup, and
`rweb doctor`, see the **[User guide](docs/user-guide.md)**.

## How it works

```mermaid
flowchart LR
  B["Phone, tablet<br/>or laptop browser"] -- "HTTPS + WebSocket" --> T["Tailscale Serve<br/>(or an SSH tunnel)"]
  T --> R["rweb<br/>authenticates & mirrors"]
  R -- "Rex local API<br/>(unix socket / named pipe)" --> X["Rex server"]
```

`rweb` runs as your user next to Rex, mirrors viewed terminals into [libghostty-vt](https://ghostty.org)
so reconnecting browsers get an exact redraw, and embeds the entire web page in the binary. Details:
[docs/architecture.md](docs/architecture.md).

## Security

`rweb` never listens on the network. Behind Tailscale it accepts only your Tailscale login, refuses Funnel
and same-host requests, enforces host and `Origin` (scheme, host, port) checks, and verifies strict local
filesystem ownership/permissions/mounts for all secrets, sockets, uploads and `tailscale`. Paste input
strips control/BiDi escapes, terminal query replies are suppressed, and OSC 8 links require confirmation.

See [SECURITY.md](SECURITY.md) for the threat model, vulnerability reporting and signature verification,
and [docs/README.md](docs/README.md) for all pre-release security reviews (through
[0.6.0](docs/security-review-2026-12-06-060.md)) and the [Zig idiom audit](docs/zig-idiom-audit-2026-11-26.md).

## Building from source

Requires [Zig](https://ziglang.org) 0.17.1:

```sh
zig build -Doptimize=ReleaseSafe     # build zig-out/bin/rweb (plain `zig build` is Debug)
zig build test                        # unit tests (REX_SOCKET=<path> adds live Rex tests)
zig build web-test                    # browser logic tests (Node)
zig build fuzz --fuzz=1M              # fuzz parsers (or tools/fuzz-long.sh for all 18 targets)
tools/release.sh [COMMIT]             # reproducible signed release archives
```

## Documentation

| | |
| --- | --- |
| [User guide](docs/user-guide.md) | Install, Tailscale / SSH setup, services, using the page, file transfer, `rweb doctor`, all options |
| [Architecture](docs/architecture.md) | Components, diagrams, request checks, browser protocol, source layout, pinned versions |
| [Changelog](CHANGELOG.md) | Release history (current: **0.6.0**) |
| [Security policy](SECURITY.md) | Vulnerability reporting, threat model, release signature verification |
| [All documents](docs/README.md) | Security reviews, Zig audit, design plans, phase records |
| [Third-party notices](THIRD-PARTY-NOTICES.md) | Embedded libraries and licences |

## About this project

I built rweb for my own workflow across machines joined by Tailscale, reusing the Rex ecosystem
(`libghostty-vt`, Rex's protocols, and Zig) to keep it small and plain. If Superlogical, or anyone else,
comes up with something better, I may pause or stop work on it.

I built it with AI coding assistants rather than writing each line by hand: Anthropic's Claude,
OpenAI's Codex and Google's Antigravity wrote, tested and reviewed the code and helped prepare the
releases, under my direction. The design decisions and the responsibility for the result are mine, and
[docs/README.md](docs/README.md) lists the reviews and checks it went through.

rweb is a one-person project: pull requests are not taken, forks are welcome, and issues are for bug
reports only (see [CONTRIBUTING.md](CONTRIBUTING.md)). Thank you to Superlogical for Rex (rweb does not
use Rex's logo, by Superlogical's request).

Maintainer: Sandeep Puri <lexlapax@gmail.com> · [MIT Licence](LICENSE).
