# Security review: the split layout and three views (2026-12-05)

The review the plan asks for before 0.5.0 (docs/split-layout.md, step S7), of what 0.5.0 adds to the
surface since round 8: six browser messages, a second kind of WebSocket per page, a larger tree frame and
higher connection caps. Each item was checked against the code; the fixes are in the same change as this
record.

## What is new

| Surface | What it does | Where |
| --- | --- | --- |
| `focus_block`, `focus_window` | Move Rex's focus when a pane or tab is picked | `hub.zig` `manage` |
| `peek` | The last lines of any terminal as text, for the phone switcher's thumbnails | `hub.zig` `sendPeek`, `peek.zig`, `Api.textTail` |
| `pane` | Make a connection a pane socket for good | `hub.zig` `paneAllows`, `Viewer.pane` |
| `split` | `session.new_split`: a shell right of or below a pane | `hub.zig` `manage`, `Api.newSplit` |
| `resize_split` | `session.resize_pane`: move a border | `hub.zig` `manage`, `Api.resizePane` |
| `size_pane` | `com.superlogical.terminal.resize` without `own`: size one terminal | `hub.zig` `manage`, `Api.resize` |
| Tree frame `windows` | Each session's windows, panes, rects and splits | `rex/view.zig`, `Hub.treeWindows` |
| Caps | 64 WebSockets (was 32), 128 connections (was 64) | `server.zig` `Options` |
| Page | Pane views (one wterm and one socket per visible pane), border handles, the phone views | `web/app.js` |

Unchanged and relied on: every WebSocket, pane sockets included, goes through the same upgrade (Origin
check, the Tailscale Serve identity or the token, the per-connection message cap of 200 a second, the
silence and write deadlines). The page's token is a cookie by the time a pane socket opens.

## Findings

| Id | Finding | Severity | Verdict |
|----|---------|----------|---------|
| S1 | The tree frame's size was bounded only by the product of the view bounds (64 windows × 16 layers × 64 panes per session), tens of MB for a Rex that answered at the limits | Medium | Fixed: `view.max_panes_per_view = 512`; an answer past it is `BadShape` and that session's `windows` is `null` (the page then groups terminals as before). Test: "more panes in one answer than max_panes_per_view is refused" |
| S2 | A pane socket could have sent anything a page can (typing, management, transfers) | Medium | Designed out: `pane` is one-way, set under both locks; `handle` refuses every message `paneAllows` does not list (`open`, `close_view`, `redraw`, `pane`, `ping`), an exhaustive switch; no tree or alerts are queued for it. Test: "a pane socket shows its terminal and takes nothing else" |
| S3 | The page's thumbnail cache and pane-size map kept entries for terminals that were closed | Low | Fixed: both are pruned on every tree frame |
| S4 | `peek` reads any terminal, not only the one open | Accepted | Same reach as `open`, which shows any terminal to the same person; the text is cleaned of controls (`peek.zig`, fuzzed) and bounded (2 KiB read, 24 lines); a read (16 a second per socket); refused on pane sockets |
| S5 | `focus_*`, `split`, `resize_split`, `size_pane` change the owner's Rex layout | Accepted | Work class (8 a second per socket), refused in observe-only mode and on pane sockets; Rex's own errors are passed back; `resize_split` takes only a ratio in [0.05, 0.95] between two different blocks; `split` starts only Rex's shell flavor; `size_pane` takes columns and rows within the protocol's bounds and never `own`, so Rex ignores it for a block another client owns |
| S6 | Raising the caps lets more mirrors exist at once (about 2.2 MiB each, S0's measurement) | Accepted | 64 sockets on different terminals is about 140 MiB, against 70 MiB before; a page opens pane sockets only for panes on screen in a live split (at most 7 beyond its own) |
| S7 | A pane view's wterm could answer terminal queries or take the keyboard | Checked | The shim drains every host response (as for the main terminal); the view's `onData` is a no-op, its input box read-only and out of the tab order, and focus that lands in it is given back |
| S8 | Pane sockets reconnect forever while their view exists | Accepted | Backoff from 0.5 s to 8 s; the view and its socket close when the pane leaves the screen, the window changes or the split stops being live |
| S9 | Labels from Rex (window, pane) reach new places in the page | Checked | Set with `textContent` everywhere (headers, placeholders, rows, switcher cards, thumbnails) |

## Checks

`zig build test` (exit 0; the new hub and view tests), `zig build web-test`, 200,000 runs each of the
browser-protocol and peek fuzz targets, `zig build rex-test` against this Mac's Rex (revision 24). A run
against revision 31 on Linux is recorded in docs/split-layout.md when done.
