# Security review: 0.6.0 pane operations and transfer changes (2026-12-06)

The review required before 0.6.0 ([plan-0.6.0.md](plan-0.6.0.md)), covering the new browser surface
added since the 0.5.0 split-layout review ([security-review-2026-12-05-split.md](security-review-2026-12-05-split.md)):
seven pane and floating-layer messages, floating-layer tree metadata, opt-in focus following, and the
upload-disconnect rule change (A4).

## What is new

| Surface | What it does | Where |
| --- | --- | --- |
| `move_pane {session, block, anchor, side}` | Move a block next to `anchor` within one session (`session.move_block`; also docks floating panes) | `protocol.zig`, `hub.zig` `manage`, `api.zig` `moveBlock` |
| `swap_panes {session, block, other}` | Swap two placed blocks within one session (`session.swap_blocks`) | `protocol.zig`, `hub.zig` `manage`, `api.zig` `swapBlocks` |
| `move_tab {session, window, before?}` | Reorder a window within one session (`session.move_window`) | `protocol.zig`, `hub.zig` `manage`, `api.zig` `moveWindow` |
| `float {session, block, bounds?}` | Float a tiled pane into a new floating layer (`session.float_block`) | `protocol.zig`, `hub.zig` `manage`, `api.zig` `floatBlock` |
| `layer {session, block, action}` | `raise`, `minimize`, or `restore` the floating layer holding `block` (`session.raise_layer`, `session.set_layer_state`) | `protocol.zig`, `hub.zig` `manage`, `api.zig` |
| `place_layer {session, block, bounds}` | Move or resize the floating layer holding `block` (`session.resize_layer`) | `protocol.zig`, `hub.zig` `manage`, `api.zig` `resizeLayer` |
| `float_new {session, window?, bounds?}` | Start a new floating shell layer (`session.new_layer`) | `protocol.zig`, `hub.zig` `manage`, `api.zig` `newLayer` |
| Tree frame `layers` + `y` | Each window's non-empty floating layers (`i`, `b`, `m`) and each pane's layer index `y` | `rex/view.zig`, `hub.zig` `treeWindows` |
| Opt-in `Follow Rex focus` | Page opens the pane focused in another Rex client unless the user typed in the last second | `web/keys.js` `followFocusDecision`, `web/app.js` |
| Upload on WebSocket drop (A4) | Keep an in-flight upload PUT running when the WebSocket drops; bridge saves unpasted (`pasted: false`) | `server.zig` `serveUpload`, `web/keys.js`, `web/app.js` |

Unchanged and relied on: WebSocket Origin check, Tailscale Serve / token authentication, 64 KiB text
frame limit, 200 messages/second flood cap, single-use upload tokens, safe upload naming, and `textContent`
for every untrusted string.

## Findings

| Id | Finding | Severity | Verdict |
| --- | --- | --- | --- |
| P1 | Cross-session or forged IDs in pane/tab/layer operations could target blocks or windows outside the named session, or operate on tiled layers as floating | Medium | Designed out: `hub.zig` `manage` fetches `api.view(session)` for every one of the 7 messages and verifies every referenced block/window belongs to that session, `float` requires a tiled layer, and `layer`/`place_layer` require a floating layer. Covered by hub tests. |
| P2 | Exposing raw Rex `layer_id`s to the browser would let a client target arbitrary layers or close a whole multi-pane layer invisibly | Medium | Designed out: browsers never pass `layer_id` (layers are named by a `block` inside them; the hub resolves `layer_id` from `session.view`), and no `close_layer` message exists (`protocol.zig` refuses it as `UnknownType`). Panes close one at a time. |
| P3 | Arbitrary floating-layer `bounds` (`NaN`, `Infinity`, negative, zero-size, or outside `[0, 1]`) could produce broken layouts or Rex errors | Low | Fixed: `protocol.zig` `optBounds` requires 4 finite numbers with `x >= 0`, `y >= 0`, `w >= 0.05`, `h >= 0.05`, `x + w <= 1.0 + 1e-9` (clamped into `[0, 1]` before forwarding to Rex so IEEE-754 edge sums like `0.28 + 0.72` never fail). Fuzz corpus updated. |
| P4 | Rate limiting, observe mode, and pane-socket isolation for the 7 new commands | Medium | Checked: all 7 are in `.work` (8/s per viewer), refused in observe mode (`read-only`), and refused on pane sockets (`paneAllows` exhaustive switch, no `else`). `float_new` always uses `com.superlogical.terminal.shell`, never a client-supplied flavor. Covered by hub tests and OOM `oneOfEach`. |
| P5 | `Follow Rex focus` could divert keystrokes into a newly focused pane or cause focus echo loops | Medium | Designed out: off by default (`followFocus` setting); ignores echoes of the page's own `focus_block`/`focus_window`; guards active typing for 1,000 ms after any outgoing key/text/paste (shows a notice instead of switching); calls `openBlock` without echoing focus back. Terminal output cannot change Rex focus. |
| P6 | Live check of `focus_block` on a minimized floating layer (plan C3) | Info | Checked live on Rex revisions 24 and 31: `session.focus_block` succeeds and un-minimizes the layer. Consistent with `focus_block` already being `.work`, refused in observe mode and on pane sockets. |
| P7 | Saving an upload body whose viewer left mid-PUT (A4) | Low | Accepted: the one-time token was issued to an authenticated non-observing viewer on that terminal and validated before reading the body; the saved file uses the same size cap, safe name, and locked `.part` file; `pasteUpload` is still gated on `mayUpload` / `view_gen`, so the path is never typed into a different view (`pasted: false`). |
| P8 | Floating layer frames, chips, and move-pane menu render Rex labels | Low | Checked: every label in `.fchip`, `.phdr`, `buildMovePaneMenu`, and `followRexFocus` notices is written via `textContent` / `createTextNode`, never HTML. |
| P9 | Tree frame growth from `TreeWindow.layers` | Low | Checked: bounded by `view.max_windows` (64) × `view.max_layers` (16) and `view.max_panes_per_view` (512); empty floating layers are omitted. |

## Checks

- `zig build test` (Debug and ReleaseSafe), `zig build fuzz -Doptimize=ReleaseSafe` (18 targets including new protocol seeds)
- `REX_SOCKET=... zig build test -Doptimize=ReleaseSafe` against live Rex revision 24 (`desktop-mac`) and `zig build rex-test -Doptimize=ReleaseSafe` against live Rex revision 31 (`linux-box`, 140/140 pass, 3 skip), both including `live: C2/C3`
- Simulator checks against ReleaseSafe test bridges and scratch Rex servers: iPhone simulator (Mobile Safari), iPad simulator (Mobile Safari live split, stacked floating layers, raise, resize, minimize/restore, tab drag), and Android emulator (Chrome phone C2/C3/C4 menus plus A4 throttled 16 KB/s upload across mid-PUT WebSocket drop)
- `node --test tests/web/keys.test.mjs` (72/72 passing)
- `zig build -Dtarget=x86_64-windows-gnu` and `zig build bridge-test-bin -Dtarget=x86_64-windows-gnu`
- `zig fmt --check src build.zig tools`
