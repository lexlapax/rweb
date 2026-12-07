# Plan for 0.6.0 (2026-12-06)

The owner's scope (2026-12-06), from the open items in [PLAN.md](PLAN.md):

- **Load and stress testing: dropped.** rweb is a personal tool for one or two people; it is not a
  multi-user service.
- **The Zig audit's leftovers: analyse, then fix.**
- **The pane features 0.5.0 left out: analyse, then build.**
- **File transfer edge cases: analyse, plan, report, then fix.**

The analysis (2026-12-06, read from the code at `4164a5e`; Rex's own document at revisions 24 and 31) is
summarised in each part below. Steps are done in order within a part; the parts are independent. Each step
ends with its tests passing (`zig build test` in Debug and ReleaseSafe, the web tests) and is recorded in
the handoff; live checks use only `rweb-test-` sessions and a scratch Rex server. A security review of the
new browser messages (part C) comes before the release.

## A. File transfer

What already holds (checked, no change): two bridges sharing one upload folder (random part names created
exclusively, each part file locked while written, the start-up sweep removes only part files it can lock,
final names by a hard link that never replaces, so a race gives the loser `name (1).ext`); a crash or power
cut (the file and the folder are flushed before success; only a random `.part` file in `.rweb-partial/` can
be left, swept at the next start); memory and descriptors per transfer; transfers do not use viewer places;
a download continues across a WebSocket drop.

| Step | Problem (scenario) | Fix | Tests | Size |
|---|---|---|---|---|
| A1 ✓ | The 101st upload of one name fails after the whole file arrived: names stop at `a (99).ext`, then 500 "no free name" (`server.zig` upload naming). iOS names many photos `image.jpg`. | After the numbered names, `stem-<8 random hex>.ext`, still linked without replacing. | Temp folder with 100 taken names: the upload lands under the random name. | S |
| A2 ✓ | A large transfer on a slow link is cut at the fixed 30-minute cap (256 MB needs ~145 KB/s). | Cap per transfer: `max(30 min, size / 32 KiB/s)`; the idle cut still stops trickling clients. | Wire test with small limits: a steady slow body finishes when its size allows, is cut when not. | S |
| A3 ✓ | The idle cut counts progress per full 64 KiB read, so a link under ~2.2 KB/s is cut while bytes flow. | Touch progress on every read (`peekGreedy(1)` directly into the 64 KiB body buffer). | Wire test: 1 KiB chunks spaced past the idle limit complete. | S |
| A4 ✓ | A WebSocket drop on a slow uplink (the page closes it after 8 s without pings, which queue behind the upload) aborts the upload in flight and reports "you switched terminals"; the bridge would also refuse the finished body (new viewer id). Nothing is saved. | Page: keep the upload in flight on a WebSocket close; drop only queued items with an honest message. Bridge: save a body whose page reconnected meanwhile, unpasted (`pasted:false`); the path is still typed only into the view that asked. Changes the documented rule "nothing is saved when the page leaves mid-upload" to "the file is saved, not pasted". | Fake-server wire test: viewer gone mid-body, file saved, not pasted; web test: `onclose` keeps the upload; Android emulator (Chrome, 16 KB/s uplink) verified mid-PUT WebSocket drop saves unpasted and drops queued item. | M |
| A5 ✓ | Windows: a second bridge's start-up sweep can unname a just-created part file (the lock comes after creation; the POSIX `nlink` re-check is skipped on Windows), so a finished upload fails with 500. Nothing is corrupted. | After the lock on Windows, check the file is not delete-pending / still linked (`sys_win.fileIsLinked`); retry with a new name. Correct `docs/file-transfer.md` ("byte-range lock", not "exclusive share mode"). | Windows test of the re-check (cross-compiled here; run on the Windows machine). | S |
| A6 ✓ | A refusal sent before the body is read (429, 403, 413) reaches the page as a bare network error: "Upload failed", no reason, no retry. | On status 0 or 429 the page asks again through the existing refused-retry path. | Web test of the retry path. | S |

## B. Zig audit leftovers ([zig-idiom-audit-2026-11-26.md](zig-idiom-audit-2026-11-26.md))

| Step | Now | Change | Tests | Size |
|---|---|---|---|---|
| B1 ✓ | F5: a Rex event is parsed into a `std.json.Value` in `control.zig` (only for `type`, `seq`, `event_dropped`), thrown away and copied; parsed again in the hub for its name (`eventTypeBuf`), and a third time for alerts (`alert.parse`). | Parsed once: `Event.server` carries `{seq, name, parsed, cost}`; std-only `src/rex/event.zig` names events; `alert.fromValue` takes the tree; hub name parser removed. Charges `parsed.arena.queryCapacity()` against event queue byte budget. | Control ring/budget tests adapted; name test moved to `event.zig`; `fuzz event.classify` added; `Control.dispatch` passes `checkAllAllocationFailures`; ReleaseSafe measured: tree event 11→5 allocs (5,716→2,781 B), alert event 18→7 allocs (19,452→6,507 B). | M |
| B2 ✓ | F23: the Rex input queue drains an `ArrayList` with `orderedRemove(0)` (O(n²) over a 4,096-item backlog). | `std.Deque`. The control event ring (already O(1)) may follow after B1; the viewer frame queue and the transfer wait list stay (filters and removal from the middle). | A full 4,096-item backlog drains in order. | S |
| B3 ✓ | F24: about 58 sleeps in tests. Some are legitimate (live Rex waits, bench pacing, tests of timeouts); about 20 poll a condition; about 10 sleep to let another task get into position (racy). | Added `Fake.cond` + `waitUntil` + `holdNext`/`waitHeld`/`releaseHeld`, `Silent.waitAccepted`, `Capture.cond`, and `Recorder.entered`; converted polling and racy test sleeps across `rex/` and `bridge/`; fixed `control.zig` half-close flake; kept legitimate timeout/pacing/live sleeps. | Full ReleaseSafe suite run repeatedly; steady. | M |
| B4 ✓ | No long fuzz run has been done; there are 18 targets (the audit originally listed 10, plus 7 added later and `event.classify` in B1). | Added `tools/fuzz-long.sh` (logged, persistent cache, per-target timeouts, 30 s heartbeats); ran all 18 targets in `ReleaseSafe` (`--iters 10000 --splitter-cap 2000`). Results recorded in the audit. | 18/18 targets passed, 0 crashes (256 s). | S + machine time |
| B5 ✓ | `error_tracing`: measured (+6 % size, no CPU change), not enabled; releases are stripped, so a trace would show bare addresses. | Closed: off while releases are stripped. | None. | S |
| B6 ✓ | The audit's summary table still says "fix needed" for items it fixed; item 37 (`Data` as a filler name, the test double exported from `rex/root.zig`) and item 38 (functions over 70 lines; `main` is 106) are open; the Ghostty log filter is unverified in a running bridge. | Updated the table; renamed `Data` to `TerminalStream` and moved `fake.zig` out of `rex/root.zig` into test-only `src/rex_fake.zig`; split `main` under 70 lines; verified the Ghostty log filter live on a ReleaseSafe bridge. | Existing tests + live Ghostty log filter check. | S |

## C. Panes (Rex calls at revision 24 and 31 alike)

| Step | What | Design | Size |
|---|---|---|---|
| C1 ✓ | Floating panes, drawing | Added `view.Layer` (`layer_id`, `index`, `bounds`, `floating`, `minimized`), `TreeWindow.layers` + `TreePane.y`, `K.floatingLayers(w)` (back-to-front stacking z-levels), `.flayer` frames in `app.js`/`app.css`, `.fchips`/`.fchip` minimized chips, and live split support for windows with visible floating panes. | M |
| C2 ✓ | Moving panes | Added `move_pane`, `swap_panes`, `move_tab` (`session.move_block`, `swap_blocks`, `move_window`), view-checked to one session, `.work` class, refused in observe mode and on pane sockets. Desktop/tablet: drag `.phdr` onto another pane (edges move, centre swaps) or onto another window's tab; `Ctrl+Alt+Shift+arrow` swaps; drag `#tabs` to reorder; touched panes sized via `notePaneChange`. Phone: "Move pane…" in `⋯` menu. | M |
| C3 ✓ | Floating panes, operations | Added `float`, `layer {raise, minimize, restore}`, `place_layer`, `float_new` (`float_block`, `raise_layer`, `set_layer_state`, `resize_layer`, `new_layer`); dock uses `move_pane`; no `close_layer` message. Layers are named by a block in them and resolved from `session.view`. Desktop/tablet: click raises, drag floating header moves, corner `.fresize` resizes, `—` minimizes, `⬓` docks, `.fchip` restores, tab menu has Float/Dock/Minimize/Restore/New floating pane. Phone: Float/Dock, Minimize/Restore, New floating pane in `⋯` menu. Floating-pane sizing (`paneRects`/`paneSizeRequests`/`windowGrid`) includes visible floating panes and notifies resize on float/new/resize/restore. Checked live on Rex revisions 24 and 31 (`session.focus_block` on a block in a minimized layer succeeds and un-minimizes the layer) and on iPhone simulator (Mobile Safari), iPad simulator (Mobile Safari), and Android emulator (Chrome). | M |
| C4 ✓ | Following focus moved in another Rex client | Added opt-in `Follow Rex focus` setting (off by default, `LS.get('followFocus', false)`) in Settings. Uses `K.followFocusDecision`: opens the newly focused pane in the current session without echoing focus back, ignores echoes of own `focus_block`/`focus_window`, and shows a notice instead of switching if a key/paste went out in the last 1,000 ms. | S |
| C5 | Watch strip (split-layout S5) | **Dropped.** Tablet and desktop draw the live split; on a phone a live pane at Rex's width falls below the 9 px legibility minimum; the pill's alerts and the switcher's thumbnails already serve the glance it was for. | none |

Every new message: in the work rate class, refused in observe mode and on pane sockets, and checked
against the bridge's view so it names only blocks and windows of that session. Tests per message: protocol
parsing and the fuzz corpus; the fake Rex records the call; hub tests (reaches Rex, refused in observe mode,
refused on a pane socket); web tests of the pure layout functions; a live API test on an `rweb-test-`
session at revisions 24 and 31; the simulators and the Android emulator for the phone menus.

## Order and release

1. A1, A2, A3 (small, no rule change); then A4 (the rule change above); A5, A6.
2. B5 and B6 (docs, small renames); B2; B1; B3 file by file; B4 runs in the background on a Mac.
3. C1, C2, C3, C4 (C5 needs nothing). Then the security review of the new messages.
4. 0.6.0 through the release workflow (signed, packaged, upstream check, deployed through setup-repo).
