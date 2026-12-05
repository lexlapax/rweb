# A Rex window's split layout in the browser (plan for 0.5.0)

Status: **planned, nothing built** (owner, 2026-12-04: plan it for 0.5.0, and think hard about how it
appears on a phone). This document is the plan and its resume checklist, as [windows.md](windows.md)
was for 0.4.0. Steps are done in order; each has an exit condition that must be observed and recorded
here before the next starts.

## What is there today

- The bridge reads a flat list of blocks per session (`session.list_blocks`), each with its
  `window_id`. The page shows a session's terminals as tabs in one row, with a divider where a new Rex
  window starts. Nothing says where a terminal sits inside its window.
- A browser connection views **one** terminal: `open` replaces the one being viewed, and binary frames
  carry that terminal's output with no label (`src/bridge/protocol.zig`). The hub keeps one mirror per
  open terminal and shares it between viewers.
- A terminal's size (columns and rows) belongs to Rex: its owner sets it and everyone else draws that
  size. The page draws it by shrinking the font until it fits, or, with **auto-fit** (on by default on
  touch devices), takes ownership and resizes the terminal to the browser's own space.

## What Rex provides (its own document, API revision 24 and 31, the same for all of this)

- `session.view` and the `view` in `session.attach`: per window, `layers` from back to front. The first
  is the `tiled` layer; the others are `floating`, each with `bounds` and an optional `minimized` state.
- A layer's `layout` is a tree. Each node has a `rect` (`[x, y, w, h]` as fractions of the window) and
  either a `block_id` or a `split` (`split_id`, `direction`, `ratio`, `before`, `after`). **The rects
  come computed**, so the page needs no layout arithmetic of its own.
- Per window: `focused_block_id`, `zoomed_block_id`, `tiled_zoomed_block_id`.
- `session_view_changed` carries only a `revision`; the client calls `session.view` when it is higher
  than any seen. rweb already listens for this event to refresh the tree.
- Changing a layout: `session.new_split`, `session.resize_pane`, `session.move_block`,
  `session.zoom_block`, `session.focus_block`. Focus and zoom are **shared state**: every client attached
  to the session sees them change.
- Blocks that are not terminals (for example `com.superlogical.fs`) sit in layouts too. rweb leaves them
  out of its tree today.

## Principles

1. **Draw, do not rearrange (0.5.0).** rweb shows the layout Rex has and does not zoom, move or resize
   panes in Rex. Creating and resizing splits from the browser is step S6, in the 0.5.x series. **Focus** is the
   one exception, as the real iOS app does it (observed 2026-12-05, below): choosing a pane or a tab moves
   Rex's focus to it, and focus moved elsewhere does not move the page. Pending the owner's yes, until
   which the pane on screen stays the page's own state.
2. **A split is drawn live only where it can be read.** One rule decides, on every device: the page
   works out the font size each pane would get at its real columns and rows inside its rect. If every
   pane reaches the legible minimum (proposed: 9 px), the split is drawn live. If not, the page shows one
   pane at a time and the layout as a map. A phone in portrait never passes; a tablet in landscape with
   two panes usually does; a desktop with eight wide panes may not. A menu item overrides it (`Layout:
   Auto / Always one pane`).
3. **The single-terminal view stays exactly as it is.** A window with one pane, and any pane enlarged,
   is today's view with today's code path. Nothing learned in Phases 3 to 5 about typing, selection and
   scrolling on phones is reopened.
4. **Tabs become Rex windows**, as in Rex.app, instead of one tab per terminal. A window with one
   terminal looks the same as today.
5. The browser protocol stays rweb's own: the tree frame gains rweb's layout shape, not Rex's JSON.

## Desktop and tablet: the live split

- The stage is divided by the tiled layer's rects. Each pane is a live terminal at its own columns and
  rows, font fitted to its box, with a slim header (label, program, status dot).
- One pane has the page's focus (accent outline) and receives typing. Click or tap focuses; a keyboard
  shortcut moves focus by direction, computed from the rects.
- Enlarge a pane to the whole stage (header button, double-click) and return. Rex's own zoom, when set,
  is shown as a badge on that pane and is where the page starts.
- Auto-fit and the `Fit` action apply only to an enlarged pane. In the split, panes are drawn at Rex's
  sizes: fitting every pane to a browser's boxes would resize the owner's layout in Rex.app.
- Floating layers: drawn above the split at their `bounds`; minimized ones as chips under the tab row.
  Non-terminal blocks: a labelled grey placeholder.

## What Rex for iOS does (owner, 2026-12-04: match it)

Sources, read 2026-12-04: the App Store listing of Rex for iOS 1.0.0 (text, release notes, the five
iPhone screenshots) and the Rex Discord (the iOS release notes in its changelog channel, and the iOS
discussion and feedback channels; paraphrased here, nobody quoted). Rex's documentation site says nothing
about the iOS interface.

iPhone:

- **Session list.** Grouped by host, then by session; under a session one row per terminal, with the
  program's icon and name, its folder, a status line ("Adding Apple Pay to checkout", "Done") or a
  `Blocked` badge with the question, and its age. Filter by host, search by name.
- **Terminal view: one pane, full screen.** A header with back, the program's icon, name and folder, the
  session's name under it, and a `⋯` menu. No split is drawn on an iPhone.
- **A pill at the bottom centre** with one small program icon per pane of the tab, the current one
  highlighted, and a `+` beside it.
- **Swipe between panes.** Panes of minimized floating windows come after the others in the swipe order.
- **Switcher.** A grid, two columns, of live thumbnails, each captioned with icon, program and folder,
  the current one outlined. Below it a host chooser and the session's name with page dots. The grid is
  **not** the split's geometry: cards are in order, all the same size. (The store's screenshot looks like a
  grid of panes; on the phone it is a grid of the session's **tabs**: see the observations below.)
- **Sizes.** "Tabs open at the right size": a tab another computer left larger opens at this device's
  size. That is rweb's auto-fit, on by default.
- **The desktop is left alone.** "Your desktop layout stays exactly as you left it"; showing a pane from
  a minimized floating window "doesn't restore its window on your other computers". What the phone
  looks at is the phone's own state, which is principle 1 above.
- A key row above the software keyboard (Escape, Tab, Ctrl-C, arrows), and Handoff of a pane to the Mac.

iPad: the split **is** drawn. There is a Tab Overview in which a pane can be held and dragged to a new
place with a preview, and a taskbar with buttons for floating windows.

From Discord:

- **Where the swipes are taken.** Panes: a swipe on the terminal area itself. Tabs: a swipe on the header
  at the top. Users like the pane swipe; one finds the header too far for a thumb.
- **The pill is called the pane switcher** (users: "the tiny pane switcher"). Together with the toolbar it
  takes room that some users want to hide in landscape for full-screen programs.
- **Pinch** on a pane is taken by Rex (zoom, and on large screens pinch out for every tab). One user asked
  to turn it off because it breaks terminal programs that use pinch themselves.
- **Focus is shared, one way.** Swiping to a pane on iOS moves Rex's focus to that block, so a Mac
  showing the same session follows. Focus moved on the Mac does not move the phone.
- **Connections.** The app keeps open only the tab on screen and the tabs on either side of it, so a swipe
  to a neighbour shows a terminal that is already live.
- **Large screens** (an opened folding iPhone, iPad): the tab's whole layout, each pane in its own block.
  Pinch out to see every tab (Tab Overview); spread over a pane to zoom it; hold and drag the gap between
  panes to resize a split; in the overview, drag panes to move, swap or close them. Swipe right for the
  sessions list.
- **Users still ask for the phone behaviour on a large screen**: more than one wants a setting to keep
  "swipe between panes" when the device is unfolded. That supports a `Layout` setting in rweb.

### Observed in the app (2026-12-05)

Rex for iOS 1.0 on an iPhone, driven through iPhone Mirroring on a Mac, against a throwaway session
`rweb-test-ios` on that Mac's Rex (0.1.0-preview.25, API revision 24) with three tabs: `one` (A top left,
C bottom left, B the right half), `two` (D), `three` (E above F); each pane printed its letter every 5 s.
After each step `session.view` was read on the Mac for `active_window_id` and each window's
`focused_block_id`.

| Step | What the app did | Rex's state afterwards |
| --- | --- | --- |
| Session list | One row per **tab** (Rex window), not per terminal; a stacked icon marks a tab with several panes; `+` beside the session's name. | unchanged |
| Open tab `one` from the list | Shows the pane Rex has focused in that window (C). Pill: three marks in the order A, C, B (the layout tree depth first: before, then after), C lit, `+` beside it. | unchanged (opening from the list moved neither focus nor the active window) |
| Tap the first mark, then the third | Shows A, then B, with a short slide. | `focused_block_id` C → A → B: **the app calls `session.focus_block`** |
| Tap the header | Opens the switcher: a two-column grid of the session's **tabs** (`one`, `two`, `three`), each card a thumbnail of that tab's focused pane, the current tab outlined. A card far from the current tab stayed blank (not loaded). Below: host chooser, session name, **five page dots with the fifth lit: the host's five sessions**, this one fifth. | unchanged |
| Choose `two` in the switcher | Shows D; one pane, so the pill is hidden and only `+` shows. | `active_window_id` one → two: **the app makes the chosen tab Rex's active window** |
| `+` | **No menu: splits the current pane at once**, new shell on the right, focused. | tab `two` gains a horizontal split, ratio 0.5, the new block focused |
| `⋯` | Split Pane, Close Pane; New Tab, Rename Tab, Mark as Unread, Move Tab ›, Close Tab; Settings; Rename Session, Close Session. Close Pane closed the new pane and went back to D. | the split removed, D focused |
| Open tab `three` from the list | Shows F (Rex's focus in that window). | unchanged (`active_window_id` stayed `two`) |
| Mac side: `session.focus_block` on E | **The phone stayed on F.** | E focused, `three` active |

Not observed: **swipes.** iPhone Mirroring sends a mouse drag on the terminal as a pointer drag, which Rex
takes as a text selection, and the trackpad-style scroll it was given changed nothing on the header. Swipe
order, whether it wraps or stops at the ends (Rex's own `session.focus_next_pane` stops), the header swipe
between tabs, and holding the pill need a finger on the phone. Pinch was not tried.

What follows for rweb:

- **Focus (decision 2): match the app.** Choosing a pane (pill, swipe) calls `session.focus_block`;
  choosing a tab in the switcher calls `session.focus_window`; opening from the session list calls
  neither; focus moved elsewhere does not move the page. Both calls exist at revisions 24 and 31. Not in
  observe-only mode.
- **The pill steps through panes, the switcher through tabs, the page dots through sessions.** Item 4 of
  the phone plan below is corrected to this.
- **`+` splits** the current pane to the right (`session.new_split`), which is S6's call; until S6, rweb's
  `+` keeps opening a new terminal in the session as today. New tabs and closing are in a `⋯` menu.
- **The session list** has a row per tab, not per terminal.

## Phone: one pane, the pane pill and the pane switcher

A phone in portrait has about 393 × 350 CSS pixels of stage once the key bar and the soft keyboard are
up. Two 80-column panes side by side would get under 2.5 px per column, so a live split there can be
neither read nor typed into. Rex for iOS reaches the same conclusion, and rweb follows its model rather
than inventing another (this replaces the first draft's layout map, which arranged cards by the split's
geometry).

```
 ┌───────────────────────────────────────┐
 │ ☰  ✳ Claude Code ~/code/app        ⋯ │   header: program, folder; session under it
 │    storefront · tab 1 of 2            │
 ├───────────────────────────────────────┤
 │ $ zig build test                      │
 │ ...                                   │   the stage: one pane, exactly today's view
 │                                       │
 │            ( ✳  ◐  ▲ ) (+)            │   pane pill: one mark per pane of this tab,
 ├───────────────────────────────────────┤   the current one lit, ◐ = waiting for input
 │ Enter  ^C  Esc  Tab  Ctrl  Alt  ...   │   key bar, unchanged
 └───────────────────────────────────────┘
```

1. **One pane fills the stage**: today's single-terminal view and code path, untouched.
2. **The pane pill** sits over the bottom of the stage (it fades while output is arriving under it, and
   hides when the tab has one pane). One mark per pane in Rex's layout order, panes of minimized floating
   windows last. rweb has no program icons, so a mark is the program's initial in a dot, coloured by
   0.4.0's alert state. Tap a mark to go to that pane. `+` opens a new terminal in the session, as today.
3. **Swipe between panes on the terminal, as Rex does**, and on the pill. A touch that moves mostly
   sideways by more than a set distance before it moves vertically steps to the next or previous pane;
   anything else stays what it is today (scroll, selection, input to a full-screen program). Not taken
   from the screen's edges (iOS's back gesture), while text is being selected, or by a program that asked
   for mouse reporting. Feedback #3 was a tap-and-swipe collision, so this has its own exit condition in
   S3 and an off switch in the menu. A swipe on the **header** steps between tabs, as in Rex. Pinch is
   **not** taken: Rex's own users report it breaking programs.
4. **The switcher.** Tap the header: a sheet with a two-column grid of the session's **tabs** (Rex
   windows), as Rex for iOS has it (observed 2026-12-05), each a card with a small text thumbnail of the
   tab's focused pane (`peek`, below), captioned with its name and program, the current one outlined, a dot
   on any that waits. Tap a card to open that tab. Under the grid, the session's name with one page dot per
   session, to step to another session. Panes are chosen with the pill and the swipe.
5. **Keep typing.** If the soft keyboard was up, choosing a pane puts focus back in the terminal inside
   the same tap, so the keyboard does not drop and return.
6. **The drawer's session list** takes Rex's shape: host is this machine, so session, then one row per
   tab (Rex window, as the app has it), marked when it holds several panes, with program, folder, status
   line and waiting badge. Most of that is there since 0.4.0.

Auto-fit stays as it is and now matches Rex for iOS: the pane on screen takes the phone's size, and Rex
on the desktop sizes it back when it is used there. Turning auto-fit off keeps Rex's sizes and shrinks
the font instead.

A phone in landscape or a tablet gets the live split when the legibility rule passes, as Rex's iPad app
draws it; otherwise the pill and the switcher.

**Watch strip** (step S5; rweb's own idea, not in Rex for iOS; the owner decides after using the
switcher): pin one other pane as a read-only strip of three to five lines above the terminal, to watch a
build while typing elsewhere. Tap the strip to swap the two panes.

## Technical decisions to make at the start (S0)

1. **Several live terminals on one page.** Two ways:
   - *Pane sockets*: each extra visible pane opens its own WebSocket that carries one terminal's stream
     and input and nothing else (no tree, alerts or mode frames). The hub's viewer stays "one terminal
     per connection", which every test and review so far assumes, and a flooding pane cannot hold up the
     others. Cost: one upgrade and access check per pane, per-connection memory, a cap on panes per
     page, and `max_viewers` raised to match.
   - *One socket, labelled frames*: binary frames gain a pane number and a viewer holds several
     terminals. One connection, but the viewer queue, its budgets and every `stale` check change.
   Proposed: pane sockets, unless S0's measurement (memory per extra connection, time to open six panes
   through Serve on a phone connection) says otherwise.
2. **The switcher's thumbnails.** A new `peek` request answered with the last lines of a terminal's screen as text,
   from the hub's mirror when the terminal is open and from `com.superlogical.terminal.format` when it is
   not. Bounded (lines, bytes, rate), cleaned as the Copy view's text is.
3. **The legible minimum** (9 px proposed) and the cap on live panes (8 proposed).

## Steps

| Step | What | Exit condition |
| --- | --- | --- |
| **S0** | Spike, thrown away: read `session.view` on a live `rweb-test-` session with splits made by the test; settle the three decisions above with measurements in `ReleaseSafe`. | Decisions and numbers recorded here. |
| **S1** | Rex client: typed `session.view` (layers, layout tree, focus, zoom), bounded and fuzzed; the fake server answers it. Hub: tree built from the view; browser `tree` frame gains each window's layout (rects, pane order, floating, non-terminal placeholders). | Allocation-failure and fuzz tests; live test against revisions 24 and 31; an old page still works with the new frame. |
| **S2** | Page, no live split yet: tabs are windows; the pane pill; pure layout functions in `keys.js` (pane order with minimized floating panes last, neighbour by direction, legibility rule) with web tests. | Desktop Chrome, iOS simulator, Android emulator: one-pane windows unchanged; a three-pane window shows three marks in Rex's order and follows changes made in Rex. |
| **S3** | Phone pane switcher: the sheet, the grid of cards, `peek`, swipe on the terminal and the pill, swipe on the header for tabs, switching with the keyboard kept, alert dots. | A scripted touch run shows no pane change from a vertical scroll, a selection drag or a key bar swipe, and none sent to a program with mouse reporting. Both simulators, with the soft keyboard up and down; the owner's phone for what a simulator cannot show (real keyboards). |
| **S4** | Live split where legible: pane sockets (or S0's choice), focus, enlarge, floating layers, placeholders; the `Layout` menu item. | Desktop Chrome and a tablet-sized viewport: typing reaches only the focused pane; a flooding pane does not stall another; closing a pane in Rex removes it at once. |
| **S5** | Watch strip (owner decides after S3 is in use). | As decided. |
| **S6** | Changing the layout from the browser: split right or down, drag a border (`session.new_split`, `session.resize_pane`). In the 0.5.x series (owner, 2026-12-04). | A split made and a border dragged in the browser show in Rex.app, and the reverse; refused in observe-only mode. |
| **S7** | Security review of the new surface (more sockets per page, `peek`, the larger tree frame), docs, screenshots, release. | Review recorded; user guide and README updated. |

## Not in 0.5.0

Moving blocks between splits, creating floating layers, and following Rex.app's focus live.

## Owner's decisions (2026-12-04)

1. Match Rex for iOS. Tabs are Rex windows; a phone shows one pane with Rex's pane switcher pill, swipe
   and switcher grid.
2. **Focus: decided from a test of the real iOS app.** Tested 2026-12-05 (observations above): the app
   moves Rex's focus to the pane and tab chosen on the phone, and does not follow focus moved elsewhere.
   Proposed to match it; until the owner's yes rweb keeps the pane on screen as the page's own state and
   calls no `session.focus_block`. S1 to S3 do not depend on the answer. The same test showed that `+`
   splits the current pane and that the page dots step through sessions; swipes still need the owner's
   phone.
3. **Creating and resizing splits from the browser (S6) is part of 0.5.0.** The work may ship as point
   releases (0.5.0, 0.5.1, ...) as steps are finished.

## Open

- The watch strip (S5): decide after using the switcher.
