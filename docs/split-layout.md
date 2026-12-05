# Three views and a Rex window's split layout (plan for 0.5.0)

Status: **planned, nothing built** (owner, 2026-12-04: plan it for 0.5.0, and think hard about how it
appears on a phone; 2026-12-05: widened to three views, below). This document is the plan and its resume checklist, as [windows.md](windows.md)
was for 0.4.0. Steps are done in order; each has an exit condition that must be observed and recorded
here before the next starts.

## Three views (owner, 2026-12-05)

The owner's direction, after the Rex for iOS observations below: redo the page as three views.

- **Phone: match and mirror Rex for iOS** in layout, behaviour, colours and the keyboard's key row, as
  closely as is useful **without duplicating the app** (rweb keeps its own name, icons and logo, draws its
  own controls, and copies no image or asset from Rex).
- **Tablet: like the phone, with the left-hand list open by default and collapsible**, and the live
  split where it can be read (principle 2).
- **Desktop: as it is**, plus the live split (S4).

Which view a page gets, decided once at load and again when the viewport changes (V1, keys.js
`viewMode`): **phone** when the shorter side is under 500 CSS px (a phone in either orientation; without a
touch screen only a window narrower than 500 px counts, so a short, wide desktop window stays a desktop);
**tablet** when the pointer is coarse and the page is not a phone (an iPad, an opened folding phone, an
Android tablet); **desktop** otherwise. On a touch screen the shorter side is the screen's, not the
window's, so a soft keyboard that shortens the window does not turn a tablet into a phone; a narrow
window (Slide Over) still does. A `View: Auto / Phone / Tablet /
Desktop` setting overrides it, kept in the page's storage. The single-terminal code path (typing,
selection, scrolling, auto-fit) is shared by all three: the views change the chrome around the stage, not
the terminal.

### The phone view

What Rex for iOS shows (observed 2026-12-05 through iPhone Mirroring; colours sampled from the captures
with the app's default theme, which is dark):

| Part | Rex for iOS | rweb's phone view |
| --- | --- | --- |
| Navigation | Two screens, pushed: the session list, then a terminal; a back button returns. | The same two screens; the drawer is gone on a phone. Back is the browser's history too, so the phone's back gesture returns to the list. |
| Session list | A host header (name, `⋯`); per session a small grey label with `⊕` (new tab) and a collapse chevron; under it the session's tabs as rows in one rounded, inset card (icon tile, name, folder in grey, chevron; a stacked tile when the tab has several panes; a dot for unread). Bottom bar: settings, search and filter in a pill, an eye button. | The same shape with rweb's own icons: the host is the machine rweb serves; the eye becomes observe-only mode. |
| Terminal header | No bar: floating round buttons over the terminal's own background. Left a round back button with a blue chevron; the tab's icon tile, its name, and under it the session's name with a down chevron. Right a round `⋯`. | The same. Tapping the name opens the switcher. |
| Pane pill | Bottom centre, a dark pill with one small terminal icon per pane (the current one on a lighter disc) and a separate round `+`. Hidden when the tab has one pane (only `+` shows). | The same; a mark is the program's initial, coloured by 0.4.0's alert state. |
| Switcher | The tab shrinks into a two-column grid of the session's tabs; `✕` replaces back; below, a host chooser, the session's name and one page dot per session. | The same; thumbnails are `peek` text. A host chooser is left out (rweb serves one host). |
| `⋯` menu | Split Pane, Close Pane; New Tab, Rename Tab, Mark as Unread, Move Tab, Close Tab; Settings; Rename Session, Close Session (red). | Grouped the same way with rweb's actions (Copy text, Download, Upload, Fit, Paste join it); split and pane items arrive with S6. |
| Settings | A full-screen sheet of inset grouped lists (General, Remote Hosts, Tailscale; Interface, Themes; Terminal, Keyboard; Developer; About) and a search field. | rweb's settings (view, auto-fit, theme, keys, About) in the same grouped-list form; today they are menu items. |
| Keyboard | Settings name an on-screen keyboard (autocorrect off by default, "keep keyboard open", "open keyboard manually") and a **joystick** for the arrows (repeat delay 0.50 s, up and down every 0.25 s, left and right every 0.10 s). The key row itself is not visible through iPhone Mirroring, which uses the Mac's keyboard. | rweb's key bar becomes one row above the keyboard in the same style, with a joystick for the arrows using those timings; its extra keys stay rweb's. Done in V4 from the owner's screenshot (2026-12-05). |

Colours: rweb's dark tokens already sit within a few steps of what was sampled, so the phone view mostly
reuses them. The values are approximate, read from compressed captures:

| Surface | Sampled | rweb token today |
| --- | --- | --- |
| Terminal and header background | `#0d1117` | `--term-bg #0e1117` |
| List background | `#090d13` | `--canvas #0c0e11` |
| Inset card | `#1f2024` | `--raised #1e2023` |
| Round header button | `#1c2028` | new: `--fab` |
| Pane pill | `#16171b` | new: `--pill` |
| Cursor and accent | `#2681fc` | `--accent #4582f9` (kept: the owner's 0.3 palette) |

The light scheme follows the same structure with rweb's light tokens.

### The tablet view

The phone view's terminal screen, with the session list as a left column instead of a pushed screen:
open by default, collapsible by a button in the header and by a swipe from its edge, the choice kept in
storage. When the legibility rule passes, the stage draws the live split (S4); otherwise the pill and
switcher, as on the phone.

### The desktop view

Today's page, unchanged, plus the live split (S4) and its focus rules.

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
   V3 and an off switch in the menu. A swipe on the **header** steps between tabs, as in Rex. Pinch is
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

### Swipes on the phone (owner, 2026-12-05)

The owner swiped in Rex for iOS on `rweb-test-ios` (tab `one`, panes A, C, B): across the terminal, the
swipes stepped through the panes and the one past the last pane **split a new pane** (Rex then listed a
fourth terminal in that window), and the swipe back returned to the pane before; across the header, the
swipe went to the next tab and showed its focused pane (D). rweb already did the header's and the panes'
steps; it now also splits on a swipe past the last pane, as `+` does (refused in observe-only mode). Not
known: what a header swipe past the last tab does.

### Simulator checks (2026-12-05)

Run on desktop-mac against a scratch Rex server started for the test (its own unix socket, state
directory and config, `--restore=false`), so the page listed only the test's sessions (`rweb-test-a`:
one window split left and right; `rweb-test-b`: one shell). Bridge: loopback TCP with a random token,
`--debug-input` and `?dbg=1` for the page's event log.

iPhone (Mobile Safari, the "Setup-repo iPhone" simulator): the list, search, opening a tab, typing and the Enter key,
a swipe to the second pane (the pill follows), the joystick (one Left arrow), the back button and
Safari's edge back gesture, the switcher with session dots. Fixed on the way:

- After a reload on the terminal screen the back button did nothing: the reload kept the history entry
  and the page pushed a second one. keys.js `phoneTermStep` decides between show, push and
  replace-then-push; test "phone history: a reload that kept a term entry does not stack a second one".
- The switcher's thumbnails were blank in Mobile Safari (the text sat in a flex box with
  `white-space: pre`); the text is now in its own absolutely placed `.ptxt` line box.
- The pill's `+` said "Split" only; it now says what it does ("Split this pane: a new shell on its right").

iPad ("iPad Air 11-inch (M4)", Mobile Safari): the view picks tablet, with the list docked; the live
split draws both panes; a tap on a pane moves the focus header; typing reaches only the focused pane
(checked with `rex block capture` on each pane). Fixed: a tap on the other pane while typing lost the
keyboard focus. Two causes: the tap on the pane's cover blurred the page's input box, and the pane view
started for the pane just left took the focus as its wterm started, before its promise settled. The
cover now focuses the input box again inside the tap when it had it, and each pane view gives the focus
back from a `focusin` listener set before its wterm starts. After the fix, text typed after each of three
pane taps landed in the right pane. The simulator types through its hardware keyboard path; a real
iPad's software keyboard is not shown by it.

Not covered: Android (linux-box), a real phone's keyboard and touch.

### S7: review and documentation (2026-12-05)

The security review of the new surface is docs/security-review-2026-12-05-split.md: two fixes (the tree
frame bounded at 512 panes per session, `view.max_panes_per_view`; the page's thumbnail and pane-size
caches pruned on every tree frame) and the rest checked or accepted with reasons. The user guide (section
9), the README and the CHANGELOG ("Unreleased (0.5.0)") describe the three views and the split. Not done
from this session: the live run against Rex revision 31 on Linux (this session cannot reach the Linux
machine) and Android. New README screenshots (desktop, tablet, three phone screens) were taken later
the same day against a scratch Rex with neutral prompts; how is in assets/screenshots/README.md.

### S6: splitting and moving borders from the browser (2026-12-05)

Two browser messages, both refused in observe-only mode and on a pane socket, rate class work:

- `split {session, block, below?}`: `session.new_split` anchored on that block, a shell on its right
  (`horizontal`, `after`) or below it, focus on the new pane (Rex for iOS's `+`). The page then opens the
  pane Rex focused. On the phone `+` splits right (it made a new tab before); the `⋯` menus have
  `Split right` and `Split below` on every view (and the phone's `New tab` makes a window).
- `resize_split {session, before, after, v, ratio}`: `session.resize_pane`; the bridge accepts a ratio
  only within [0.05, 0.95] and two different blocks. In a live split each border of the tiled layer has a
  handle (keys.js `borderBox`); a drag follows the pointer and sends the ratio on release (`dragRatio`).
  The page names one pane on each side of the split (`splitSides`); Rex finds the innermost split
  between them, which is that split, since a deeper one lies within one side.

Sizing the panes a change touched (owner, 2026-12-05): Rex keeps each terminal at the size its owning
client last asked for, and Rex.app resizes them to the new rects only when it shows the window. So after a
split or a border drag made in the page, the page asks Rex to size the panes that change touched, and only
those: a third message, `size_pane {session, block, cols, rows}`, is `com.superlogical.terminal.resize`
**without `own`**, so Rex applies it only when no client owns the block (or the bridge does), and a block
Rex.app or another client owns keeps its size. The page remembers the window's rects and its cell grid
(columns and rows of the whole window, from the panes' known sizes) before the change; on the next layout
it sends, for each terminal pane that is new or whose rect moved, the floor of grid times rect (keys.js
`paneSizeRequests`, columns within [2, 1000], rows within [1, 1000]), gives up after 5 s, and drops the
sizes it knew for those panes so the split is judged from the new ones. Same class and refusals as the
other two. Checked against a scratch Rex (revision 24, its own socket) on a 120x40 terminal: `Split right`
from the page gave 60x40 and 60x40, drawn live; dragging the border then gave 78x40 and 41x40.

Checked live against this Mac's Rex (revision 24): the Rex client test splits a pane right, sees the new
pane focused at x > 0.4, moves the border to 0.7 (and a refused `vertical` move between side-by-side
panes), and closes it (`zig build rex-test`: 144 of 147, 3 skipped). In the built-in browser on
`rweb-test-v1`: dragging the border to 62 % set Rex's ratio to 0.62 (read back with `session.view`), and
`Split below` from the tab menu made a pane below, focused and opened in the page. Tests: the hub's
split-and-resize test against the fake (also refused in observe mode), protocol tests for the bounds,
web tests for the border logic, 200,000 runs of the protocol fuzz target.

### S4: the live split (2026-12-05)

On tablet and desktop a window with several panes is drawn as Rex lays it out when every terminal pane
can be read at Rex's size (keys.js `splitDecision`: at least 9 px, at most 8 terminal panes; a pane whose
size is not known yet is estimated from a known one, since Rex gives a window's panes one cell size).
Otherwise, and with `Layout: one pane at a time` in the `⋯` menu, the window is shown one pane at a time
as before, and the tab row (one tab per pane, windows separated) switches panes. The root carries
`data-split` while the split is live and `data-split-why` (`small`, `many`, `unknown`, `setting`,
`terminal`, `enlarged`) when a split window is not drawn live.

- **The focused pane is the page's own terminal**, positioned in its rect: typing, selection, the key
  bar, Copy and transfers work as before and reach only it. The page focus and Rex's focus move together
  (`pickPane`, as on the phone).
- **Each other terminal pane is a view on its own pane socket**: a second WebSocket that sends `{t:"pane"}`
  and then `open`. The bridge then takes only `open`, `close_view`, `redraw`, `pane` and `ping` on it
  (`Hub.paneAllows`, an exhaustive switch) and sends it no tree and no alerts; anything else is refused
  with `pane socket`. The view's wterm types nothing and never keeps the keyboard; a cover over it turns
  a click into focusing that pane.
- Non-terminal panes are labelled placeholders; floating panes are drawn above at their rects (minimized
  ones are not drawn; their tabs remain). Each pane has a 20 px header with its label and `⤢`; a
  double-click or `⤢` enlarges a pane to today's single-terminal view, and `⊞` in the tab row (or the
  tab menu's `Show the split`) returns. Rex's own zoom is where the page starts, once per window.
- `Ctrl+Alt+arrow` moves the focus to the pane that way (keys.js `paneToward`).
- Panes are drawn at Rex's sizes, the font fitted to each box; auto-fit runs only when one pane is shown.
- The bridge's caps rose with it: 64 WebSockets (was 32) and 128 connections (was 64).

While a pane of the same window opens, the split stays as drawn, so a focus change makes one new pane
socket (for the pane left) and closes one (for the pane taken).

Checked, live against this Mac's Rex (revision 24) on `rweb-test-v1` in the built-in browser at
1400 x 900: a two-pane window drawn live; text typed after clicking a pane reached only that pane and
showed in the other pane's view through its socket; `Ctrl+Alt+Right` and `Left` moved the focus; while
the unfocused pane printed 600,000 lines, an `echo` in the focused pane appeared 157 ms after Enter; a
third pane made with `rex split` appeared, and closing it with `rex block close` removed it within a
second; enlarge and back; one pane socket made per focus change. At 768 x 1024 the same window is shown
one pane at a time (`small`: 90 columns in 379 px). Tests: `zig build test` (the hub's pane-socket test,
the rate-class and every-message tests), `zig build web-test` (63, with direction, legibility and the
groups of panes). Not observed: the iPad simulator (none on this Mac), touch on a tablet, and the
upgrade time of pane sockets through Tailscale Serve.

### V4: the key row (2026-12-05)

The phone's key bar becomes one row in Rex for iOS's style: rounded buttons on the terminal's background,
no borders, 38 px tall, scrolled sideways. First in it is the arrow joystick: drag from its centre and the
arrow of the main direction is pressed (12 px dead zone); held, it repeats after 500 ms, every 250 ms up
and down and every 100 ms left and right (keys.js `joyDir`, `joyInterval`, `joyCount`; the timings
observed in the app). Moving to another direction releases one arrow and presses the other; latched or
held Ctrl, Alt and Shift apply as on the other keys; a tap without a drag sends nothing. The four arrow
buttons leave the collapsed row on the phone; the expand toggle keeps rweb's extra keys (Home, End, PgUp,
F-keys and the rest), which Rex for iOS does not have. Tablet and desktop keep the bar as it was.

Checked: web tests for direction, dead zone and repeat counts (`zig build web-test`, 59 tests); in the
built-in browser at the phone size, a scripted drag right held 850 ms sent `arrow_right` press, four
repeats and a release, then a turn up sent `arrow_up` press and release, matching `joyCount`. Not
observed: a real finger on the simulator (taps need the owner's `xcode-select`), Android, the owner's
phone.

**Rex's row with the keyboard up** (the owner's screenshot from the phone, 2026-12-05; not committed, it
is a capture of a real terminal): three capsules on the terminal's background. Left: `⌘` and a compose key
(a pencil in a box). Middle, which scrolls: a clock-with-arrow key, then `⌃` `⌥` `⇧` `⇥`. Right, held in
place: the arrow joystick and a hide-keyboard key. Above the row, the pane pill and `+`; at the top right
a small map of the window's layout with the shown pane in the accent colour.

rweb's phone row now has that shape: left capsule `Esc` `^C` (rweb's, in the place of `⌘` and compose,
which a browser terminal has no use for or does not have), middle capsule `⌃` `⌥` `⇧` `⇥` `Enter` `⋯`
(the last opens rweb's extra keys, which show their text labels), and the right capsule held at the end:
the joystick and a keyboard key that hides the keyboard when the terminal has the focus and shows it
otherwise (app.js `buildKeys`; order and symbols from `ROW_MAIN`'s `po` and `sym`). Not copied: the
clock key and the compose box (their behaviour is not known from a screenshot) and the layout map.
Checked in headless Chrome at 393x852 with touch: the row, scrolled to its end, the expanded keys, and
the keyboard key giving and taking the terminal's focus. Tablet and desktop are unchanged.

### V3, second part: thumbnails (2026-12-05)

The switcher's cards show the last lines of each tab's terminal. The browser asks `peek {session,
block}`; the bridge answers `peek {session, block, text}` from Rex, not from its own mirror (a card's
terminal is usually not open, and Rex's two calls take about 30 ms): `Api.textTail` sends `format` with
`max_bytes: 1`, which gives the length and an id, then one `blob_read` of the last 2 KiB (asking for six
times that in `max_bytes`, which counts JSON escapes, so the read reaches the end); a short text comes
whole in the first reply. `peek.zig` keeps the last 24 lines that are not blank at the end, turns control
characters (C0, DEL, C1) into spaces and invalid UTF-8 into `?`, drops a character cut at either end, and
never writes past its 2 KiB buffer. The page sets it as text, bottom-aligned, in 7 px monospace; it asks
for at most 12 cards when the switcher opens and again every 3 s while it stays open, each card at most
once in 3 s; a peek is a read in the rate limits, allowed in View only, and a failed one leaves its card
blank without a notice. (S0 proposed 8 lines and the mirror first; 24 lines fill the card, and Rex alone
keeps one path.)

Checks: `peek: a thumbnail keeps the last lines, cleaned, within its buffer`; `hub: peek answers with the
end of a terminal's text, read in two calls when it is long` (the fake serves `format` with `max_bytes`
and `blob_read` as Rex does; 400 lines give the last 24); an unknown session is an error frame; the
fuzz target `fuzz peek text` (valid UTF-8, no controls, within the buffer, under 24 line breaks;
`zig build fuzz --fuzz=200000` ran clean); the live Rex test now also calls `focus_window`,
`focus_block` (read back from `session.view`), an unknown window (refused) and `textTail` (revision 24,
144 of 147 passed, 3 skipped). In the browser at phone size: both cards of `rweb-test-v1` show their
terminals' last lines.

### V3, first part (2026-12-05)

The phone's terminal screen: no bar, the header drawn on the terminal's background with a round back
button (accent chevron), the tab's tile, its name and the session's name with `⌄` (tapping it opens the
switcher), and a round `⋯`. Under the terminal, on the same background, the pane pill: one round mark per
pane of the tab in Rex's layout order (the pane's initial, lit when current, a dot for an alert), hidden
with one pane, and a round `+` that opens a new terminal in the session until S6 makes it split. The pill
sits in its own strip, not over the terminal as in the app, so it never hides the prompt line.

The switcher: a full-screen grid, two columns, of the session's tabs (a card per tab: a thumbnail area
that `peek` fills in the second part, the tile, the name, the pane count; the current one outlined in the
accent, one with an alert in amber), `✕` to close, and under it the session's name and a dot per session;
a dot or a sideways swipe on the grid shows another session's tabs.

The `⋯` menu, grouped as the app groups it: Close pane, Rename pane; New tab; the terminal's text and
file actions (Copy text, Text copied in the terminal, Paste, Download, Upload, Clear, Reset, Fit, Load
all scrollback); Settings, which opens a sheet from the bottom with the settings (text size, View only,
alert sound, notifications, Fit Rex to this screen, theme, view, terminal, diagnostics, Reconnect,
About); Rename session, Close session (red). Desktop and tablet keep the one menu, split in the code into
`buildActions` and `buildSettings`.

Focus, matching the app (decision 2, the owner's yes pending): picking a pane in the pill or by a swipe
sends the new browser message `focus_block` (Rex `session.focus_block`); picking a tab in the switcher or
by a swipe on the header sends `focus_window` (`session.focus_window`); both refused in View only and
counted as work in the rate limits. Opening from the list sends neither.

Swipes (keys.js `swipeDir`): a one-finger stroke of 60 px or more, at least 2.5 times wider than tall,
under 600 ms, not starting within 24 px of the screen's sides (the browser's back and forward), with no
text selected. On the terminal: next (finger left) or previous pane; on the header: tab; on the
switcher's grid: session. They stop at the first and last. A vertical drag stays the terminal's scroll
(wterm's own handler), and a sideways one moves under a row, so nothing reaches a program.

Checks: protocol samples and parsing for both messages; hub test "picking a pane or a tab moves Rex's
focus, and not in observe mode" (the fake records the calls; an unknown window is refused with Rex's
reason; View only refuses before Rex is asked); the hub's out-of-memory rounds include both; web tests
for `swipeDir`. Live, Debug bridge on loopback against this Mac's Rex (revision 24) and `rweb-test-v1`, in
the built-in browser at 375 × 812 with touch: header and pill drawn; the switcher lists the session's two
tabs and a dot per session; choosing a tab made it Rex's active window (read back from the tree's
`windows`), a pill mark moved Rex's focused block; synthetic touch swipes moved pane and tab and stopped
at the ends, a steep one did nothing; the grouped menu and the settings sheet; the desktop view
unchanged. Not observed: real fingers (simulator taps wait for `xcode-select`; the owner's phone check of
the app's own swipes is still open), Android.

### V2 (2026-12-05)

On a phone the drawer is gone: the page has two screens, the session list and a terminal pushed over it
(`data-screen` on the root). The list is Rex for iOS's shape drawn with rweb's own controls: the machine's
name as the title (the first label of the page's host name, else `rweb`) with `+` for a new session; per
session a small grey name that folds it (kept in `rweb.folded`), `+` for a new terminal and `⋯` (New
terminal, Rename session, Close session in red); under it one row per tab (Rex window, keys.js
`phoneTabs`) in an inset rounded card: a tile with the first letter of the terminal it opens (stacked when
the tab has several panes), the tab's name, the panes' names under it, an alert dot, a chevron. A row opens
the tab's focused terminal (Rex's `focused_block_id` in that window); no focus is moved. Without `windows`
in the tree the blocks are grouped by their window. Bottom bar: settings (the `⋯` menu for now, opening
upwards; V3 makes it a sheet), a search field that keeps the tabs whose tab, terminal or session names
match every word, and the eye, which is View only. Opening a terminal pushes a history entry, so the
header's back button (`‹` in place of `☰`), the browser's back and the phone's back gesture all return to
the list, and forward returns to the terminal, which stays open behind the list; a terminal reopened at
load gets the list under it in the history. Tablet and desktop keep the old list.

Checks: web tests for `phoneTabs` (order, focused pane, a non-terminal pane, a terminal the view missed,
no view), `tabOf`, `tileLetter`, `matchesFilter`, `hostLabel`; in the built-in browser at 375 × 812 with
touch, against `rweb-test-v1` and `rweb-test-ios`: reload restores the terminal on the terminal screen;
back button → list; a row → that tab's terminal; `history.back()` → list; `history.forward()` → terminal;
the search; the settings menu opens upwards and closes; desktop still draws the old list. The iPhone
simulator's Safari draws the list. Not observed: taps and the back gesture in the simulator (it runs
without its window here, and the simulator integration needs Xcode selected with `xcode-select`), the
Android emulator, and typing after a back and forward on a real keyboard; those are run with V3.

### V1 (2026-12-05)

The page picks its view as above and marks the root element: `data-view` (`phone`, `tablet`,
`desktop`), `data-narrow` (compact sizing: a phone, or any window up to 900 px wide, which the 900 px
media queries did before) and `data-overlay` (the list drawn over the terminal, closing once a terminal
is picked: a phone, and a desktop window up to 900 px). The CSS reads those attributes in place of the
width queries, so a desktop window behaves exactly as before. A tablet keeps the list docked beside the
terminal, open at load unless it was closed on that device (`rweb.listTablet`, apart from the desktop's
`rweb.list`), and picking a terminal leaves it open. The `⋯` menu's `View: Auto (Phone) / Phone /
Tablet / Desktop` cycles the setting, kept in `rweb.view`; `?view=` sets it for one page load. The
terminal is focused on open only in the desktop view with the list docked (it was: any window wider than
900 px). Tokens `--fab` and `--pill` added for V3. The phone view is still the old narrow page until V2.

Checks: web tests for `viewMode`, `nextViewSetting`, `viewLayout` and `listOpenAtStart` (iPhone and
Android phone sizes both ways, iPad and iPad mini, a squeezed and a short desktop window, a chosen view);
a Debug bridge on loopback with a token against a throwaway `rweb-test-v1` session
(two windows, one split): the built-in browser at 1024 × 768 (desktop, list docked, as before), emulated
375 × 812 with touch (phone, list closed, key bar shown), 768 × 1024 with `?view=tablet` (list docked
and static; the menu button closes and reopens it and remembers it), 744 × 1133 with touch (Auto picks
tablet), and the View item cycling through all four; the iPhone simulator's Safari (Auto picks phone).
Not yet observed: an iPad simulator (none is set up on this Mac) and the Android emulator (linux-box);
both are run with V2's phone checks.

### S1 (2026-12-05)

`src/rex/view.zig` reads `session.view` into windows with their panes in Rex's layout order (tiled layer
depth first, floating layers back to front, minimized layers' panes last), each pane's rect, kind
(terminal or not) and label, and the splits; bounded (64 windows, 16 layers, 64 panes per layer, depth
32, ids 200 bytes) and every rect checked; anything else is `BadShape`. `Api.view` reads it inside the
call (the reply is freed after). The hub's tree frame gains `windows` per session (`id`, `label`,
`active`, `focused`, `zoomed`, `tiled_zoomed`, `panes` `{b, r, f, m, t, l}`, `splits` `{id, v, ratio, r,
layer}`, rects rounded to 1e-4), or `null` when Rex will not answer; the page ignores it until V2. It is
re-read on `session_view_changed`, which the hub already followed. Tests: view parsing (order, rects,
kinds, a session without windows, thirteen malformed answers, nesting past the bound, every allocation
failure), the fuzz target `fuzz session view` (200,000 runs), the hub's tree with the fake's view, a
split view and a refused one, and live against this Mac's Rex (preview.25, revision 24): a connection
attached to every session reads a view; two windows of one pane each. Full suite with live Rex, Debug:
513 of 521 passed, 8 skipped. A live run at revision 31 waits for a Linux machine (S7 runs it).

### S0 results (2026-12-05)

Thrown-away measurements, nothing committed but this record. The bridge was 0.4.1's source built with
`zig build -Doptimize=ReleaseSafe` on macOS (Apple silicon), listening on loopback TCP with a random token
(`--listen-tcp`, `--token-file`, `--no-update-check`), against that Mac's Rex 0.1.0-preview.25 (API
revision 24). A throwaway session `rweb-test-s0` held one window with six panes made by `rex split`, each
printing a 76-byte line every 0.2 s; it was closed after. The clients were Node 26's `WebSocket`, one per
pane, each sending `open` for its pane, as a page's pane sockets would. RSS is the bridge's, from `ps`.

| Measured | Result |
| --- | --- |
| `session.view` for that window (six panes, one layer) | 2,933 bytes of JSON |
| Bridge at rest, no viewer | 2.4 MiB |
| Each socket viewing a **different** pane (1 to 6, one after another) | +2.2 to 2.7 MiB each, 13.7 MiB for six; the upgrade 2 ms, first output 4 to 12 ms (the first socket 26 ms) |
| Each extra socket viewing the **same** pane (six sockets) | +0.3 MiB each: the socket itself; the rest above is the terminal's mirror, which a page pays however the pane reaches it |
| Six pane sockets opened at once | all six had output within 48 ms (each 17 to 43 ms) |
| All closed | back to 4.5 to 5.2 MiB |
| `terminal.format` text of one pane (500 lines) | 36 KB, about 20 ms through the `rex` command |
| The last 2 KiB of it | `format` with `max_bytes: 1` (returns `total` and an id), then `blob_read` at `total − 2048`: two calls, about 30 ms |

Decisions:

1. **Pane sockets.** A socket costs about 0.3 MiB and 2 ms to open on loopback; the terminal's mirror,
   about 2.2 MiB here, is the same whichever way the pane's output reaches the page. Labelled frames would
   save the 0.3 MiB and an upgrade per pane, at the price of changing the viewer queue, its budgets and
   every `stale` check. Not measured: the upgrade through Tailscale Serve on a phone's network (test
   servers stay on loopback); each pane socket adds one connection there, which V3's phone view never
   needs (one pane at a time) and S4 opens only for panes on screen. `max_viewers` (32 today) becomes
   per page or rises to 64 in S4, with the cap on live panes below.
2. **`peek`.** From the hub's mirror when the terminal is open; otherwise `format` with `max_bytes: 1`
   and one `blob_read` of the last 2 KiB. `max_bytes` alone returns the **start** of the scrollback, not
   the end, so the second call is needed. Bounded: 2 KiB and 8 lines per card, at most one request per
   terminal per 2 s, only for the cards on screen. Both calls exist at revisions 24 and 31.
3. **Legible minimum 9 px, at most 8 live panes:** kept as proposed; nothing in S0 argues against them,
   and S4's exit checks them on the iPad simulator and desktop Chrome.

## Steps

| Step | What | Exit condition |
| --- | --- | --- |
| **S0** ✓ (2026-12-05, results above) | Spike, thrown away: read `session.view` on a live `rweb-test-` session with splits made by the test; settle the three decisions above with measurements in `ReleaseSafe`. | Decisions and numbers recorded here. |
| **S1** ✓ (2026-12-05) | Rex client: typed `session.view` (layers, layout tree, focus, zoom), bounded and fuzzed; the fake server answers it. Hub: tree built from the view; browser `tree` frame gains each window's layout (rects, pane order, floating, non-terminal placeholders). | Allocation-failure and fuzz tests; live test against revisions 24 and 31; an old page still works with the new frame. |
| **V1** ✓ (2026-12-05, built; iPad simulator and Android checks run with V2) | View modes: phone, tablet, desktop chosen as above, the `View` setting, the tablet's collapsible list; desktop unchanged. Tokens for the new surfaces. | Desktop Chrome unchanged (screenshot comparison); iOS simulator (iPhone and iPad) and Android emulator (phone and tablet) each get the right view in both orientations. |
| **V2** ✓ (2026-12-05, built; simulator taps and Android with V3) | Phone: the session list screen in Rex's shape (rows per tab, inset cards, bottom bar) and the push to a terminal and back, with the browser's history. | Both phone simulators: list, open, back by button and by the system's back; nothing typed is lost. |
| **V3** ✓ (2026-12-05; real fingers, Android and the owner's phone still to see) | Phone terminal chrome: floating header, the pane pill and `+`, the switcher grid with `peek` and the session dots, the `⋯` menu regrouped, settings as a grouped sheet, swipes (as the owner's phone check shows them), switching with the keyboard kept. | A scripted touch run shows no pane change from a vertical scroll, a selection drag or a key bar swipe, and none sent to a program with mouse reporting. Both simulators, keyboard up and down; the owner's phone for real keyboards. |
| **V4** ✓ (2026-12-05; real fingers, Android and the owner's phone still to see) | The key row: Rex's style above the keyboard, the arrow joystick with Rex's timings, rweb's extra keys. | Web tests for the joystick's repeat; both simulators; the owner's phone. |
| **S4** ✓ (2026-12-05; the iPad simulator and Serve still to see) | Live split where legible, on tablet and desktop: pane sockets (or S0's choice), focus, enlarge, floating layers, placeholders; the `Layout` menu item. | Desktop Chrome and the iPad simulator: typing reaches only the focused pane; a flooding pane does not stall another; closing a pane in Rex removes it at once. |
| **S5** | Watch strip (owner decides after V3 is in use). | As decided. |
| **S6** ✓ (2026-12-05; with `size_pane` for the panes a change touched) | Changing the layout from the browser: `+` and Split Pane split right as in Rex for iOS, drag a border (`session.new_split`, `session.resize_pane`). In the 0.5.x series (owner, 2026-12-04). | A split made and a border dragged in the browser show in Rex.app, and the reverse; refused in observe-only mode. |
| **S7** ✓ in part (2026-12-05: review, docs; the Linux run at revision 31 and screenshots still to do) | Security review of the new surface (more sockets per page, `peek`, the larger tree frame), docs, screenshots, release. | Review recorded; user guide and README updated. |

## Not in 0.5.0

Moving blocks between splits, creating floating layers, and following Rex.app's focus live.

## Owner's decisions (2026-12-04, 2026-12-05)

- **Tablet chrome (2026-12-05):** tablets keep the desktop's tab strip and pane headers beside the docked
  list, with the live split; not the phone's header and pill as the tablet section first said.
- **Push `main` (2026-12-05):** yes.
- **Size the panes a change touched (2026-12-05):** yes, without taking ownership (S6, `size_pane`).

1. Match Rex for iOS. Tabs are Rex windows; a phone shows one pane with Rex's pane switcher pill, swipe
   and switcher grid.
2. **Focus: decided from a test of the real iOS app.** Tested 2026-12-05 (observations above): the app
   moves Rex's focus to the pane and tab chosen on the phone, and does not follow focus moved elsewhere.
   Owner, 2026-12-05: keep it (picking a pane or a tab moves Rex's focus, `focus_block`, `focus_window`). The same test showed that `+`
   splits the current pane and that the page dots step through sessions; swipes still need the owner's
   phone.
3. **Creating and resizing splits from the browser (S6) is part of 0.5.0.** The work may ship as point
   releases (0.5.0, 0.5.1, ...) as steps are finished.

4. **Three views** (2026-12-05): phone mirrors Rex for iOS (layout, behaviour, colours, key row) without
   duplicating it; tablet like the phone with the list open by default and collapsible; desktop as it is.
   The steps S2 and S3 became V1 to V4.

## Open

- The watch strip (S5): decide after using the switcher.
- The view thresholds (500 CSS px, coarse pointer): proposed, checked in V1.
- Swipes: checked on the owner's phone (2026-12-05, below "Swipes on the phone"). Tried first through iPhone Mirroring on
  2026-12-05: it shows no software keyboard (the Mac's keyboard types), a drag selects text and a
  sideways scroll does nothing, so neither can be checked from the Mac. `rweb-test-ios` is kept for it.
