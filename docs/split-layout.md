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

1. **Draw, do not rearrange (0.5.0).** rweb shows the layout Rex has. Which pane the page looks at and
   whether it is enlarged are the page's own state: rweb does not call `session.focus_block` or
   `session.zoom_block`, because that would move focus under the owner's hands in Rex.app. Creating and
   resizing splits from the browser is a later step with its own decision (S6).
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

## Phone: one pane, and the layout as a map

A phone in portrait has about 393 × 350 CSS pixels of stage once the key bar and the soft keyboard are
up. Two 80-column panes side by side would get under 2.5 px per column. A live split there can be neither
read nor typed into, and shrinking it is not a design. So the question is what a split is *for* when only
one pane fits, and the answer has four parts.

**1. Know where you are.** The active window's tab carries a small drawing of its layout (about
28 × 20 px, from the rects): the pane on screen filled, a dot on any pane waiting for input, a dashed
outline for a floating layer. It is always visible and costs no stage space.

```
 ┌───────────────────────────────────────┐
 │ ☰  build ▾   [▮▯│▯]  logs  +        ⋯ │   tab row: one tab per Rex window;
 ├───────────────────────────────────────┤   the active tab shows the layout glyph
 │ $ zig build test                      │
 │ ...                                   │   the stage: one pane, exactly today's view
 │                                       │
 ├───────────────────────────────────────┤
 │ Enter  ^C  Esc  Tab  Ctrl  Alt  ...   │   key bar, unchanged
 └───────────────────────────────────────┘
```

**2. Move between panes in two taps, by position.** Tapping the glyph opens the **map**: a sheet over the
lower part of the screen showing the window's layout, stretched to the sheet (the rects are fractions,
so left stays left and top stays top; only the proportions change). Each pane is a card of at least
44 px with its label, program, status and the last two or three lines of its screen as plain text,
refreshed about once a second while the sheet is open. Tap a card: the sheet closes and that pane fills
the stage, growing from its card so the position reads. If a layout is so deep that a card would fall
under 64 × 44 px, the sheet lists the panes in layout order instead, each with its small position glyph.

```
 ┌───────────────────────────────────────┐
 │ ┌──────────────────┬────────────────┐ │
 │ │ editor   ● nvim  │ agent  ◐ wait  │ │   ◐ = waiting for input (0.4.0's alerts)
 │ │ src/hub.zig      │ Allow edit? y/n│ │
 │ ├──────────────────┴────────────────┤ │
 │ │ tests            zig build test   │ │
 │ │ 412 passed, 6 skipped             │ │
 │ └───────────────────────────────────┘ │
 │  ⧉ scratch (floating)   ▭ files       │   floating and non-terminal blocks
 └───────────────────────────────────────┘
```

**3. Keep typing.** If the soft keyboard was up when the map opened, choosing a pane puts focus back in
the terminal inside the same tap, so the keyboard does not drop and come back (iOS only allows that
inside the tap's own handler). No swipe on the terminal is taken for pane switching: the terminal's
touch drags already scroll, select and feed full-screen programs, and Feedback #3 showed what happens
when taps and swipes share a surface. A swipe on the **tab row** may step to the next or previous pane in
layout order (decide in S4, after the map is in use).

**4. Watch one pane while working in another** (step S5, the owner decides after using the map). This is
the one thing a split gives that tabs do not. On a phone it becomes a **watch strip**: pin one other pane
as a read-only strip of three to five lines above the terminal, showing the tail of its screen as plain
text. Tap the strip to swap the two panes. It costs about 50 px of stage, so it is opt-in per window.

Things to state plainly in the user guide:

- Auto-fit on a phone resizes the pane it shows, as today. In a split in Rex.app that pane's terminal
  becomes phone-sized inside its desktop box until Rex.app sizes it again. The map marks a pane this
  browser has sized. Turning auto-fit off keeps Rex's sizes and shrinks the font instead.
- The map shows where panes are, not their true proportions.
- A phone in landscape, or a tablet, gets the live split when the legibility rule passes, and the map
  otherwise. The rule, not the device, decides.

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
2. **The map's text.** A new `peek` request answered with the last lines of a terminal's screen as text,
   from the hub's mirror when the terminal is open and from `com.superlogical.terminal.format` when it is
   not. Bounded (lines, bytes, rate), cleaned as the Copy view's text is.
3. **The legible minimum** (9 px proposed) and the cap on live panes (8 proposed).

## Steps

| Step | What | Exit condition |
| --- | --- | --- |
| **S0** | Spike, thrown away: read `session.view` on a live `rweb-test-` session with splits made by the test; settle the three decisions above with measurements in `ReleaseSafe`. | Decisions and numbers recorded here. |
| **S1** | Rex client: typed `session.view` (layers, layout tree, focus, zoom), bounded and fuzzed; the fake server answers it. Hub: tree built from the view; browser `tree` frame gains each window's layout (rects, pane order, floating, non-terminal placeholders). | Allocation-failure and fuzz tests; live test against revisions 24 and 31; an old page still works with the new frame. |
| **S2** | Page, no live split yet: tabs are windows; layout glyph on the tab; pure layout functions in `keys.js` (glyph geometry, neighbour by direction, legibility rule, card-or-list choice) with web tests. | Desktop Chrome, iOS simulator, Android emulator: one-pane windows unchanged; a three-pane window shows the right glyph and follows changes made in Rex. |
| **S3** | Phone map: the sheet, cards, `peek`, switching with keyboard kept, alert dots. | Both simulators, with the soft keyboard up and down; the owner's phone for what a simulator cannot show (real keyboards). |
| **S4** | Live split where legible: pane sockets (or S0's choice), focus, enlarge, floating layers, placeholders; the `Layout` menu item. | Desktop Chrome and a tablet-sized viewport: typing reaches only the focused pane; a flooding pane does not stall another; closing a pane in Rex removes it at once. |
| **S5** | Watch strip (owner decides after S3 is in use). | As decided. |
| **S6** | Changing the layout from the browser: split right or down, drag a border (`session.new_split`, `session.resize_pane`). Owner decides whether 0.5.0 or later. | As decided. |
| **S7** | Security review of the new surface (more sockets per page, `peek`, the larger tree frame), docs, screenshots, release. | Review recorded; user guide and README updated. |

## Not in 0.5.0

Moving blocks between splits, creating floating layers, and following Rex.app's focus live.

## Open questions for the owner

1. Tabs as Rex windows (principle 4): agreed, or keep one tab per terminal as an option?
2. S6 (creating and resizing splits from the browser): in 0.5.0, or after?
3. The watch strip (S5): decide after using the map.
