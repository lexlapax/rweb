# Screenshots

Shown in the top-level README and the user guide, and shipped in the release archives.

- `desktop.png` (0.5.0): a desktop browser in Merino Dark: the Sessions sidebar with an amber
  waiting-for-input dot on a background session, a window split live into an `editor` pane (vim on
  `src/bridge/peek.zig`) and the focused `shell` pane, and a `Terminal alert` toast with `Open`
  (2588 × 1644, 2× page area).
- `tablet.png` (0.5.0): the tablet view in landscape: the list docked on the left and the same split
  window drawn live (2360 × 1640, 2×, touch).
- `phone.png`, `phone-list.png`, `phone-switcher.png` (0.5.0): the phone view: the terminal screen with
  the floating header, the pane pill and the key row with the joystick; the session list with a row per
  tab; the switcher with each tab's last lines and the session dots (824 × 1600, 2×, touch).
- `desktop-light.png`: the same desktop workspace switched to Merino Light, showing the full light UI
  surface hierarchy and light terminal palette (2588 × 1644, 2× Retina page area).
- `menu.png`: the desktop workspace with the ⋯ menu open, showing file transfer, text size, `Alert
  sound: on`, `Browser notifications: off`, `Theme: Follow Rex`, and `About rweb` (`Version 0.4.0`)
  (2588 × 1644, 2× Retina page area).

How they were made (2026-12-03, rweb 0.4.0): a temporary test bridge on `127.0.0.1` with a random token
(the page is the same as behind Tailscale Serve), on three throwaway `rweb-test-` Rex sessions running
plain `bash --norc --noprofile` with a neutral `$ ` prompt in an rweb checkout, so no personal session,
host name, or prompt appears. All four shots were captured from headless Chrome driven over a loopback
CDP port (desktop 1294 × 822 @2×; phone 412 × 800 @2× with coarse touch emulation); the sidebar was
filtered in that browser to show only the throwaway sessions (nothing else differs from the real page),
and the alert badge and toast were triggered by a real OSC 9 notification in the background throwaway
session. The sessions, the bridge, the temporary upload folder, and the token were removed immediately
afterwards.

How the 0.5.0 shots were made (2026-12-05): a scratch Rex server started for the purpose (its own socket
and state directory), so no personal session appears; sessions `rweb`, `server` and `notes` running
`bash --norc --noprofile` with a `$ ` prompt in an rweb checkout; a temporary bridge on `127.0.0.1` with
a random token; headless Chrome over a loopback CDP port (desktop 1294 × 822, tablet 1180 × 820 and
phone 412 × 800, the last two with touch and a coarse pointer). The alert is a real OSC 9 from the
`notes` session. The bridge, Chrome profile, token and Rex server were removed afterwards. The light
theme and menu shots are still 0.4.0's.
