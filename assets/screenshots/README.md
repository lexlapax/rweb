# Screenshots

Shown in the top-level README and the user guide, and shipped in the release archives.

- `desktop.png`: a desktop browser in Merino Dark showing the Rex-matching Sessions sidebar (with an
  amber waiting-for-input badge on a background session), elevated active tab pill, a framed terminal
  running vim on `src/bridge/access.zig`, and a live top-anchored `Terminal alert` toast with an `Open`
  button (2588 × 1644, 2× Retina page area).
- `phone.png`: a mobile viewport in Merino Dark showing `rweb --version` (`0.4.0`, `ghostty vt-1.0.2`,
  `rex api revisions 18-24`) and `git log`, the amber waiting-for-input dot on the `☰` button, and the
  0.4.0 touch key bar with `Enter`, `^C`, and `Esc` emphasized (824 × 1600, 2× Retina page area).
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
