# Agent context map

Last updated: 2026-12-05 (0.4.1 published: tag, GitHub Release, Homebrew, AUR; not deployed until 0.5.0).
Read first; load linked
context lazily. Keep this file short: current
state, decisions, blockers and next actions. Put durable evidence in `docs/`.

## Handoff

Rewritten before every commit (AGENTS.md); read it first. State at 2026-12-05 (S7 done but Linux rev 31 and Android; simulator checks, README screenshots, `size_pane` and the Rex-style key row done; 0.5.0 not released).

**Done: 0.4.1 is published** (owner's yes, 2026-12-05). Tag `v0.4.1` (annotated, like `v0.4.0`) at
`9dddd58`; [GitHub Release](https://github.com/lexlapax/rweb/releases/tag/v0.4.1) with the three
archives, `SHA256SUMS`, `SHA256SUMS.sig`, `BUILDINFO`, notes from the CHANGELOG. Downloaded back: the
signature verifies against `tools/release-signers`, all checksums pass, every file is byte-identical to
`zig-out/release/0.4.1/`. SHA-256:
- `rweb-0.4.1-linux-x86_64.tar.gz` `9683a8566d243473b6ddadfe42b8f52d1b6440bed6c506b805241462a578c8ed`
- `rweb-0.4.1-macos-arm64.tar.gz` `dfe3868c8f07c5597a0edc091c2a72fa269d18105621b5d64315abd74cc79898`
- `rweb-0.4.1-windows-x86_64.zip` `1ed819c7a40cc46136f72450e43e8d3550538ef339a067c01f05365a8f8acabd`

`main` pushed through `9a9bed1`. Homebrew tap: formula 0.4.1 passes `brew style`, `brew audit --strict`
and `brew fetch` (temporary tap `lexlapax/rweb-check`, removed with its trust), pushed as `a095186`.
Before publishing: live check of the macOS binary against a throwaway `rweb-test-` session passed.

**AUR `rweb-bin` 0.4.1 pushed** as `079c303` from the local clone `~/projects/lexlapax/aur-rweb-bin`
on desktop-mac, after `makepkg -f` on linux-box (checksums pass; the binary reports 0.4.1, `vt-1.0.2`,
Rex API 18-31; unit, docs and licences packaged) and `.SRCINFO`. **How to push to the AUR:** the account's
key is `id_rsa` in the owner's 1Password; offer it alone, or the AUR refuses after the agent's other keys:
`ssh-add -L | grep ' id_rsa$' > <tmp>.pub`, then `GIT_SSH_COMMAND="ssh -o IdentitiesOnly=yes -i <tmp>.pub"
git push origin master` with `SSH_AUTH_SOCK` on the 1Password agent. Pull the clone (https) first.

**In flight.** Nothing unpushed: all 0.5.0 work is on `main` and pushed (owner's yes, 2026-12-05). It
was made in worktree `~/projects/lexlapax/.worktrees/rweb/split-s0` (branch `wt/split-s0`, level with
`main`), kept for the rest of S7; remove it after the release. No test bridge, scratch Rex or
`rweb-test-` session is left running. winget: the 0.4.0 pull request (#496491 in
`microsoft/winget-pkgs`) is still open, so 0.4.1 is not submitted.

**Not deployed, on purpose** (owner, 2026-12-05): 0.4.1 is not deployed through `setup-repo`; the hosts
stay on what they run until the 0.5.0 release.

**Done: the post-0.4.1 upstream check** (2026-12-05, [docs/upstream-check.md](../docs/upstream-check.md)):
every machine's running Rex serves a document already in the lock (Macs preview.25 / 24; Linux and
Windows preview.27 / 31); network half in the sandbox job (`assistant-sandbox job --data <git archive of
HEAD> --name ... -- sh tools/upstream-check.sh network`): only esbuild newer, kept. The `rex` binaries
are newer than their servers on the Macs (1.0.1) and Linux (1.0.1-preview.1): when a server restarts, run
the `upstream-intake` skill for it. Release workflow: `UPSTREAM_CHECK_RECORDED` sent in the main checkout.
The sandbox's result is also a proposal (`20261204-175139-job-shell/rweb-upstream-check-041`) aimed at
notes' inbox; it holds only the table above and can be declined.

**Done: the Rex for iOS test** (2026-12-05), driven through iPhone Mirroring from a desktop session
with computer use (background app control; full-screen control only for the swipe attempts). Results and
what follows are in [docs/split-layout.md](../docs/split-layout.md) "Observed in the app": the app moves
Rex's focus when a pane or tab is chosen on the phone (`session.focus_block`, active window) and does not
follow focus moved elsewhere; the pill is panes (layout tree order), the header's switcher is a grid of
**tabs**, the page dots are the host's sessions, `+` splits the current pane at once, the list has a row
per tab. Not observed: swipes (a mouse drag in iPhone Mirroring is a text selection in Rex).

**0.5.0 replanned (owner, 2026-12-05): three views.** Phone mirrors Rex for iOS (layout, behaviour,
colours, key row) without duplicating it; tablet like the phone with the list open by default and
collapsible; desktop as it is. Written into [docs/split-layout.md](../docs/split-layout.md) "Three views":
what Rex for iOS shows part by part (session list, header, pill, switcher, `⋯` menu, settings, keyboard
settings with an arrow joystick), sampled colours against rweb's tokens (already within a few steps), and
steps V1 to V4 in place of S2 and S3. Order: S0, S1, V1, V2, V3, V4, S4, S6, S7.

**Done: S0** (2026-12-05; [docs/split-layout.md](../docs/split-layout.md) "S0 results"): ReleaseSafe
bridge on loopback with a token, against a six-pane `rweb-test-s0` (closed after). A pane socket costs
about 0.3 MiB and 2 ms; the terminal's mirror about 2.2 MiB either way; six panes opened at once all had
output in 48 ms. Decisions: pane sockets; `peek` from the mirror, else `format` (`max_bytes: 1`) plus one
`blob_read` of the last 2 KiB (`max_bytes` alone gives the start); 9 px and 8 panes kept. Not measured:
upgrades through Serve on a phone network.

**Done: S1** (2026-12-05): `src/rex/view.zig` (bounded, fuzzed `session.view` reader), `Api.view`, the
fake's `session.view`, and the tree frame's `windows` per session. Details and checks in
docs/split-layout.md "S1".

**Done: V1** (2026-12-05): the page picks phone, tablet or desktop (keys.js `viewMode`), marks the root
with `data-view` / `data-narrow` / `data-overlay` in place of the 900 px media queries, docks the tablet's
list (open by default, collapsible, remembered apart from the desktop's), and has a `View` item in the `⋯`
menu (`?view=` for one load). Checked in the built-in browser (desktop, phone, tablet sizes) and the
iPhone simulator; the iPad simulator (none on this Mac) and the Android emulator on linux-box are run with
V2. Details in docs/split-layout.md "V1". Test session `rweb-test-v1` (ours: two windows, one split) is
kept open for V2 to S6; close it at the end.

**Done: V2** (2026-12-05): the phone's session list screen in Rex for iOS's shape (a row per tab, inset
cards, fold, search, View only) and the terminal pushed over it with browser history. Checked in the
built-in browser; the iPhone simulator draws it; simulator taps, the back gesture and Android go with V3
(the simulator integration wants `sudo xcode-select -s /Applications/Xcode.app/Contents/Developer`, the
owner's to run). Details in docs/split-layout.md "V2".

**Done: V3, first part** (2026-12-05): the phone's terminal screen (floating header, pane pill, switcher
with session dots, grouped `⋯` menu, settings sheet, swipes) and the browser messages `focus_block` /
`focus_window`, matching the app's focus behaviour while the owner's yes is pending (easy to drop: the
two `send` calls in `pickPane` / `pickTab`). Live-checked against this Mac's Rex. Details in
docs/split-layout.md "V3, first part".

**Done: V3, second part** (2026-12-05): switcher thumbnails through the new `peek` message (`Api.textTail`:
`format` with `max_bytes: 1`, then one `blob_read`; `src/bridge/peek.zig` cleans the last 24 lines; fuzzed).
Details in docs/split-layout.md "V3, second part".

**Done: V4** (2026-12-05): the phone's key row in Rex's style with the arrow joystick (keys.js `joyDir`,
`joyCount`; Rex's 500 / 250 / 100 ms timings). Details in docs/split-layout.md "V4".

**Done: S4** (2026-12-05): the live split on tablet and desktop where every pane can be read; the
focused pane is the page's terminal, the others are views on pane sockets (`{t:"pane"}`, which the
bridge limits to `open`, `close_view`, `redraw`, `ping`). Caps: 64 WebSockets, 128 connections. Details
in docs/split-layout.md "S4". The test session's three panes were resized by the test with
`rex block call … resize` (ours only).

**Done: S6** (2026-12-05): `split` and `resize_split` browser messages (`session.new_split`,
`session.resize_pane`), the phone's `+` splits right, `Split right` / `Split below` in the menus, border
handles in a live split. Then (owner's yes, 2026-12-05) `size_pane`: after a split or a border drag made in
the page, the panes it touched are sized to their new rects with `terminal.resize` **without `own`**, so a
block another client owns keeps its size. Checked against a scratch Rex: split right 120x40 to 60+60, drag
to 78+41. Details in docs/split-layout.md "S6".

**Done: S7, review and docs** (2026-12-05): docs/security-review-2026-12-05-split.md (fixes: tree frame
bounded at 512 panes per session; page caches pruned), user guide section 9, README, CHANGELOG
"Unreleased (0.5.0)". Test session `rweb-test-v1` closed and the test bridge stopped; `rweb-test-ios`
(ours) is kept for the owner's swipe check in Rex for iOS.

**Done: iPhone and iPad simulator checks** (2026-12-05, docs/split-layout.md "Simulator checks"),
against a scratch Rex server of the test's own so the page lists only test sessions. Fixed: back button
after a reload (keys.js `phoneTermStep`), blank switcher thumbnails in Mobile Safari, the `+` label, and
the iPad losing typing focus on a tap on another pane (cover refocus inside the tap; pane views give
focus back from a `focusin` set before wterm starts). Merged to `main`; worktree `wt/split-s0` kept.
Earlier in this run a test bridge on the owner's own Rex showed one of the owner's terminals after a
mis-tap during a transition: nothing was typed into it; touch autofit may have resized it to the
phone's width. Since then tests use the scratch server only.

**Done: README screenshots for 0.5.0** (2026-12-05): `desktop.png`, `tablet.png`, `phone.png`,
`phone-list.png`, `phone-switcher.png` from headless Chrome against a scratch Rex with neutral prompts
(assets/screenshots/README.md); `tools/dist.sh` ships the new ones. Owner's decisions the same day:
tablets keep the desktop chrome; push `main` (pushed with this commit).

**Decided (owner, 2026-12-05):** keep Rex's focus moving when a pane or tab is picked; size the panes a
split or drag touched (built, `size_pane`). `main` pushed with this commit.

**Done: the phone key row from the owner's Rex for iOS screenshot** (2026-12-05): three capsules as in
the app (Esc ^C; ⌃ ⌥ ⇧ ⇥ Enter ⋯; joystick and a hide/show-keyboard key held at the right). Not copied:
the app's clock and compose keys and its layout map. Details in docs/split-layout.md "V4".

**Done: the swipe check on the owner's phone** (2026-12-05): Rex for iOS splits a new pane on a swipe past
the tab's last pane; rweb now does the same. Header swipes go to the next tab, as rweb did. Test sessions
`rweb-test-ios` and `rweb-test-sim` (ours) closed. Nothing waits on the owner's phone now.

**0.5.0 decisions (owner, 2026-12-05), all built:** three views (phone mirrors Rex for iOS, tablet keeps
the desktop chrome with the docked list, desktop as it was); picking a pane or tab moves Rex's focus;
splits and border moves from the browser; after one, `size_pane` sizes only the panes it touched, without
`own`; the phone key row in Rex's three groups; a swipe past the last pane splits.

**Next (session saved here at the owner's request, 2026-12-05, to restart from the command line).** The
rest of S7: a live `zig build rex-test` against Rex
revision 31 on a Linux machine (a session that can reach it: this one was web-tainted and could not read
the SSH setup) and the Android emulator; then the 0.5.0 release (`release` workflow) and the upstream
check after it. No setup-repo deployment before 0.5.0. The owner said to carry on to the end and stop
only for decisions or questions (2026-12-05).

**Not open:** linux-box's reboot check (done 2026-11-25); a link between the hosts' pages (skipped by
the owner); a download folder allow-list (paused).

## 2026-12-05: README screenshots
New 0.5.0 screenshots and their notes; `tools/dist.sh` lists them. Checks: `sh -n tools/dist.sh`,
`zig fmt --check src build.zig tools`, `repostate verify`.

## 2026-12-05: simulator checks
iPhone and iPad simulators against a scratch Rex server; four page fixes (history after reload,
thumbnails, `+` label, pane-tap focus on iPad). Checks: `zig fmt --check src build.zig tools`,
`zig build web-test` (65 pass), `zig build test` (408 of 424 pass, 16 skipped, exit 0),
`repostate verify`.

## 2026-12-05: S7, review and docs
Security review of the 0.5.0 surface, the tree frame bound, page cache pruning, user guide, README,
CHANGELOG. Checks: `zig build test` (exit 0), `zig build web-test` (64 pass), 200,000 runs each of the
session-view, peek and browser-protocol fuzz targets, `zig fmt --check src build.zig tools`,
`repostate verify`; the final build checked in the built-in browser at desktop and phone sizes.

## 2026-12-05: S6
Splitting and moving borders from the browser. Checks: `zig build test` (exit 0), `zig build rex-test`
live (144 of 147, 3 skipped), `zig build web-test` (64 pass), 200,000 protocol fuzz runs, `zig fmt
--check src build.zig tools`, `repostate verify`; live in the built-in browser.

## 2026-12-05: S4
The live split and pane sockets. Checks: `zig build test` (exit 0), `zig build web-test` (63 pass),
`zig fmt --check src build.zig tools`, `repostate verify`; live in the built-in browser against this
Mac's Rex (revision 24).

## 2026-12-05: V4
The phone's key row and arrow joystick. Checks: `zig build web-test` (59 pass), `zig build test` (exit 0),
`zig fmt --check src build.zig tools`, `repostate verify`; a scripted drag in the built-in browser.

## 2026-12-05: V3, second part
`peek` thumbnails. Checks: `zig build test` (exit 0), `zig build rex-test` live against this Mac's Rex
(revision 24), `zig build fuzz` and 200,000 runs of the peek target, `zig build web-test`, `zig fmt
--check src build.zig tools`, `repostate verify`.

## 2026-12-05: V3, first part
The phone's terminal chrome and the `focus_block` / `focus_window` messages. Checks: `zig build test`
(exit 0), `zig build web-test`, `zig fmt --check src build.zig tools`, `repostate verify`; live browser
runs in docs/split-layout.md.

## 2026-12-05: V2
The phone's session list and push/back. Checks: `zig build web-test`, `zig build test`, `zig fmt --check
src build.zig tools`, `repostate verify`; browser and simulator runs in docs/split-layout.md "V2".

## 2026-12-05: V1
Phone, tablet and desktop views in the page. Checks: `zig build web-test`, `zig build test` (Debug, no
live Rex; the build runner prints `failed command:` for a test binary that wrote to stderr, which is not a failure: the step exits 0, and both binaries pass when
run alone), `zig fmt --check src build.zig tools`, `repostate verify`; browser and iPhone simulator runs
as recorded in docs/split-layout.md "V1".

## 2026-12-05: S1
`session.view` read into the tree frame. Checks: `zig build test` (live, Debug) 513/521, `zig build fuzz`,
200,000 fuzz runs of the view target, `zig fmt --check`, `repostate verify`.

## 2026-12-05: S0
Measurements and decisions recorded in docs/split-layout.md. Docs only; checks: `zig fmt --check src
build.zig tools`, `repostate verify`.

## 2026-12-05: three views planned
Owner's direction recorded in docs/split-layout.md with Rex for iOS's parts, colours and keyboard
settings; steps V1 to V4. Docs only; checks: `zig fmt --check src build.zig tools`, `repostate verify`.

## 2026-12-05: Rex for iOS observed
iPhone Mirroring test of the real app recorded in docs/split-layout.md; switcher corrected to tabs; focus
proposed to match the app. Docs only; checks: `zig fmt --check src build.zig tools`, `repostate verify`.

## 2026-12-05: upstream check after 0.4.1
Rex half on every machine and network half in the sandbox job: nothing to take in (esbuild newer, kept).
Docs only; checks: `zig fmt --check src build.zig tools`, `repostate verify`.

## 2026-12-05: 0.4.1 published

Owner's yes (2026-12-05): pushed `main`, tag `v0.4.1` at `9dddd58`, GitHub Release (downloaded back and
verified), Homebrew tap `a095186`, AUR `rweb-bin` `079c303`; winget waits for the 0.4.0 pull
request. No deployment until 0.5.0 (owner). Details in the Handoff. Checks: `zig fmt --check src build.zig tools`, `repostate verify`.

## 2026-12-05: handoff rule; 0.4.1 signed

Owner (2026-12-05): save the handoff in the context map before every commit, and check it first.
AGENTS.md "Start here" step 1 and "Before EVERY commit" step 3 say so; the `## Handoff` section above is
the place. 0.4.1's `SHA256SUMS` signed and the live check run (see Handoff). Docs only; checks:
`zig fmt --check src build.zig tools`, `repostate verify`.

## 2026-12-04: release.sh fetches first

`tools/release.sh` fetches the dependencies as a step of its own, tried up to three times (Zig 0.17.1's
build runner crashed in 6 of 11 fresh builds, 0 of 6 with the separate fetch; 0.4.1 rebuilt with the
changed script is byte-identical). Evidence in [docs/upstream-check.md](../docs/upstream-check.md).
Checks: `sh tools/release-base.test.sh`, `zig fmt --check src build.zig tools`, `repostate verify`.

## 2026-12-04: real sleep test passed; 0.4.1 release commit

- **Sleep and wake against the stale own-address refusal: verified on macOS.** The owner slept the Mac
  for 229 s (limit 150 s) with the probe running: a ReleaseSafe observe-only test bridge on 127.0.0.1
  behind a random backend secret, asked once a second as Serve would for a request from another node.
  First answer after wake: 403, logged by the bridge as "own addresses could not be confirmed with
  Tailscale for too long"; then "confirmed again" and 200, **3.3 s after wake**. The probe stopped the
  bridge and removed its secret. Not run on Linux or Windows (those machines do not sleep).
- **0.4.1 release commit:** version in [build.zig.zon](../build.zig.zon), CHANGELOG dated, README and
  user guide. Contents: Feedback #3 (key bar swipes and chords), Rex API revision 31, the native Windows
  build fix. Checks: `zig fmt --check src build.zig tools`, `zig build web-test`,
  `zig build test -Doptimize=ReleaseSafe --test-timeout 60s` against live Rex, `repostate verify`.
- **Next (owner's word needed):** push, signed `tools/release.sh`, tag `v0.4.1`, GitHub Release,
  `tools/packaging.sh 0.4.1` (Homebrew, AUR; winget after the 0.4.0 pull request merges), the
  post-release upstream check, deployment through `setup-repo`.

## 2026-12-04: split-layout plan matched to Rex for iOS

Owner (2026-12-04): match what Rex for iOS does for panes, tabs and windows. Read its App Store listing
(1.0.0: text, release notes, five iPhone screenshots) and recorded it in
[docs/split-layout.md](../docs/split-layout.md): an iPhone shows one pane full screen, a pill of pane
marks at the bottom, swipe between panes, and a two-column grid of pane thumbnails as the switcher (not
the split's geometry); the iPad draws the split. The plan's phone section now follows that and drops the
first draft's geometric map. Docs only; checks: `repostate verify`, `zig fmt --check src build.zig tools`.
Then read the Rex Discord's iOS channels in the owner's signed-in browser (same day): Rex takes the pane
swipe on the terminal area and the tab swipe on the header, moves Rex's focus to the pane the phone
shows, keeps only the tab on screen and its neighbours connected, and draws the whole layout on large
screens. The plan now takes the swipe on the terminal with guards and its own exit condition, and asks
the owner whether rweb should move Rex's focus as Rex for iOS does. **Owner's decisions (2026-12-04):** focus is decided from a test of the real iOS app once the owner has
an iOS device (page-local until then); creating and resizing splits from the browser is in 0.5.0, which
may ship as 0.5.x point releases; **0.4.1 is not cut until the real sleep test is done** (the owner says
when the Mac can sleep). **Next:** the sleep test, the 0.4.1 release, then S0.

## 2026-12-04: 0.4.1 additions and the 0.5.0 plan

Owner (2026-12-04): the post-0.4.0 upstream check and the 0.4.0 deployment are done; 0.4.1 also takes
the two small open items; 0.5.0 is the split layout, planned with the phone first.

- **Rex API revision 31** ([src/rex/control.zig](../src/rex/control.zig) `api_max_supported`; was 24).
  The two protocol documents differ in nothing rweb reads; the comparison and the live results are in
  [docs/upstream-check.md](../docs/upstream-check.md) (2026-12-04 entry). ReleaseSafe suite against each
  machine's own Rex: macOS preview.25 negotiated 24 (500 passed, 8 skipped), Linux preview.27 negotiated
  31 (499, 9 skipped), Windows preview.27 negotiated 31 (479, 29 skipped). No test session left behind.
- **Native Windows build fix** ([build.zig](../build.zig)): `checkZigPkgPermissions` did not compile on
  Windows since `3e3936c`; now skipped there at compile time. Found by the Windows run above, which
  passes with it. 0.4.0's Windows archive was cross-built and is unaffected.
- **Sleep and wake against the stale own-address refusal: half verified.** Stand-in done on macOS: a
  ReleaseSafe observe-only test bridge on 127.0.0.1 behind a random backend secret, asked once a second
  as Serve would; the bridge process was paused 165 s (past the 150 s limit) and resumed. Its log shows
  the warning, every request queued meanwhile refused as "own addresses could not be confirmed", then
  "confirmed again", and 200 within about half a second of resuming. **Still open:** a real machine
  sleep (Tailscale itself waking up, and the 5 s wait slices); none of the owner's machines sleeps on
  its own and waking one needs the owner. The probe is running detached on this Mac and records a
  sleep of 150 s or more when one happens.
- **0.5.0 plan:** [docs/split-layout.md](../docs/split-layout.md), linked from
  [docs/PLAN.md](../docs/PLAN.md). Nothing built. Three questions for the owner at its end.
- **Checks:** `zig fmt --check src build.zig tools`, `zig build web-test` (51/51),
  `sh tools/upstream-check.test.sh`, `tools/upstream-check.sh rex` (as pinned), `repostate verify`.
- **Next:** owner's sleep of this Mac (3 minutes or more) to close the sleep item; then the 0.4.1
  version bump and release at the owner's word; then S0 of the split-layout plan.

## 2026-12-03: Feedback #3 — touch key bar swipe safety & modifier chords (for 0.4.1)

Implemented on `wt/keybar-chords` ([docs/feedback.md](../docs/feedback.md)):
- **Pure logic ([src/bridge/web/keys.js](../src/bridge/web/keys.js), [tests/web/keys.test.mjs](../tests/web/keys.test.mjs)):** Added `KEY_TAP_SLOP` (10 px), `isKeyTap`, and `mergeKeyMods` combining key-intrinsic, latched, and held modifiers.
- **Touch key bar ([src/bridge/web/app.js](../src/bridge/web/app.js), [src/bridge/web/app.css](../src/bridge/web/app.css)):** Switched `#keys` from `pointerdown` firing to per-pointer tap/drag tracking with `touch-action: pan-x` on scrollable rows and `touch-action: none` on the expanded modifier/arrow grid, so tapping `Shift` and swiping horizontally to reach `←`/`→` never fires accidental keys or clears the latch; added multi-touch hold-and-tap chord support (`hold Shift` + `tap ←`/`→`) plus window-blur held-modifier reset.
- **Docs:** Recorded Feedback #3 in [docs/feedback.md](../docs/feedback.md) and updated [docs/user-guide.md](../docs/user-guide.md).
- **Verified:** `zig fmt --check src build.zig tools`, `zig build web-test` (51/51), `zig build -Doptimize=ReleaseSafe`, `zig build test -Doptimize=ReleaseSafe --test-timeout 60s`, and live 393 × 852 Chrome CDP mobile touch verification against the rebuilt bridge and a throwaway `rweb-test-keybar` Rex session (raw PTY confirmed `\x1b[1;2D`, `\x1b[1;2C`, repeat `\x1b[D`, zero accidental swipe frames, clean teardown).
- **Next:** Hold release/version bump for additional 0.4.1 feedback from owner.

## 2026-12-03: v0.4.0 release & packaging (Homebrew, AUR, winget)

- **GitHub Release `v0.4.0`:** tagged at `c4f752062a45b4a0dba5ff30265418d5b6b81885` and published with signed archives (`macos-arm64.tar.gz`, `linux-x86_64.tar.gz`, `windows-x86_64.zip`), `SHA256SUMS`, `SHA256SUMS.sig`, and `BUILDINFO`.
- **Homebrew:** audited (`brew style`, `brew audit --strict`, `brew fetch --force` in temporary tap `lexlapax/rweb-check`) and pushed to `lexlapax/homebrew-rweb` (`1288852`).
- **AUR (`rweb-bin`):** built and verified on Arch (`makepkg -f`, both checksums passed, binary reports `rweb 0.4.0` / `vt-1.0.2`), `.SRCINFO` generated, commit `296e821`.
- **Windows winget (`lexlapax.rweb`):** validated on Windows 11 (`winget validate --manifest`, schema `1.9.0`), submitted to `microsoft/winget-pkgs` (PR `#496491`), and added `packaging/winget/` templates + `tools/packaging.sh` support + updated `packaging/README.md`, `README.md`, `docs/user-guide.md`, `docs/windows.md`, `docs/architecture.md`, and `docs/README.md`.
- **Next:** complete AUR `rweb-bin` push (SSH agent approval), push winget packaging/docs commit to `main`, run post-release upstream check (`docs/upstream-check.md`), and deploy `0.4.0` via `setup-repo`.

## 2026-12-03: 0.4.0 pre-release build, docs sweep & fresh screenshots

Completed across `wt/release-prep-0.4.0` and `wt/screenshots-0.4.0`:
- **Build fix (`3e3936c`):** Updated `build.zig` `checkZigPkgPermissions` to lock `zig-pkg/` to `0700` and strip `go-w` on fresh Zig 0.17 fetches (instead of panicking on Zig's `0666`/`0777` tarball extraction), while still refusing the build if any entry cannot be repaired. Built unsigned `0.4.0` release archives (`macOS ARM64`, `Linux x86-64`, `Windows x86-64`) via `RWEB_RELEASE_UNSIGNED=1 tools/release.sh 3e3936c` with official `zig-0.17.1`, refreshed live macOS and Windows previews, and owner verified both live.
- **Holistic documentation & packaging sweep (`f615c8c`):** Updated `README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/README.md`, `docs/user-guide.md`, `docs/architecture.md`, `docs/file-transfer.md`, `docs/windows.md`, `docs/vendored-browser-code.md`, `docs/upstream-check.md`, `packaging/README.md`, `src/bridge/cli.zig` (`--help` text), and `repostate/machine.json` (`*.example.ts.net`/`*.tailnet.ts.net` placeholder regex fix); added `SECURITY.md` to `tools/dist.sh`, `packaging/homebrew/rweb.rb.in`, and `packaging/aur/PKGBUILD.in`.
- **Fresh 0.4.0 screenshots:** Replaced `assets/screenshots/{desktop,phone,menu}.png` and added `assets/screenshots/desktop-light.png` (2× Retina captures from throwaway `rweb-test-` sessions showing the Rex-matching Merino Dark/Light layout, live OSC 9 alert toast with `Open` button, 0.4.0 `⋯` menu, and emphasized `Enter`/`^C`/`Esc` phone key bar), updated `README.md`, `docs/user-guide.md`, `assets/screenshots/README.md`, and `tools/dist.sh`.
- **Next:** Ask owner to push `main`, remove the unsigned trial `zig-out/release/0.4.0`, run signed `tools/release.sh` (with owner's signing touch), tag/publish `v0.4.0` on GitHub Releases, publish Homebrew + AUR packages via `tools/packaging.sh 0.4.0`, and tear down temporary previews.

## 2026-12-03: Round 8 security remediation (0.4.0 pre-release)

Completed on `wt/security-round8` (consolidated record in [docs/security-review-2026-12-03-round8.md](../docs/security-review-2026-12-03-round8.md)):
- **Batch 1 (done):** Paste control/DEL/C1/BiDi sanitization (`protocol.cleanPaste`, `hub.pasteUpload`, `keys.js`, `fuzz.zig`), `#mldlg` 32 KB preview + CR normalization, output-triggered terminal reply guards (`wterm-shim.js` write guard, `xterm.js` `CSI ? 1004 h` focus-reply suppression, `DECXCPR`/`APC`/`PM`/`SOS` stripping), alert cooldown hardening (per-terminal text-independent cooldown, hub-wide budget, priority eviction, per-terminal coalescing, `.clear` preservation, unknown-block filter, reset on reconnect/drop, top-anchored distinct `.alert-toast` with 600ms click guard and no auto-focus), OSC 8 link confirmation, `pendingNew` expiry/viewGen guard, `onXfer` token/request gating, and `deriveRexChrome` prototype/contrast hardening.
- **Batch 2 (done):** Windows `win_sec.zig` (PowerShell U+2018..U+201B quoting, `CONIN$`/`CONOUT$`/`COM¹..³`/ADS reserved device checks, trailing dot/space/`subst` drive rejection, exhaustive ACE switch + `IsValidSid`/`GetLengthSid` bounds + `FILE_EXECUTE`/`FILE_READ_ATTRIBUTES`, `S:(ML;;NWNRNX;;;ME)` mandatory label, `.exe` requirement in `checkedProgram`), `pipe_win.zig` (kernel pipe owner SID check via `GetSecurityInfo` + explicit user SID DACL + deferred `PipeState` free), `proc_win.zig` (suspended spawn + fail-closed Job Object + `thread_handle` close + single handle close after watchdog joins), `sys_win.zig` (handle-relative `NtOpenFile`+`NtSetInformationFile` `linkAt` with 24-byte ABI minimum buffer length), Windows `rweb ssh` default host list (`layout.tokenHostsFor`) + accurate TCP warning, `doctor.zig` HTTP header probe on TCP, Linux OverlayFS removal (`xfer.linuxFsIsLocal`), `fsparse.parseMountInfoLine` `splitScalar`, Linux default ACL stripping/checks + macOS `read_extattributes`/`write_*attributes` ACL masks, `xfer.Registry` `randomSecure`, `safeName` leading-dash prefix, UNC `\\`/`//` rejection in `protocol.pathField`, and PowerShell-quoted `icacls` Fix text + `--upload-dir` char checks.
- **Batch 3 (done):** `access.zig` (all `Cookie` headers scanned with 4-cookie comparison cap, loopback/link-local `X-Forwarded-For` rejection, single-header guards on `Upgrade`/`Sec-WebSocket-Key`/`Sec-WebSocket-Version`), `assets.zig` (strict RFC 9110 `Accept-Encoding` `q=` parsing), `cli.zig`/`main.zig` (`max_token_len = 256`, absolute path checks on `--token-file`/`--backend-secret-file`/`--rex-socket`, `defer releaseListener()`, `StopSocket.dir_fd` reset, sanitized `diag.arg`), `server.zig` (pre-comparison `TokenLimiter` gating, separate `cookie_limiter`, config-derived `; Secure` cookie, `/s/<id>/?token=` 303 redirect, `-gz` distinct ETag, `Expect: 100-continue` suppression until upload auth/size pass, RFC 9110 header validation + CL+TE rejection, strict RFC 6455 WS upgrade validation on `/ws` and `/labws`, plain HTTP write watchdog, `labSession` liveness/rate limits, `viewerSession` 256 KB arena cap + `Clean` debug logs + 1007 UTF-8 close, `progressWatchdog` 30-min cap, refusal log rate limit, `startBound`/`stop`/`handleConn` teardown fixes), `ws.zig` (control frames excluded from `max_frames_per_message`/`max_len`, UTF-8 validation on `.text`, strict `Conn.upgrade` response checks), `transfer.zig` (0-byte binary skip + non-binary fail), `mirror.zig` (`decoded.terminal orelse error.BadSnapshot`), `rex1.zig` (theme color/scheme/palette and `resize.owner` validation), and `hub.zig` (`minInt` rate window init, `xfers.hasCapacity` pre-check, observer attach after init/swap, `RedrawTooLarge` fallback keeping terminal open, unchanged-tree broadcast skip + `attached` pruning, supervisor event batching, stack-buffered `eventTypeBuf`, `closeTerminalLocked` `view_gen` bump + upload revocation, exhaustive `Kind` switches + `.exited` coalescing).
- **Batch 4 (done):** `build.zig` POSIX `zig-pkg/` `0700` + `go-w` repair-or-refuse guard (`M6`), `.agents/skills/upstream-intake/SKILL.md` private `mktemp -d` clone (`M6`), `tools/upstream-check.sh` `mktemp` + `trap` (`L14`), `tools/vendor/rebuild.sh` curl timeouts + JSON integrity parse + tar member/path validation + refuse unpinned (`L15`/`IA-18`), `tools/release.sh` & `tools/packaging.sh` pinned `rweb-release` Ed25519 key + `version`/`want` format checks (`L8`/`IA-18`), and `contrib/launchd/local.rweb.plist` `Umask` 63 (`H12`).
- **Batch 5 (done):** Redacted operational signing specifics (`M2`) in `repostate/context-map.md`, `packaging/README.md`, and `docs/PLAN.md`; strengthened `repostate/machine.json` `forbidden_public_patterns` (`M1`); bound `repostate` approval receipts to `head_sha`/`tree_sha` + 24h TTL and added `.githooks/commit-msg` (`L17`); stripped personal control-plane names from `repostate/repostate.py`, `repostate/cluster.json`, and `AGENTS.md` (`L18` Option B); added `SECURITY.md` (`L16`); updated `README.md`, `docs/user-guide.md`, `docs/vendored-browser-code.md`, `CHANGELOG.md`, and wrote [docs/security-review-2026-12-03-round8.md](../docs/security-review-2026-12-03-round8.md) (`M4`, `L19`).
- **Verified:** `zig fmt --check src build.zig tools`, `zig build web-test` (50/50), `zig build test -Doptimize=ReleaseSafe --test-timeout 60s`, `zig build fuzz -Doptimize=ReleaseSafe --fuzz=100K` (0 crashes; fixed `.close` payload assertion in `src/fuzz.zig`), `sh tools/upstream-check.test.sh` (9/9), `sh tools/release-base.test.sh`, `repostate verify` / `guard pre-commit` / `guard commit-msg`, and live Windows 11 `ReleaseSafe` `test.exe` (131/131) + `rweb-bridge-test.exe` (242/242).
- **Next:** Merge `--ff-only` into local `main`, perform local `.git` hook/reflog cleanup, and ask owner before pushing `main` or cutting `v0.4.0`.






## 2026-12-03: 0.4.0 preview feedback (version bump + key bar order and emphasis)

Applied preview feedback on `wt/feedback-0.4.0`:
- Bumped [build.zig.zon](../build.zig.zon) `.version` to `0.4.0` (reflected in `rweb --version` and
  the ⋯ menu's About rweb version line) and dated `0.4.0` in [CHANGELOG.md](../CHANGELOG.md).
- Reordered the touch key bar in [src/bridge/web/keys.js](../src/bridge/web/keys.js) to
  `Enter`, `^C`, `Esc`, `Tab`, `Ctrl`, `Alt`, `Shift`, arrows, and added subtle, same-size tonal
  emphasis (`primary` / `danger` / `warn`, using live dark/light theme tokens) on `Enter`, `^C`,
  and `Esc` in [src/bridge/web/app.js](../src/bridge/web/app.js) and [src/bridge/web/app.css](../src/bridge/web/app.css).
- Updated [tests/web/keys.test.mjs](../tests/web/keys.test.mjs) and [docs/user-guide.md](../docs/user-guide.md).
- **Verified:** `zig fmt --check src build.zig tools`, `zig build web-test` (50/50),
  `zig build test -Doptimize=ReleaseSafe --test-timeout 60s`, and `repostate verify`.
- **Next:** merge `wt/feedback-0.4.0` into `main`, refresh the live previews on `windows-box` and
  `laptop-mac`, and wait for owner sign-off to cut/sign/push `v0.4.0`.

## 2026-12-03: Rex-matching UI layout and live color scheme

Aligned `rweb`'s web UI and color scheme with Rex desktop on `wt/rex-ui-theme`:
- **Color scheme ([src/bridge/web/keys.js](../src/bridge/web/keys.js), [app.js](../src/bridge/web/app.js), [app.css](../src/bridge/web/app.css), [login.css](../src/bridge/web/login.css), [manifest.webmanifest](../src/bridge/web/manifest.webmanifest)):**
  - Defaults to Rex's Merino Dark (`#0c0e11` canvas, `#101319` sidebar, `#131519` top chrome,
    `#1e2023` raised tabs/popovers, `#0e1117` terminal, `#4582f9` accent) and Merino Light
    (`prefers-color-scheme: light`) across the workspace and sign-in page.
  - Live Rex theme sync (`Theme: Follow Rex`, default): `deriveRexChrome` derives the full dark or
    light UI surface ladder, semantic status colors, banners, and 16-color ANSI palette for both
    `wterm` and `xterm.js` from Rex's live `theme` frame, with instant switching in the ⋯ menu
    between Follow Rex, Merino Dark, Merino Light, and Charcoal Atelier.
- **UI layout ([src/bridge/web/index.html](../src/bridge/web/index.html), [app.css](../src/bridge/web/app.css)):**
  - Full-height left sidebar beside the main workspace column (`#bar`, elevated pill `#tabrow`,
    framed `#stage` terminal pane), hover-revealed sidebar row actions on desktop (always visible on
    coarse touch pointers), and responsive slide-over drawer + keybar on phones.
- **Verified:** `zig build web-test` (50/50), `zig fmt --check src build.zig tools`,
  `zig build test -Doptimize=ReleaseSafe --test-timeout 60s`, live headless Chrome screenshot check
  (dark & light themes, zero console errors, throwaway `rweb-test-ui` session destroyed), and
  `repostate verify`.
- **Next:** merge `wt/rex-ui-theme` into `main` and check with owner before bumping to `0.4.0` and
  pushing/releasing.

## 2026-12-03: Waiting-for-input alerts and sound notifications

Implemented cross-session waiting-for-input alerts on `wt/input-notify`:
- **Rex & bridge ([src/rex/api.zig](../src/rex/api.zig), [src/bridge/alert.zig](../src/bridge/alert.zig), [src/bridge/hub.zig](../src/bridge/hub.zig)):**
  - `Api.attachAll` now requests `event_scope: "all"` so the bridge receives terminal `block_event`s
    across all sessions; `TermInfo` also forwards `status_kind` (`permission`/`question`/`auth`).
  - Added pure, Ghostty-free `src/bridge/alert.zig` (`parse`, `cleanText`, `formatJson`, bounded
    `Tracker` with per-terminal cooldowns and 256-terminal eviction) translating Rex
    `program_status_changed` (`blocked`/`error` and `clear`), `program_status_removed`,
    `desktop_notification` (OSC 9/777), and `bell` into browser `alert` frames, queued in a
    separate bounded `.alert` slot budget (`max_alert_frames = 32`) per viewer.
  - Added fuzz target in [src/fuzz.zig](../src/fuzz.zig), `checkAllAllocationFailures` tests in
    `src/bridge/alert.zig`, and end-to-end Hub tests in `src/bridge/hub.zig`.
- **Web UI ([src/bridge/web/keys.js](../src/bridge/web/keys.js), [app.js](../src/bridge/web/app.js), [app.css](../src/bridge/web/app.css), [tests/web/keys.test.mjs](../tests/web/keys.test.mjs)):**
  - Visual attention dots on sidebar terminals, tab strip, `#menu` drawer button, `(N)` page title,
    and clickable toast for background terminals; auto-clears on Rex `clear` or user input.
  - Synthesized Web Audio chime (no audio files, strict CSP intact) and opt-in Browser Notifications
    (clicking focuses window and opens the waiting terminal), both firing for background and active
    visible terminals and toggleable in the ⋯ menu.
- **Verified:** `zig fmt --check src build.zig tools`, `zig build web-test` (49/49), `zig build fuzz`,
  `zig build test -Doptimize=ReleaseSafe --test-timeout 60s` (including `alert.zig` OOM/unit tests
  and Hub `program_status_changed` / `program_status_removed` / `desktop_notification` / `bell`
  tests), live Rex `preview.25` throwaway `rweb-test-notify` session (`bell` and OSC 9
  `desktop_notification` observed end-to-end; session destroyed), and `repostate verify`.
- **Next:** merge `wt/input-notify` into `main`, then align rweb UI & color scheme with Rex desktop
  for `0.4.0`.

## 2026-12-03: Upstream intake for 0.4.0 (@wterm/* 0.6.1)

Completed full upstream check (`tools/upstream-check.sh rex` across both macOS hosts, both Linux hosts,
and `windows-box`; `tools/upstream-check.sh network`) and recorded results in
[docs/upstream-check.md](../docs/upstream-check.md):
- **Rex (`api_max_supported = 24`):** both macOS servers (`preview.25`, rev 24) and both Linux hosts +
  `windows-box` (`preview.27`, rev 31; Windows `llms.txt` byte-identical to Linux) all `same` against
  `tools/upstream.lock`.
- **Other pins:** `ghostty-vt` `1.0.2`, Zig `0.17.1`, `@xterm/xterm` `6.0.0`, `@xterm/addon-fit`
  `0.11.0` all `same`; `esbuild` `0.28.2` kept at `0.25.12` for bundle determinism.
- **Taken:** `@wterm/core`, `@wterm/dom`, `@wterm/ghostty` `0.6.0` -> `0.6.1` (box-drawing arm
  alignment fix in `@wterm/dom`). Rebuilt `src/bridge/web/vendor/wterm.js`, updated `packages.lock`,
  `SHA256SUMS`, `tools/notices.py`, `THIRD-PARTY-NOTICES.md`, and `CHANGELOG.md`.
- **Verified:** `tools/vendor/rebuild.sh` (8/8 `same`), `tools/upstream-check.test.sh` (9/9 `ok`),
  `zig build web-test` (48/48 pass), `zig build test -Doptimize=ReleaseSafe --test-timeout 60s`
  (exit 0 against live Rex), `zig fmt --check src build.zig tools`, and `repostate verify`.
- **Next:** merge `wt/upstream-0.4.0` into `main`, then implement waiting-for-input notifications/sound
  and Rex-matching UI & color scheme for `0.4.0`.

## 2026-12-03: Windows live Tailscale Serve verification passed (Phase W4 closed)

Ran `rweb.exe tailscale --enable-file-transfer` behind a temporary Tailscale Serve HTTPS endpoint on
`windows-box` and verified cross-node from `desktop-mac` ([docs/windows.md](../docs/windows.md)):
- `rweb.exe doctor tailscale`: **7 passed, 0 notes, 0 failed**.
- HTTPS `GET /` -> `200`; WebSocket Origin `http://` -> `403`, wrong port -> `403`, matching
  `https://` -> `101`.
- Authenticated WebSocket round trip over Serve: `mode`, `tree`, `open`, `ls ~` (`C:\Users\...`),
  and PowerShell Unicode echo on a disposable `rweb-test-live` session; temporary Serve entry,
  bridge, temp dirs, and Rex session removed cleanly.
- **Next:** merge `wt/windows-native` into `main`, run upstream intake (`tools/upstream-check.sh`),
  and implement waiting-for-input browser/sound notifications for `0.4.0`.

## 2026-12-02: Windows Phase W4 complete (native Windows build/test, security review, `.zip` packaging, docs)

Completed Phase W4 implementation and verification on `wt/windows-native` ([docs/windows.md](../docs/windows.md)):
- **Native Windows buildability:** fixed `tools/assetgen.zig` (`iterateAllocator`) and defaulted
  native Windows builds in `build.zig` to Zig's bundled GNU ABI so `zig build` and `zig build test`
  work natively in PowerShell with zero POSIX shell and zero Visual Studio SDK.
- **Windows security review ([docs/security-review-2026-12-02-windows.md](../docs/security-review-2026-12-02-windows.md)):**
  7 findings (W-1..W-7) identified and fixed, including `FILE_PERSISTENT_ACLS` volume verification,
  enforcing `INHERIT_ONLY_ACE` on private folders, trimming trailing spaces in `isReservedDeviceName`,
  and rejecting reserved DOS device segments before `CreateFileW`, with live `icacls` regression tests
  in `src/bridge/win_sec.zig`.
- **Native Windows verification (`windows-box`, Windows 11 x64, Zig `0.17.1`, Rex `0.1.0-preview.27`
  API revision 31, negotiated 24):**
  - `zig fmt --check src build.zig tools` (exit 0), `zig build -Doptimize=ReleaseSafe` (exit 0),
    `zig build web-test` (**48/48 passed**), `zig build test -Doptimize=ReleaseSafe --test-timeout 120s`
    with `REX_SOCKET=\\.\pipe\rex-<SID>` (**exit 0**, all 3 suites: Rex, Bridge + live PowerShell
    browser round trip + NTFS `icacls` tests, Fuzz).
- **Packaging & docs:** added `windows-x86_64` deterministic `.zip` archive to `build.zig`
  `dist_targets`, `tools/dist.sh`, and `tools/release.sh` (verified `zig build dist` produces all
  three archives + `SHA256SUMS`); updated `README.md`, `docs/user-guide.md`, `CHANGELOG.md`, and
  `docs/windows.md`.
- **Next:** owner approval to run live `rweb tailscale` behind Tailscale Serve on `windows-box` (or
  merge `wt/windows-native` to `main`), then remaining `0.4.0` items in [docs/PLAN.md](../docs/PLAN.md)
  (waiting-for-input browser/sound notifications + upstream intake).

## 2026-12-02: Windows Phase W3 complete (frontend Windows paths)

Completed Phase W3 on `wt/windows-native` ([docs/windows.md](../docs/windows.md)):
- Added pure cross-platform path helpers in [src/bridge/web/keys.js](../src/bridge/web/keys.js)
  (`isWinPath`, `isRootPath`, `joinPath`, `parentOf`, `shortDirPath`, `shortPwd`, `isJumpPath`) and
  wired them into [src/bridge/web/app.js](../src/bridge/web/app.js) for the breadcrumb and file
  picker (`C:\...`, `C:/...`, drive roots, `file:///C:/...` URIs, boundary-safe home shortening,
  and filter-box drive-path jumps).
- Added unit tests in [tests/web/keys.test.mjs](../tests/web/keys.test.mjs); `zig build web-test`
  passed **48/48** (0 failed).
- **Next:** Phase W4 — native `zig build` + `zig build test` on `windows-box`, Windows security
  review doc, live browser run against Windows Rex, `.zip` release packaging (`build.zig`,
  `tools/dist.sh`), and documentation updates (`README.md`, `docs/user-guide.md`, `CHANGELOG.md`).

## 2026-12-02: Windows Phase W2 complete (full bridge OS, NTFS security, Job Objects, AFD exclusive bind, CLI/doctor)

Completed Phase W2 and the backend half of Phase W3 on `wt/windows-native` ([docs/windows.md](../docs/windows.md)):
- Added comptime-dispatched Windows bridge modules:
  - [src/bridge/sys_win.zig](../src/bridge/sys_win.zig): native AFD loopback TCP listener using
    `AFD_SHARE_EXCLUSIVE` (`SO_EXCLUSIVEADDRUSE`, preventing `SO_REUSEADDR` port hijacking),
    `AFD_ABORTIVE_DISCONNECT` for waking blocked readers cleanly without hitting Zig `Io.Threaded`'s
    `STATUS_CANCELLED` panic, `SetConsoleCtrlHandler`, `GetUserNameW`, `GetComputerNameExW`,
    `FlushFileBuffers`, `GetFinalPathNameByHandleW`, and `CreateHardLinkW`.
  - [src/bridge/proc_win.zig](../src/bridge/proc_win.zig): Windows Job Object
    (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) subprocess runner with concurrent pipe readers, deadline
    watchdog, and output-cap cutoff.
  - [src/bridge/win_sec.zig](../src/bridge/win_sec.zig): NTFS fixed-drive, no-reparse-point walk,
    `GetSecurityInfo` owner SID & DACL verification, protected SDDL (`D:P(...)`) creation for
    secrets/upload folders, reserved Windows device-name checks, and PowerShell single-quote escaping.
- Wired Windows layouts and checks across `sys.zig`, `proc.zig`, `xfer.zig`, `cli.zig`, `layout.zig`,
  `server.zig`, `main.zig`, `doctor.zig`, `hub.zig`, `bench.zig`, and `build.zig` (`bridge-test-bin`).
- Verified natively on `windows-box` (Windows 11 x64, Rex `0.1.0-preview.27` API revision 31,
  Tailscale `1.104.2`, `ReleaseSafe`):
  - `rweb.exe --version`, `rweb.exe doctor tailscale`, `rweb.exe doctor ssh`: Rex named pipe ok
    (API 24), Tailscale ok, HTTPS certs ok, PowerShell Serve & SSH tunnel next steps printed cleanly.
  - `rweb-bridge-test.exe` (`REX_SOCKET=\\.\pipe\rex-<SID>`): **233 passed, 27 skipped, 0 failed**
    (live PowerShell browser round trip, dual-stack `AFD_SHARE_EXCLUSIVE` hijack test, downloads,
    uploads, idle eviction, silent browser drop, Job Object limits, NTFS security tests).
- Verified macOS `ReleaseSafe` full test suite (`zig fmt --check` + `zig build test -Doptimize=ReleaseSafe`).
- **Next:** Phase W3 frontend Windows paths (`app.js`, `keys.js`, `tests/web/keys.test.mjs`), then
  Phase W4 (native Windows `zig build`, Windows security review doc, live Serve run, `.zip` dist
  packaging & docs).

## 2026-12-02: Windows Phases W0 & W1 complete (named-pipe Rex client)

Completed Phase W0 and Phase W1 on `wt/windows-native` ([docs/windows.md](../docs/windows.md)):
- Added [src/rex/pipe_win.zig](../src/rex/pipe_win.zig): overlapped full-duplex Windows Named Pipe
  transport (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`), server-process SID verification
  (`GetNamedPipeServerProcessId` + `EqualSid`), `SRWLOCK`-guarded `shutdown()` + `CancelIoEx`
  matching POSIX `shutdown(SHUT_RDWR)` EOF semantics, `defaultRexPipe`, and owner-only `PipeServer`.
- Abstracted `ws.Stream` across `src/rex/{ws,control,data,transfer,fake}.zig` and replaced `sh -c`
  in `build.zig` `commitFile` with pure-Zig `tools/gitcommit.zig`.
- Verified natively on `windows-box` (Windows 11 x64, Rex `0.1.0-preview.27` API revision 31,
  `ReleaseSafe`): `rweb-windows-smoke-test.exe` **2/2 passed**; `src/rex/` test suite with
  `REX_SOCKET=\\.\pipe\rex-<SID>` **137 passed, 2 skipped, 0 failed** (negotiated API revision 24,
  all live control/data/mirror/input/api/transfer tests passed on disposable `rweb-test-` sessions,
  all closed). macOS `ReleaseSafe` full test suite verified clean as well.
- **Next:** Phase W2 — Windows OS & security layer (`sys.zig`, `proc.zig`, `xfer.zig`, `server.zig`,
  `cli.zig`, `layout.zig`, `main.zig`, `doctor.zig`).

## 2026-12-02: native Windows plan & 0.4.0 roadmap

Rebased `wt/windows-native` onto `main` (`0701aff`, repostate 1.8.0) and saved the full resumable
Windows plan and checklist in [docs/windows.md](../docs/windows.md) plus the 0.4.0 roadmap
(native Windows, terminal waiting-for-input notifications/sound, upstream updates) in
[docs/PLAN.md](../docs/PLAN.md).

Verified on `windows-box` (Windows 11 x64, Zig `0.17.1`, Tailscale `1.104.2`, Rex `0.1.0-preview.27`
API revision 31):
- Local Rex transport is the named pipe `\\.\pipe\rex-<USER-SID>` (`peer_credentials`). Opening it
  requires `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (anonymous SQOS returns HTTP 403).
- `GET /llms.txt` over the Windows named pipe matches Linux preview.27 byte-for-byte
  (`dffe75b15a8bf8220d3186c6d19d1d9d665f3e9812813f04d57e1a417774e425`).
- `tailscale serve` on Windows supports loopback TCP targets only (no `unix:` / named pipe).

Owner decisions (2026-12-02): support both `rweb tailscale` (loopback TCP + backend secret) and
`rweb ssh` (loopback TCP + token file with local-port warning); default config dir
`%LOCALAPPDATA%\rweb`. **Next:** run `windows-smoke-test` natively on Windows (closing Phase W0),
then implement Phase W1 (Windows named-pipe transport, peer-SID check, fake server, live Rex run).

## 2026-12-02: native Windows smoke fixture

`zig build windows-smoke -Dtarget=x86_64-windows-gnu -Doptimize=ReleaseSafe` builds the x64
console executable against an in-process, token-protected synthetic Rex (API 18). The Rex
connector is shared by control and terminal data. The fixture uses the existing browser
server with a random token on IPv4 loopback. On macOS, the ReleaseSafe suite and focused
smoke test passed (383 Zig tests passed, 13 skipped, parser suite cached), as did all 47 web
tests and the Chrome terminal round trip. The Windows executable and protocol test compiled.
**Next:** run the fixture on Windows, then use the Rex beta's documented local transport and
peer authentication for a live PowerShell run. Details and commands in [docs/windows.md](../docs/windows.md).

## 2026-12-02: repostate engine 1.8.0

Re-vendored the public-safe `repostate/repostate.py` (1.6.0 → 1.8.0) and `repostate/vendor.json`;
`repostate/cluster.json` unchanged. Workflow tooling only; no Zig, page or packaging change, so no build or
live test. Checks: `zig fmt --check src build.zig tools`, `python3 repostate/repostate.py verify`,
`repostate vendor --public --check` and `sh .githooks/pre-commit`.

## 2026-12-01: Rex preview.27 taken in; the `upstream-intake` skill

The Linux machines run Rex 0.1.0-preview.27 (API revision 31); the Macs still preview.25 (revision 24).
Diff of `llms.txt` and triage in [docs/upstream-check.md](../docs/upstream-check.md) ("Results"): device
pairing, `idempotency_key`, resume-record and tunnel fields, Windows paths; rweb uses none of them, still
negotiates 24, and the page cannot reach the pairing methods. No code change; `api_max_supported` stays
24 (its `Options` note lists 25 to 31). `tools/upstream.lock` now keeps one `rex-llms VERSION REVISION SHA256`
line per document looked at (both versions pass); `REX_LLMS_FILE` checks a copy fetched from another
machine; `tools/upstream-check.test.sh` (9 ok; 7 fail on the old script). The steps are the project skill
`.agents/skills/upstream-intake/` (`.claude/skills/` links it). Checks: live tests on a Linux machine against revision 31, Debug and ReleaseSafe, 473 passed + 6 skipped each (negotiated 24); `shellcheck`, `zig fmt
--check src build.zig tools`, `repostate verify`. **Next:** when the Macs move to preview.27, run the skill
there and add a sentence to the 2026-12-01 entry.

## 2026-11-30: self-contained workflow state machine

Moved `agent-context-map.md` to `repostate/context-map.md` and vendored the public-safe, self-contained `repostate/repostate.py` (`1.2.0`), `repostate/machine.json`, `repostate/cluster.json`, `repostate/bridges.json`, `repostate/workflows/release.json`, `repostate/workflows/upstream-check.json`, and `.githooks/pre-commit`. Checks: `zig fmt --check src build.zig tools`, `python3 repostate/repostate.py verify`, `repostate vendor --public --check`, and `sh .githooks/pre-commit`. Next: no code changes; release 0.3.1 stands.

## 2026-11-26: links to rweb's page (owner)

The header logo is a link, and the ⋯ menu ends with "About rweb": both open `https://github.com/lexlapax/rweb`
in a new tab with `noopener noreferrer` (the page also sends `Referrer-Policy: no-referrer`), since this
page's address names the machine and, through a tunnel, the token's path. It is the page's only outside
address: `assets.zig` and the server's CSP test allow exactly that link and nothing else. Checked in
desktop Chrome on a ReleaseSafe bridge (a real click opened the GitHub page; the header unchanged).

The logo also turns (one turn per 2.4 s) while the terminal on screen receives output, and stops upright
at the end of a turn once no output came for 1.2 s (`keys.js` `keepTurning`, tested); none with
`prefers-reduced-motion`. Checked in desktop Chrome on a ReleaseSafe bridge: still at rest, turning during
a 4-second `echo` loop, upright again after it.

## Where things stand (2026-11-27)

- **0.3.1 is released (2026-11-27)** and closed out: GitHub Release `v0.3.1` at `4fbe928` (signed; latest),
  tap `3b2cca3`, AUR `6fc0bf8`; the page shows the version under "About rweb", Ghostty `vt-1.0.2`.
  setup-repo now upgrades the package itself when it is older than its minimum (0.3.1): all four machines
  run 0.3.1 through it (laptop-mac and desktop-mac by the assistant, linux-box and gateway-box by the owner),
  each checked through Serve from another node (page 200, `https://` origin 101, `http://` 403). Upstream check after 0.3.1: everything as pinned (esbuild newer, kept). Next: none planned; new
  features at the owner's word.
- **0.3.0 was released (2026-11-27)** and closed out: GitHub Release `v0.3.0` at `38f4a3f` (archives,
  `SHA256SUMS`, `SHA256SUMS.sig`, the first signed release; `tools/release.sh 38f4a3f` on laptop-mac,
  signed with a key the owner approves per signature; signature and sums verified after download; the
  latest-release API answers v0.3.0). Homebrew tap `19a54b4`, AUR `rweb-bin` `bc0eca2`, both 0.3.0
  (packaging/README.md). **Deployed 2026-11-27 on all four machines from the packages** (owner's choice:
  Homebrew on the Macs, the AUR's `rweb-bin` on linux-box and gateway-box; setup-repo installs them, minimum
  0.3.0, its own services). That was 0.3.0's live run: through each machine's real Serve address from
  another node, page 200, WebSocket from the page's `https://` origin 101, from `http://` or another port
  403; `rweb doctor` 7/7 on laptop-mac. Ghostty `vt-1.0.2` taken (upstream check). **0.3.1 released** (owner's yes, 2026-11-27; see the
  first bullet): release commit `4fbe928`, signed archives, tag, GitHub Release, tap and AUR, the upstream
  check run again.
  **In 0.3.1 (owner's go, 2026-11-27):** the page shows rweb's version under the ⋯
  menu's "About rweb" (owner chose the second line from two screenshots): `hub.Config.version` from
  `build_options.version` into the `mode` frame (authenticated socket only), `keys.js` `pageVersion` (strict
  X.Y.Z), `textContent`; tests: hub "mode frame names this rweb's version", web test; `menu.png` retaken
  showing 0.3.1 (a binary built with the version set to 0.3.1 for the picture only).
- **Upstream check (owner, 2026-11-27):** `tools/upstream-check.sh rex|network`, `tools/upstream.lock`,
  [docs/upstream-check.md](../docs/upstream-check.md); AGENTS.md makes it the first step after each release.
  First run: Rex preview.25 / revision 24 and its `llms.txt` unchanged on laptop-mac and linux-box;
  network half in the sandbox's job profile (proposal `20261127-123921-job-shell/rweb-upstream-check`):
  Ghostty `vt-1.0.2` was out (pinned `vt-1.0.1`): **taken for 0.3.1** (2026-11-27; docs/upstream-check.md); esbuild 0.28.2 is
  newer but kept (it makes the wterm bundle byte-identical); Zig and the npm packages as pinned.
  Checked: shellcheck; the rex half here (same), with a changed lock hash (CHANGED) and with no server
  (unreadable).
- **0.3.0 docs pass (owner, 2026-11-27: every current document checked one by one for correctness, not
  only versions):** README (features, security wording for the stricter Origin, seven rounds, docs table,
  status), user guide (each install method's service, upgrade, logs, removal; the ⋯ menu as the page has
  it; troubleshooting rows for the update check, doctor, bad Origin and `brew trust`), architecture
  (update check in the diagram; the protocol lists corrected: no `size`, plus `rex`, `text`, `clip`, `ls`,
  `xfer`, `dbg`; pins; tools; further reading), docs index, packaging, CONTRIBUTING, the bug form
  (install method, doctor output, Homebrew log), vendored-code doc, protocol.zig's header. Dated records
  (phase results, review rounds) left as written. **Screenshots replaced** (desktop, phone) and one added
  (`menu.png`), made on laptop-mac from a 127.0.0.1 token bridge, headless Chrome over a loopback
  debugging port and the iPhone simulator (terminal restored by writing the page's `rweb.last` into the
  simulator Safari's storage for that origin, since UI scripting timed out); throwaway sessions
  `rweb-test-shots-*`, bridge, token and simulator all removed or stopped; `dist.sh` ships `menu.png`.
- **0.3.0, release commit** (version, CHANGELOG heading and summary, README "Current release", the guide's
  "Upgrading to 0.3.0", the doctor sample, "from 0.3.0 on are signed", PLAN Phase 6; docs swept for stale
  version and status wording; Rex on laptop-mac and linux-box is 0.1.0-preview.25, API revision 24, so the
  Rex statements stand). Release steps: `tools/release.sh` signed (owner approves per signature), a live run,
  push, tag `v0.3.0`, GitHub Release with `SHA256SUMS.sig`, `tools/packaging.sh`, tap and AUR, then the
  close-out commit with the upstream check (owner, 2026-11-27), then setup-repo on upstream binaries.
- **Round 7 done** ([docs/security-review-2026-11-27-round7.md](../docs/security-review-2026-11-27-round7.md)):
  the external scan, agy's readiness review and an internal review of `1779bea`, all items checked against the
  code. Fixed: the Origin compared on scheme, name and port with the scheme from the configuration
  (`access.pageScheme`, `requestHost`, `originMatches`; `X-Forwarded-Host` only behind Serve); redirects
  refused by the update check; doctor's Tailscale text filtered and its failures in words; packaging.sh and
  dist.sh stop on any failed step; Homebrew installs the notices; private details out of the tree; the docs
  items. Recorded, not fixed: macOS `getaddrinfo` cannot be cancelled (doctor may wait past 10 s). The tap's
  formula change is committed locally in `~/projects/lexlapax/homebrew-rweb`, not pushed. Checks on
  laptop-mac (Zig 0.17.1, no `REX_SOCKET`): `zig fmt --check src build.zig tools`, `git diff --check`, `zig build test`
  464 pass + 14 skip, the same with `-Doptimize=ReleaseSafe --test-timeout 60s` 464 + 14, `zig build fuzz` (all targets
  once), the Origin target fuzzed 120 s with no failure, `zig build dist`, `tools/release-base.test.sh` 7 ok, packaging.sh
  on the signed 0.2.0 sums and three failure cases, `brew style`/`audit --strict` on the formula and tap; each new access
  and update test fails with its fix taken out. linux-box (clone of `a83466b`'s branch in /tmp, removed after): fmt, `zig build test` 463 + 15 skip, ReleaseSafe
  463 + 15, `web-test` 46/46, `dist`. Not run: a browser through a real Serve entry (the release's live run). **Next:** the
  0.3.0 release (above).
- 0.2.0 is released (GitHub Release `v0.2.0`, commit `010e057`) and runs on the owner's four machines;
  the repository is public. Phase 5 is done; Phase 6's steps' status is in [docs/PLAN.md](../docs/PLAN.md)
  ("Phase 6"): channels, `doctor`, signed checksums and the update check are in 0.3.0.
- **Phase B** of [docs/zig-idiom-audit-2026-11-26.md](../docs/zig-idiom-audit-2026-11-26.md) (section 4):
  **step 1 done** (typed JSON in the Rex client; allocations per call down 57 to 74 %; results and the
  `.{}`-is-a-list trap the fake hid, in the audit). `src/rex/measure.zig` measures the client
  (`RWEB_MEASURE=1`). **Step 2 done**: the release allocator stays std's `SafeAllocator`, now stated in `main` and
  checked at compile time; measured with the fixed workload `src/bridge/bench.zig` (`RWEB_BENCH=1`):
  5 to 12 % more CPU than `smp`/C, same latency and memory. **Step 3 done**: the output path makes no allocations once warm
  (48 to 80 per MiB before), a keystroke 4 instead of 23 (reusable read buffers, a pool of two live
  buffers per viewer, requests written in one pass); `src/rex/counting.zig` counts and profiles call
  sites. F4 and F16 followed (replies and redraws handed over, not copied;
  a browser connection 128 KiB smaller). **Step 4 done**: `checkAllAllocationFailures` for 12 parsers and
  owning types, and 166 fail-from-N rounds of a hub handling every message type; found a double free in
  `Mirror.setNonce` on out-of-memory (fixed), and three smaller faults. **Step 5 done**: the supervisor
  sleeps until an event or its next deadline (it woke every 200 ms), a new stream waits on the mirror's
  "settled" signal (it polled every 5 ms), one deadline watcher per Rex connection (a task per frame
  before), and each task calls Rex through its own `Api` (one lock serialised every call). A closed block
  reaches the page in 2.4 ms (195), opening takes 0.8 ms (7.4), a resize behind another browser's stuck
  listing 0.7 ms (4.9 s). Found on the way: the supervisor swallowed a cancel in places, which the 200 ms
  poll had hidden (`close` waited 30 s); it now checks `closing` before every wait. **Step 6 done**:
  30 assertions (lock held in every `...Locked` function via `rex.sync.held`, exact viewer queue counts,
  frame kinds, reference counts, list links, the event ring's bounds); the workload is unchanged with
  them. **Step 7 in progress** (its "Progress" note in the audit): one `bridgeModules` in `build.zig`
  and an `-Doptimize` whose help says a plain build is Debug; `--test-timeout 60s` in `tools/release.sh`;
  the socket's own error logged where Rex and browser connections end; fuzz targets for `cleanPaste`,
  `escCut`, the mountinfo and POSIX ACL parsers (moved to std-only `rex/escape.zig`, `bridge/protocol.zig`,
  `bridge/fsparse.zig`) and a seeded random-output test for the mirror; `zig build fuzz -Dtest-filter=`.
  Checked: macOS live against revision 24 (ReleaseSafe 366 pass, 5 skip), Debug 358/13 skip, linux-box
  live 450/6 skip, 2M fuzz inputs per new target. Owner (2026-11-27): no unstripped binaries (releases
  stay stripped at compile time); valgrind on linux-box through setup-repo (`dev` module, pushed;
  the owner installed it). 2026-11-27: the bridge filters its log (Ghostty's output parsers silent, its
  other scopes errors only); the suite ran under Valgrind on linux-box (static musl at x86_64_v3, since
  AVX-512 and Arch's loader stop it otherwise): all tests pass, the only reports are a futex wake inside
  std's `Io.Threaded`. `src/bridge/sys.zig` holds every raw call of the bridge, each
  returning a Zig error set (macOS live 370/5 skip, linux-box live 454/6 skip). `error_tracing` measured: +6 % binary, no CPU or
  latency cost beyond noise, not enabled (stripped releases would show addresses only). **Open in step 7:**
  F14, F17, F18, F19, F22 as their files are next touched. **0.2.0 (owner, 2026-11-27: every recommendation
  taken):** version set, changelog dated and grouped by topic, README names the current release, its
  0.2.0 review and build commands (owner asked for both), archives carry the README's screenshots, user
  guide notes the upgrade. Release commit `010e057`; `tools/release.sh 010e057` on laptop-mac
  (official Zig 0.17.1): linux-x86_64 `6c07756d…`, macos-arm64 `f992b849…` in `zig-out/release/0.2.0/`.
  **Trial 2026-11-27, those archives through setup-repo's pin (local commits on laptop-mac and linux-box,
  unpushed) on both, each behind its existing Serve entry:** `rweb --version` 0.2.0 / 010e057 / revisions
  18-24; desktop Chrome (laptop-mac) → linux-box: list, open, typing, a closed terminal leaves the page at
  once; escape sequences that Ghostty complains about left nothing in linux-box's log (the filter, in a
  running bridge); iOS Simulator Mobile Safari (laptop-mac) → linux-box: page loads and connects; Android
  emulator Chrome (linux-box) → laptop-mac: drawer, open, typing through Gboard, key bar. Web tests 45/45
  (Node on linux-box; laptop-mac has none on PATH). Throwaway `rweb-test-trial020` sessions killed on both.
  **Released 2026-11-27:** the owner's phone check passed; tag `v0.2.0` at `010e057`, GitHub Release
  "rweb 0.2.0" (Latest) with both archives and `SHA256SUMS` (downloaded back and verified; archives carry
  no private names); setup-repo pin pushed and applied: all four machines run `rweb-0.2.0-010e057157c5`
  behind unchanged Serve entries, 0.1.1 kept for rollback. **Phase B done (2026-11-27):** F14, F17, F18, F19,
  F22 fixed (the audit's "five leftovers" note; checks macOS live 370/5 skip, Debug 362/13, linux-box live
  453/6, web 45/45); in CHANGELOG "Unreleased". **Phase 6, the owner's order (2026-11-27): `doctor`,
  rebuildable browser code, signed checksums, channels; then the owner's review round 7, then a release.**
  `rweb doctor [tailscale|ssh] [options]` done (`src/bridge/doctor.zig`): Rex, secret/token/upload files
  (checked without being made: `openUploadDir` and the socket folder take `create`), the bridge (Linux:
  `/proc/net/unix`, so a running bridge logs no refused peer; else a connect), Tailscale sign-in, HTTPS
  certificates, the Serve entry (the secret compared in memory, never printed) and Funnel. Checked on
  laptop-mac (all pass; the ssh layout and a wrong Rex socket fail with fixes) and linux-box (all pass,
  no log line); macOS live 458/5 skip, linux-box live suite passed. Rebuildable browser code done
  (`tools/vendor/`, [docs/vendored-browser-code.md](../docs/vendored-browser-code.md)): all eight vendored files
  rebuild byte-identical from integrity-checked npm packages on macOS and Linux; `ghostty-vt.wasm` is
  wterm's own module (69 exports of its own; the pinned Ghostty's wasm build exports its C API), so it is
  checked against its package, not built (the owner asked to try; stopped and reported as agreed). Run
  in this session at the owner's word after the sandbox's rules declined network work; since
  2026-11-27 setup-repo's sandbox job profile (no agent, open internet, named folders only) runs it
  in a sandbox: all eight identical there too, `@esbuild/linux-arm64` pinned from that run (owner's yes).
  Signed checksums done: `tools/release.sh` signs `SHA256SUMS` as `SHA256SUMS.sig` (`ssh-keygen -Y sign`,
  namespace `file`) and verifies against `tools/release-signers` (key `rweb-release`, Ed25519, signed with
  a key the owner approves per signature; agent details live in `setup-repo`); it refuses to finish unsigned
  unless `RWEB_RELEASE_UNSIGNED=1`. Checked end to end: a trial `tools/release.sh` signed and verified.
  Channels made (owner 2026-11-27: Homebrew from the release binary; Linux: archive + systemd unit, AUR,
  Homebrew on Linux): `packaging/` templates, `tools/packaging.sh VERSION` (refuses an unsigned release),
  `contrib/` services in the archive. Checked: brew style/audit/fetch in a temporary trusted tap (removed),
  makepkg on linux-box. Prepared for the published 0.2.0 (2026-11-27): a local tap repository
  `~/projects/lexlapax/homebrew-rweb` (formula and README; style, audit and fetch pass) and a local AUR
  repository `~/projects/lexlapax/aur-rweb-bin` (PKGBUILD, rweb.service as its own source, .SRCINFO;
  makepkg builds it on linux-box). **Published 2026-11-27 (owner's word):** `lexlapax/homebrew-rweb` on GitHub
  (public; tapped from GitHub, audit passes) and the AUR package `rweb-bin` (owner's AUR account `lexlapax`,
  pushed via an SSH key approved per push; AUR host keys confirmed in `~/.ssh/known_hosts`). Both serve 0.2.0; at each release, update them from
  `tools/packaging.sh` (packaging/README.md). Update checker done (owner 2026-11-27: on by default,
  `--no-update-check` turns it off): `src/bridge/update.zig` (GitHub latest-release API, 10 min after start
  then daily + up to 1 h spread, `Io.Select` 10 s deadline, 64 KiB cap, tag/draft/prerelease only), the hub's
  `mode` frame carries `update`, the page shows a dot on ⋯ and an item (link built by the page from
  `crumb-home`), `rweb doctor` checks once and prints the upgrade command by install path. Checked: unit
  tests with a local HTTP server (answer, 404, too big, never answering), hub test, web test, real HTTPS to
  GitHub from macOS and from the static Linux build, the dot and menu item in desktop Chrome. Round 7 followed (above).
- Small item left: whether the build should refuse group- or world-writable `zig-pkg` folders.
- Not verified: a host's sleep and wake against the stale-address refusal.
- Rex (2026-11-26, later): laptop-mac rebooted and its server now runs revision 24 (`server.version`);
  rweb's live suite passed against it.
- Rex (2026-11-26): every machine has 0.1.0-preview.25 installed (API revision 24, server speaks 0 to 24).
  linux-box and the other machines restarted onto it; desktop-mac's server still ran revision 18 when
  this was built (its restart ends every session there; the owner's). rweb now asks for 18 to 24: its
  live suite passed at revision 24 (linux-box) and at 18 (desktop-mac), and a browser run against the
  revision-24 server (open, type, new terminal and `exit`, Copy view, fit, Reconnect) passed. The 18 to 24
  differences in Rex's own document: new methods and optional arguments rweb does not use, and the
  `com.superlogical.fs` block type, which the tree now leaves out with every non-terminal block. Not
  changed: the deployed binary (0.1.1, revisions 18 to 19), which a preview.25 server serves at 19.

## 2026-11-26: GitHub settings (owner)

Pull requests and projects are turned off on the repository (wiki and discussions were off already);
forks are allowed (always, for a public repository). Issues stay on, for bug reports only: a form in
`.github/ISSUE_TEMPLATE/bug_report.yml`, blank issues off. README and CONTRIBUTING.md say so.

## 2026-11-26: screenshots

`assets/screenshots/desktop.png` and `phone.png`, shown at the top of the README; how they were made and
what was kept out of them (host and tailnet names, personal sessions, the prompt): its README. The phone
address is blurred. Found while making them: the clones' `zig-pkg/` and `zig-out/` were writable by group
and others (Zig keeps the modes of the dependency tarballs); fixed by hand on the owner's machines with
`chmod -R go-w`. Release archives were not affected (`tools/release.sh` builds in its own private folder
with a new cache). Not yet decided: whether rweb's build should do this itself.

## 2026-11-26: public

- Superlogical (Discord, 2026-11-22): no restrictions on Rex clients; please do not use Rex's dinosaur logo
  (rweb's logo is its own).
- The owner chose to rewrite this repository's history and make it public. In every file version and
  commit message, the owner's tailnet name became `example.ts.net`, the hosts `linux-box`, `desktop-mac`,
  `laptop-mac` and `gateway-box`, and the private setup repository `setup-repo`; every commit is authored
  by the owner's GitHub no-reply address. The README names the maintainer. The pre-rewrite history is kept
  only in the owner's own backup.
- Deployment (the owner's, outside this repository): rweb is now each host's main Tailscale Serve
  address (port 443).

## 2026-11-26: `f43ae8e` deployed

- Deployed through setup-repo on laptop-mac, desktop-mac, linux-box and gateway-box (its pin `a9451b7`, its action
  record `2026-11-26-rweb-f43ae8e-fleet.md`): a preflight of the new binary with each host's real
  settings, then the apply; each page answers through Serve from another node, linux-box refuses its own
  address, no host logs the stale-address warning. `rweb-0.1.1-1908e25eab91` is kept on each for rollback.
- In desktop Chrome through Serve to linux-box, a throwaway `rweb-test-serve` session (removed): a paste
  whose clipboard answered late was dropped after a switch and arrived without one; an upload was saved
  and its path typed, nothing left in `.rweb-partial/`.
- **Browsers through Serve, after a forced re-apply and restart on every host (all four run `f43ae8e`,
  restarted 14:17):** one scripted run of 16 checks per browser and host, each from another node, with a
  throwaway two-terminal `rweb-test-` session, and Rex's own capture of both terminals read afterwards:
  desktop Chrome (laptop-mac) against linux-box, gateway-box and desktop-mac; Android emulator Chrome
  (linux-box) against laptop-mac and gateway-box; iOS Simulator Mobile Safari (laptop-mac, safaridriver)
  against linux-box and desktop-mac. 7 of 7 runs passed every check, no page errors. The checks: a late
  paste dropped after a switch and after away-and-back, delivered when staying; Reset answered after a
  switch not sent; upload saved and its path typed, nothing left in `.rweb-partial/`; picker lists and
  closes after a switch; Copy view; View only blocks a paste; reconnect reopens the same terminal. The
  clipboard delay was made by replacing `navigator.clipboard.readText` in the page; taps were the page's
  own `click()`, not touch. Sessions, uploads, safaridriver and the emulator removed or stopped.
- **The owner's phone (2026-11-26):** the owner tested this build on their phone and reported "tested all
  done" (the step list given: paste, typing and key bar, upload, download, Copy, reconnect, on each host).
- **Not verified:** a host's sleep and wake.
- **Next:** on the owner's word, the 0.1.1 release commit (date the changelog), tag and private release. The archives in
  `zig-out/release/0.1.1/` are of `f43ae8e`; a release commit changes the commit, so they are rebuilt then.

## 2026-11-26: round six + follow-up hardening (pushed on `main`; not yet deployed)

Record: [docs/security-review-2026-11-26-round6.md](../docs/security-review-2026-11-26-round6.md) (tally,
fixes by mechanism, follow-up review of `449812a`, tests, checks, what is not verified).

- **Inputs on `1908e25` (committed as `449812a`):** a scan (Medium: a paste could
  reach another terminal; Low: reused Zig cache in `release.sh`) and readiness reviews (two blockers in
  the same day's upload and `tailscale` changes; a conditional Medium on stale own addresses; two Lows).
  All seven real; five more variants found.
- **Follow-up audit of `449812a` (fixed and merged on `main`):**
  1. Own-address staleness switched from `Clock.awake` to `Clock.boot` + 5 s wait slices so suspend counts
     toward the 150 s limit and wake triggers a prompt refresh; documented that already-open WebSockets
     are checked at upgrade time rather than severed mid-connection.
  2. Upload, Copy/Clip, modal and `viewGen` gaps: `Viewer.view_gen` + `Entry.view_gen` + `xfers.revokeViewerUploads`
     on `unsubscribe` (A → B → A cannot revive upload tokens or paste mid-flight uploads); `Hub.handleTransfer`
     no longer locks `api_mu` for `.ul`; `app.js` binds file picking (`xf.pick`), queued uploads (`stillView`),
     Copy/clipboard replies (`copyPendingView`), and `ls` replies to the active view, aborts in-flight upload XHR
     and bumps `viewGen` on reconnect/disconnect, closes `#xferdlg` on `ls`/`dl` `stale`/`reload`, guards
     `dialogResult` against re-entry, aligns Reset post-dialog checks, and `keys.js` `pasteRefusal` measures
     exact JSON-encoded ID lengths.
  3. `xfer.sweepUploadParts` handles `DT_UNKNOWN` directory entries (via `statAt` + `f.stat` kind check).
  4. `server.syncToDisk` on macOS checks `errno` on `F_FULLFSYNC` (retries `EINTR`, falls back to `fsync`
     only for unsupported-filesystem errors, fails immediately on `EIO`/`ENOSPC`/`EDQUOT`/permission errors).
  5. `proc.run` spawns the child in its own process group (`.pgid = 0`), kills `-pid` + `pid` past the
     deadline (preventing grandchild hangs), and calls `readers.checkAnyError()` in the read loop.
  6. `tools/release.sh` refuses unrecognized non-empty folders before `chmod 0700`, strips extended ACLs
     (`chmod -N` / `setfacl -b`), and fails if `+` ACL markers remain.
- **Protocol change:** a page left open from before `449812a` is told to reload when it pastes, resizes,
  resets, uploads or opens the file picker.
- **Upgrade notes:** remove an old `/tmp/rweb-release` once before the next `release.sh`; a host whose
  Tailscale stops answering for 150 s (including sleep) now refuses requests until it answers.
- **Checks run on the follow-up commit:**
  - macOS (`laptop-mac`, Apple silicon, Zig 0.17.1): `zig fmt --check src build.zig` clean; `zig build test`
    Debug 401/412 (11 skipped, 0 failed) and `ReleaseSafe` 401/412 (11 skipped, 0 failed); `zig build web-test`
    44/44; `tools/release-base.test.sh` 7 ok, 1 skipped (root-only), including macOS ACL strip.
  - Linux (`linux-box`, x86-64, Zig 0.17.1, live Rex `0.1.0-preview.22`, commit `a086db17`, API revision 19):
    `zig fmt --check` clean; `REX_SOCKET=… zig build test -Doptimize=ReleaseSafe` 409/412 (3 skipped, 0 failed);
    `zig build web-test` 44/44; `tools/release-base.test.sh` 6 ok, 1 skipped (root-only). Scratch copy removed;
    `rex ls` unchanged.
  - Live — Android Emulator (`setup-repo_pixel_api37` / `emulator-5554` on `linux-box`, Chrome via ADB+CDP against
    Linux `ReleaseSafe` bridge on `127.0.0.1` + throwaway `rweb-test-r6-emu` 2-terminal session): token form
    sign-in, terminal render, delayed paste A → B and A → B → A dropped (verified via `rex capture` of both
    blocks), staying paste delivered, Reset & Fit dropped on `viewGen` change, Download picker stale close,
    Upload e2e (0600, `.rweb-partial/` empty, quoted path pasted), Upload A → B → A dropped, late Copy text
    suppressed on switch, Reconnect `viewGen` bump, 0 console errors.
  - Live — Desktop Chrome (`laptop-mac`, macOS `ReleaseSafe` bridge on `127.0.0.1` + throwaway `rweb-test-r6`):
    token form sign-in, live shell render, Reset & Fit modals, Download picker listing, 0 console errors
    (JS monkey-patch checks blocked by MCP approval timeout; covered in Android Emulator Chrome).
  - Live — iOS Simulator (`Setup-repo iPhone` on `laptop-mac`, Mobile Safari against the same macOS bridge):
    loaded `/s/<id>/`, served page + wterm/WASM assets, connected over WebSocket (green dot), rendered UI.
  - All throwaway sessions, bridges, emulator instance, and temp folders cleaned up afterwards.
- **A second look at `c8fc37d` (`f43ae8e`, pushed):** the upload request sent its refusal
  while holding the viewer's lock when the terminal closed under it (the viewer's task, then the hub,
  would have stopped); fixed with `Viewer.viewGenOf`. An unlisted errno from macOS's full flush now falls
  back to `fsync`. Checks: `c8fc37d` re-run on macOS (401/412 both modes) and Linux live (409/412); with
  the fix, macOS 402/413 in Debug and `ReleaseSafe`, Linux `ReleaseSafe` with the live Rex 410/413 (3
  skipped). Not run on the fix: a browser. Record: the round-6 document's last section.
- **Archives:** `tools/release.sh f43ae8e` on laptop-mac (official Zig 0.17.1): `zig-out/release/0.1.1/`
  with `SHA256SUMS` (verified) and `BUILDINFO`; Linux `13174e9d…`, macOS `b38079d2…`; the packed macOS
  binary reports commit `f43ae8e`. The `1908e25` archives are kept in `zig-out/release/0.1.1-1908e25eab91/`.
- **Not verified:** the owner's physical phone, `rweb tailscale` through Serve with this build, real host
  sleep/wake with live Tailscale, two concurrent bridges uploading at once, a real power cut.
- **Next:** deploy `f43ae8e` through `setup-repo` (the owner's approval) with Serve testing from another
  node and the owner's phone, then the 0.1.1 release commit and tag on the owner's word. Deployed hosts still run `1908e25`.

## 2026-11-26: pushed and deployed

- `main` at `1908e25` is pushed (owner's word). Archives from `tools/release.sh 1908e25` on laptop-mac
  (`zig-out/release/0.1.1/`, with `BUILDINFO`); the earlier 0.1.1 archives are kept in
  `zig-out/release/0.1.1-d1cf9218d72a/`.
- Deployed through setup-repo on laptop-mac, desktop-mac, linux-box and gateway-box (its pin `c47dfaf`, its action
  record `2026-11-26-rweb-1908e25-fleet.md`): before the pin, the new binary was run on each host with
  that host's real settings on a throwaway socket or port and started without a refusal; after the apply,
  each host's page answered through Serve from another node. The deployments still start rweb with the
  earlier option form, not `rweb tailscale`.
- **Not verified:** the owner's phone on this build; the upload change in a browser.
- **Next:** the external security scan and readiness review of `1908e25`; then the items listed under
  round five and the Zig idiom pass below. The changelog is not dated and nothing is tagged: this is not
  the 0.1.1 release commit.

## 2026-11-26: Zig idiom pass (owner: "did you follow the Zig ethos")

- **What:** an idiom audit of the whole source and the owner's research note
  (`tools/zig-idioms-audit-checklist`, in the owner's knowledge base) run as a 38-item checklist. Record:
  docs/zig-idiom-audit-2026-11-26.md (verdict: no rewrite; findings F1 to F24 with status; the checklist
  item by item: 21 pass, 16 need a fix, 1 not applicable; Phase B). Rules: AGENTS.md "Zig practice".
- **Changed now (no behaviour change):** the pinned Zig's current names: `@backingInt` /
  `@fromBackingInt` (the formatter's rewrite is no longer reverted), `Allocator.print` for
  `std.fmt.allocPrint` (204 sites), `dependencyLazy`; `zig fmt --check src build.zig` passes.
- **Fixed now (small):** `tailscale` runs with a deadline and an output cap; a failed `Hub.open` frees
  what it made; an untracked connection is closed; close-on-exec failure fails the listener;
  `tools/release.sh` tests in `ReleaseSafe`.
- **Checks run:** macOS `zig build test` after the renames 382/393 (11 skipped) and after the small
  fixes 315/325 (10 skipped; fuzz from cache), web tests 42/42; Linux after the renames only: with the
  live Rex 390/393 (3 skipped), without it 381/393 (12 skipped), `zig fmt --check` clean; the Linux
  release binary read with `readelf` (static PIE, no interpreter, no needed libraries). **Not run
  then:** the small fixes on Linux and `tools/release.sh` (both run later the same day, below); any
  measurement.
- **After that, same day:** uploads are written to a part file and named only when complete; leftover
  part files are removed at start (so a stop, crash or power cut never leaves a file that looks whole).
  Checks on that commit: macOS `zig build test` 316/326 (10 skipped; fuzz from cache); Linux with the
  live Rex 391/394 (3 skipped), without it 382/394 (12 skipped), which also covers the small fixes above;
  `zig fmt --check` clean on both; `tools/release.sh HEAD` as a dry run in a scratch base (tests in
  `ReleaseSafe`, both archives, checksums). Not run: the upload change in a browser or simulator.
- **Open (Phase B, after 0.1.1, each with measurements):** typed JSON in the Rex client; the release
  allocator decision; per-frame and per-keystroke allocations; `checkAllAllocationFailures` tests; event
  waits, one write-deadline watcher, the mutex around Rex calls; assertions on internal invariants. The audit document lists each with file and line.

## 2026-11-26: round five (in progress, not merged, not released)

Record: [docs/security-review-2026-11-26-round5.md](../docs/security-review-2026-11-26-round5.md); the
owner's decisions are in [docs/PLAN.md](../docs/PLAN.md) ("Owner's decisions (2026-11-26)").

- **What it changed.** Two commands, `rweb tailscale` and `rweb ssh`, set everything up (secret, token,
  folders; `--config-dir`, `--port`) and print the one step left; the old options stay as "Advanced".
  The listener is taken first and held while rweb waits for Tailscale and Rex (it no longer exits).
  `[::1]` is held too. Token mode has a token form, a wrong-token limit and tap to reconnect. No group is
  trusted (macOS `admin` only for folders above and programs); local disks only; links followed only from
  checked folders when root's or the user's. Tokens are 32+ characters. Refusals are plain sentences with
  a `Fix:` line. New source: `src/bridge/layout.zig`, `src/bridge/web/login.{html,js,css}`.
- **State.** The code is committed on `wt/reviews-note` at `124eb91` (worktree
  `~/projects/lexlapax/.worktrees/rweb/reviews-note`), not merged to `main`, not deployed. A second pass
  (internal re-review, a readiness review on macOS, a Zig idiom audit; findings S1 to S13 in the record)
  is fixed and merged.
- **Checks actually run on the merged work (2026-11-26):** macOS: `zig build test` 382/393 (11 skipped),
  web tests 42/42. Linux with the live Rex: 390/393 (3 skipped), web tests 42/42, release-base test,
  `zig build dist`. The Linux release binary as a new user (refusals and their Fix lines, `rweb ssh`,
  the form over the socket, socket removed on SIGTERM). Live on a Mac with a throwaway session: the
  Tailscale layout from the Android emulator (Chrome) and the iOS Simulator (Safari), and the tunnel
  layout from both (form, sign-in, drop, one attempt per tap). Exact results and limits:
  docs/security-review-2026-11-26-round5.md.
- **Not verified:** the owner's phone; `rweb tailscale` on Linux through Serve (needs `sudo tailscale
  serve`); typing into the form in iOS Safari (automation cannot tap there); the deployed hosts against
  the new refusals. `tools/release.sh` not run.
- **State then:** merged to `main` locally, not pushed. Pushed and deployed later the same day (above).
- **Next:** the owner's other review; before upgrading a host, check it against the new refusals
  (group-writable folders above rweb's files, token length 32, local disks), and consider moving the
  deployments to `rweb tailscale`; the deferred Zig idiom items (typed JSON in the Rex client, release
  allocator choice with measurements, per-frame allocations, event waits, write-deadline watcher, the
  api mutex); then, on the owner's word: push, the 0.1.1 release commit (date the changelog), archives,
  tag and private release.

## 2026-11-26: logo

The owner chose concept A ("prompt in a window", Terminal green: tile `#181818`, foreground `#ececec`,
accent `#3fb950`). Sources, colours, sizes and spacing in [assets/logo/README.md](../assets/logo/README.md);
`assets/logo/build.sh` exports every raster with headless Chrome (byte-identical on a rerun) and
`ico.py` packs `favicon.ico`. The page serves `icons/` (favicon SVG and ICO, apple-touch-icon, 192, 512,
maskable 512) and `manifest.webmanifest` (relative URLs, `display: standalone`), with links in
`index.html`; the logo shows before the title while no terminal is open (CSS `:has`, app.js unchanged).
CSP gains `manifest-src 'self'` (`img-src 'self' data:` was already there); the manifest link uses
`crossorigin="use-credentials"` so the tunnel's cookie reaches it. Tests: the manifest names embedded
PNGs of the stated sizes; the server serves each icon with its type and the CSP has `manifest-src`.
README heading is the lockup (`<picture>`, dark and light). Checked on laptop-mac: `zig build test`
265/275 (10 skipped, no live), `web-test` 29/29, `zig build`; the header and every raster looked at in
headless Chrome. Not checked: a phone's home screen or a simulator. Release archives (`tools/dist.sh`)
copy `README.md` without `assets/`, so there the heading shows its alt text.

## 2026-11-26: the reviews, described for readers

At the owner's request, README "Security, in short" gains "How it was reviewed" (the design review, four
rounds of scan, readiness and internal adversarial review, over 120 findings, the live test, links to each
round's record), and docs/README.md gains a "How it was reviewed" section listing every round (round 4 was
missing from the index), and "About this project" says point releases will follow as the owner finds
things worth adding or fixing. Reviewers named generically. Round 5 has its own section above; the README and the index now say five rounds and no longer say the
final candidate was run live (that run comes before each release and is recorded in the round's document).

## 2026-11-25: fourth review round of `c5fd3c1` and its fixes

A readiness review on linux-box (hold: a startup race made two round-3 hub tests fail on Linux), an external
rescan (Linux ACL writer on `tailscale`, unterminated control strings, the CDN-loading spike) and a
four-part internal review (25 more) were checked against the code. Tally, plan, fixes, tests, checks and
what is left: [docs/security-review-2026-11-25-round4.md](../docs/security-review-2026-11-25-round4.md). The
worst: round 3's server-side paste cleaning broke every paste with characters such as `’ € ß` or emoji;
kitty graphics in the mirror (unbounded placements, 400 MB image loads). Fixed by mechanism: the mirror is
a renderer (kitty/glyph off, 64 KiB control strings, scrollback and redraw/Copy byte budgets); paste and
page correctness; one checked path (ACLs on Linux and macOS, strict Linux groups, foreign mounts refused,
`tailscale` run by its checked path); Rex write deadlines and resume streaks; `release.sh` tests and pins
Zig, `-dirty` stamps; spike removed (owner's decision); README "About this project" and `CONTRIBUTING.md`
(owner's request). Checked on laptop-mac: unit 326/337, live 272/274, fuzz corpus, web 29/29. **Next (owner's
plan):** commit locally (not pushed), build archives with `tools/release.sh`, swap the live service on
laptop-mac and linux-box through a setup-repo worktree pin, test through Serve with the iOS Simulator
(laptop-mac → linux-box) and the Android emulator (linux-box → laptop-mac), then the owner tests; push only
after that. Live test so far (f13222f on laptop-mac and linux-box through setup-repo): both started with their
live config; through linux-box's Serve from desktop Chrome a Unicode paste (`’ € ß`, Cyrillic, emoji, CJK)
and a two-line paste into zsh worked, and rapid terminal switching never sent typing to a terminal not on
screen; but keystrokes typed right after a switch were dropped (the round-3 page waited for `opened`
before sending input; not needed for safety since the bridge handles a page's messages in order). Fixed in
the next commit; the tools scripts are now executable (`tools/release.sh` never was). Live with 4c79a12:
typing still lost right after a switch on desktop because focus stays on the clicked tab until `opened`
(as in 0.1.0); the page now focuses the terminal when the switch starts (wide screens only). Android
emulator on linux-box → laptop-mac through Serve: page, drawer, typing through Gboard and the key bar's ^C
work; iOS Simulator on laptop-mac → linux-box: page loads and connects through Serve. Owner's phone test
(Samsung, Chrome): tapping End on the key bar opened the Paste dialog (Paste fired on first touch; now on
a completed tap ending on it); copy looked broken: on the emulator, menu Copy, long-press Copy and menu
Paste (after Chrome's clipboard permission) work, but "Select all" took in the page's labels and hidden
dialogs (now only terminal text, the Copy view and fields are selectable). Logo (concept A, terminal
green) added in every format and wired into the page, manifest and README. Owner: the header logo was only
shown with no terminal open (the page restores the last terminal, so it was never seen); now always shown.
Owner confirmed on their phone (both hosts): logo, End, copy and paste, Select all, the multi-line question.
Live record: docs/security-review-2026-11-25-round4.md, "Live test before the push". Deployed: d1cf921 on
laptop-mac and linux-box (setup-repo pin commits local on both, unpushed). **Next:** the owner's word to merge
and push rweb and setup-repo; then the 0.1.1 release commit (date the changelog), archives, tag and private
release; desktop-mac and gateway-box still run 0.1.0.

## 2026-11-25: third review round of `4c383fb` and its fixes

An independent readiness review on linux-box (Linux, live Rex: ready for the 0.1.1 release commit; three
observations), an external static rescan (one High, two Medium) and a four-part internal adversarial
review (31 more) were each checked against the code. Tally, plan, fixes, tests, checks and what is left:
[docs/security-review-2026-11-25-round3.md](../docs/security-review-2026-11-25-round3.md). The worst: an
open refused by the rate limit (a round-2 regression) left the bridge on the old terminal while the page
showed the new one, so typing could go elsewhere; and test bridges used a fixed token, including the live
test against the real Rex. Fixed by mechanism: one terminal on both sides; budgets for every queue and
for shared work (live output coalesced, single theme, paced redraws, cell caps, viewer cap, ping rate,
busy-is-alive); terminal close order; peer and descriptor trust (socket folder chain, Rex peer uid,
`tailscale` from fixed places, upload real path); paste integrity (multi-line confirmation, server-side
ESC/C1 strip, keyboard commits as pastes); Rex connection robustness; random test tokens and a confined
fake; build-time commit stamp. Owner's decisions: private groups pass; multi-line pastes ask; reviewers
named generically. Added: macOS `admin` counts as root's. Checked on laptop-mac: unit 243/252 (9 live
skipped), live 251/252, fuzz corpus, web 26/26, release-base, ReleaseSafe in Chrome (multi-line paste
question into `sh`) and the iOS Simulator, and `--owner-from-tailscale` finding Tailscale. Not run: Linux,
Serve from another device, Android. Note: round 2 ran a coverage-guided fuzz session whose web page
listened on loopback without a token (coverage only); none since. **Next:** the owner has both reviews look
at the fix commit; then the 0.1.1 release commit (date the changelog), archives with `tools/release.sh` on
an Apple-silicon Mac, tag and private release, all on the owner's word.

## 2026-11-25: second security review of `ded0668` and its fixes

An external static scan rescanned `ded0668` (11 findings); an internal adversarial review in four parts (front end,
Rex library, hub concurrency, page and release) added 42 more, among them a deadlock and use-after-free
crashes in the hub. Every finding was checked against the code; D4 was partly refuted (bounded recursion)
but hid a real byte-reordering bug. Verdicts, the plan by mechanism, each fix and its tests, checks and
what is left: [docs/security-review-2026-11-25-round2.md](../docs/security-review-2026-11-25-round2.md).
In short: terminals are reference-counted and nothing waits on Rex under `Hub.mu` (the restart residual
below is fixed); every viewer queue, Rex event queue, input queue, history redraw and Copy text is
bounded; the Rex library has message, token, depth and handshake limits and ownership fixes; the rex1
splitter is a state machine checked against a reference model and fuzzed; secret files and the upload
folder are trusted only through checked descriptors with safe parent folders; upload tokens are checked
against their viewer at use; pastes lose ESC and C1 and go as pastes; `--owner` needs `--allow-host`.
Owner's decision on the scan's #3 (macOS Serve target holds the backend secret): document only.
Checked on laptop-mac: unit 253/263 (10 live skipped), live 208/209 against local Rex, fuzz corpus, web
22/22, release-base, ReleaseSafe bridge in Chrome (typing, hostile paste in both engines) and the iOS
Simulator. Not checked: Linux runs, a Serve deployment of this build, a phone keyboard's paste.
**Deployment note:** startup now refuses secret files and upload folders under folders another user can
change; laptop-mac's layout passes, check each host when deploying. **Next:** the owner has both reviews
look at the fix commit; no version, GitHub Release or deployment until the owner says so.

## 2026-11-25: release reviews of `7a53f54` and their fixes

Two independent reviews ran on `7a53f54` (an independent release-readiness review on linux-box; an external
static security scan). Every finding was checked against the code and accepted; fixes, verdicts and tests are
in [docs/release-review-2026-11-25.md](../docs/release-review-2026-11-25.md): private release folder
(`tools/release-base.test.sh`), SSH-tunnel cookie scoped to `/s/<id>/` with a redirect (the page uses
relative addresses), `--own-address` validated and fail-closed, snapshot framed and decoded once plus
terminal open outside `Hub.mu`, eviction of the oldest idle pending connection, version-agnostic README,
typed Tailscale JSON parsing. Checked on laptop-mac: unit 150/159 (9 skipped), live ReleaseSafe 206/207
(gated restart skipped), web 17/17, Chrome and iOS-Simulator Mobile Safari in tunnel mode. Not yet
checked: the page through Serve from another device (with the next deployment). **Next:** the owner has
both reviews look at the fix commit; no version, GitHub Release or deployment until the owner says so.
Left on purpose then: a stream restart (supervisor) still opened under `Hub.mu`; fixed in the second review.

## 2026-11-25: next work agreed

**Work in worktrees** (`~/projects/lexlapax/.worktrees/rweb/<topic>`, branch `wt/<topic>`), not in the
main checkout; see [AGENTS.md](../AGENTS.md#worktrees-owner-2026-11-25).

Item 1 (Enter first) done and checked in Chrome on laptop-mac, not deployed (needs a setup-repo pin bump). Order: feedback items 1 and 2 ([docs/feedback.md](../docs/feedback.md)); the name (decided: keep `rweb`, see PLAN Phase 5 step 0); then Phase 5 (release builds for the owner's
machines) and Phase 6 (distribution to other people, behind Superlogical's answer, a licence and a
cleaned public repo). Owner's decision: distribution means both. See [docs/PLAN.md](../docs/PLAN.md#phase-5-release-builds-for-the-owners-machines).

## Handover (2026-11-23): the week of daily use has started

**Read this first when resuming.** The owner is now using only Rex and rweb for a week (herdr sessions closed;
see `setup-repo` task `rex-multiplexer-rollout` and `work-rweb-deployment`). This assistant session is expected
to resume **inside a Rex session**, so:

- **Never** stop or restart the Rex server (`rex server stop`, restarting Rex.app), close or kill the session you
  are running in, resize it, or touch any session that is not yours. Test sessions: name them `rweb-test-…`,
  close them when done. Restarting the *bridge* (`launchctl kickstart`, `systemctl --user restart rweb`) does
  not end Rex sessions and is safe.
- State: both hosts serve rweb at `https://<host>.example.ts.net:12443/` (linux-box on a unix
  socket, desktop-mac on loopback plus secret), started by the `rweb` setup-repo module; file transfer is on.
  Everything is committed and pushed (rweb and setup-repo). Phases 0 to 4 are done
  ([docs/phase4-result.md](../docs/phase4-result.md)); the week is Phase 3's exit and is the owner's to judge.
- **Feedback log (2026-11-23):** the owner's notes from daily use go in [docs/feedback.md](../docs/feedback.md). 1 Enter first: done 2026-11-25, not deployed. 2 no scrolling up on the phone: done (full-screen programs now get wheel reports or Up/Down keys from a drag), confirmed on the owner's phone; live test setup removed. Both deployed 2026-11-25: setup-repo pin `4b8dc92` (commit `329142c`, record `2026-11-25-rweb-pin-4b8dc92`) applied on laptop-mac, desktop-mac and linux-box. gateway-box waits for Phase 5's release binaries. Next: Phase 5. **Phase 5 in progress** in worktree `~/projects/lexlapax/.worktrees/rweb/phase5-release` (branch `wt/phase5-release`): steps 1-3 done (version 0.1.0, `rweb --version`, `zig build dist` with static Linux and third-party notices, `tools/release.sh`, proven on linux-box; [docs/phase5-result.md](../docs/phase5-result.md)). **0.1.0 release binaries (`a744ead`) run on laptop-mac, desktop-mac, linux-box and gateway-box** through setup-repo's archive install (step 5); the first three confirmed on the owner's phone; gateway-box waits for the owner's `rweb-serve on` (sudo). No GitHub Release yet (step 4, owner's word). **gateway-box is a tagged Tailscale node** (`tag:gateway`): `--owner-from-tailscale` cannot work there, so setup-repo names the owner (`hosts/gateway-box/rweb/identity`, like Ovis's explicit owner); reachable and checked through Serve 2026-11-25. **0.1.1 (not deployed):** rweb refuses `--owner-from-tailscale` on a tagged node with a clear message; user guide notes tagged machines. Zig pin measured (docs/phase5-result.md, "Pinning Zig"): official Zig 0.17.1 makes same-platform builds reproducible; across host platforms 31 bytes (Highway's embedded cache path) still differ. Release builds use official Zig 0.17.1 (`zig-0.17.1`, setup-repo module `zig-release`, on laptop-mac and desktop-mac) through `tools/release.sh`; both Macs build byte-identical archives for the same commit (checked on `5ad9b59`). **Docs for users (2026-11-25):** README (why, what, how, quick start), [docs/user-guide.md](../docs/user-guide.md) (Tailscale and SSH-tunnel setup, services, several machines, the page, troubleshooting), [docs/architecture.md](../docs/architecture.md) (Mermaid diagrams), [docs/README.md](../docs/README.md) (index); shipped in the archive. Owner's rules for them: generic for anyone, no owner deployment details (setup-repo, host names); purpose is quick responses from a phone or tablet, one rweb per machine; Windows later. Add new items there; do not act on them until asked.
- linux-box's reboot check on the unix-socket setup: done 2026-11-25 (setup-repo record
  `2026-11-25-linux-box-reboot-cleanup`). Skipped by the owner: a link
  between the two hosts' pages. Paused: a folder allow-list for downloads.
- If the owner reports a problem: ask for `rweb-serve status` plus `journalctl --user -u rweb -n 30`
  (linux-box) or `tail -30 ~/Library/Logs/rweb.log` (desktop-mac). Update path: `setup-repo` runbook
  `docs/runbooks/rweb.md`, "Update". Do not apply the module or change Serve without the owner's go-ahead.

## Handover (2026-11-22), picked up on desktop-mac

Phase 0 is finished and pushed. Phase 1 is in progress, steps 1 to 9 done: **Phase 1 exit met** (2026-11-22). The owner's grant for
desktop-mac and linux-box is in [AGENTS.md](../AGENTS.md).

desktop-mac facts checked 2026-11-22: Zig 0.17.1 (`/opt/homebrew/bin/zig`); Rex.app
`0.1.0-preview.21`, commit `202b1b3f`, API revision 18 (supports 0 to 18); socket
`~/Library/Application Support/Rex/server.sock` (no `XDG_RUNTIME_DIR`; `rex ls` shows only the
owner's `calm-isle`). The spike builds from a fresh clone on macOS (`ReleaseSafe`, ~2 min,
Ghostty fetched). `spike/`'s Python probes remain Linux-only (`XDG_RUNTIME_DIR`, `systemctl`).

## Current state

- **2026-11-23, where things stand:** the bridge runs on both hosts behind Tailscale Serve (`https://<host>.example.ts.net:12443/`), deployed by the `rweb` module in setup-repo (runbook `docs/runbooks/rweb.md`), with file transfer on. The security review and hardening are done ([docs/security-hardening-2026-11-23.md](../docs/security-hardening-2026-11-23.md)); the Phase 4 record is [docs/phase4-result.md](../docs/phase4-result.md). **Next:** at linux-box's next reboot, check `rweb-serve status` and the address, then record it in setup-repo. Skipped by the owner: a link between the two hosts. Paused: a download folder allow-list.

- **Phase 0 done; the gate passed (2026-11-21).** A libghostty-vt mirror in a Zig spike shows a
  live Rex terminal in xterm.js correctly: prompt, colours, wide and combining characters, vim
  and the alternate screen, mouse, resize, theme, paste, Kitty keyboard (hybrid input),
  reconnect, 300k lines of output, program exit, a second viewer joining mid-vim. Each was
  compared row for row with Rex's own capture. Evidence: [docs/phase0-result.md](../docs/phase0-result.md).
- Checked on 2026-11-22 with the owner's approval:
  - Rex server restart: sessions and block IDs survive; programs and screens do not; tokens
    from before are refused (finding 11).
  - Typing on the owner's Android phone (Gboard) through a temporary Serve port: words and
    voice input arrive once and in order. A space just before Enter is misordered or turned
    into a stray DEL, so keys and text need one order. There is no touch selection for copying
    (findings 12 and 13).
- The spike was in `spike/` (throwaway; Phase 1 started fresh). Removed 2026-11-25 (fourth review round); in
  Git history up to `c5fd3c1`.

## Owner decisions (2026-11-25)

- Mobile checks: use the iOS Simulator (desktop-mac, laptop-mac) and the Android emulator (linux-box) yourself; ask the owner only for what they cannot show (AGENTS.md, "Mobile checks").
- Licence: **MIT**, the same as Ghostty and libghostty-vt (`LICENSE`, in the archives from 0.1.1).
- Release builds wait until there is more for a release; no GitHub Release before the owner says so.

## Owner decisions (2026-11-21)

Recorded in [docs/PLAN.md](../docs/PLAN.md#decisions-made-by-the-owner-2026-11-21):

1. Shape: a bridge running as the user next to Rex's unix socket, with Tailscale Serve in front.
2. Server in Zig (changed from Rust on 2026-11-21), one static binary per platform.
3. First version: list sessions and terminals; one terminal full-screen; type, resize,
   reconnect; usable on a phone; create, rename and close sessions and terminals.
4. Not in the first version: drawing a window's split layout; forking Ovis.

## Decisions after the design research (2026-11-21)

Recorded in [docs/PLAN.md](../docs/PLAN.md#decisions-made-after-the-design-research-2026-11-21):

1. Bridge in Zig, importing libghostty-vt directly; `ReleaseSafe`, fuzzed parsers, few pinned dependencies.
2. Zig: installed on all three machines by setup-repo (0.17.1 on linux-box).
3. Own-address requests: rejected by default; a per-machine setting allows them on single-user hosts.
4. desktop-mac: included; the bridge starts a personal Rex server if none runs, and uses loopback TCP.

## Settled by Phase 0

- Rendering: bridge-side mirror; redraw = RIS + `TerminalFormatter` (all extras, `trim = false`),
  primary screen first while the alternate screen is up, a fresh redraw after every Rex resize.
- Input: hybrid. Keys to `client.key`; mouse, paste and composed text from xterm.js to
  `terminal.write`, one write in flight per terminal (Rex runs writes concurrently: `echo`
  arrived as `ehco` without this), keys queued behind it; Enter and Backspace through xterm.js
  on a soft keyboard. Query replies swallowed in the browser.
- Browser terminal: xterm.js 6.0.0 (embedded in the bridge, not from a CDN).
- Zig: `std.http.Server` WebSocket for browsers, own WebSocket client for Rex, `std.Io` threaded.
- Build: pass `target`/`optimize` to the Ghostty dependency (Debug Ghostty was ~400× slower).

## Next actions, in order

1. **Phase 1: Rex client library in Zig**, as in [docs/PLAN.md](../docs/PLAN.md#phase-1-rex-client-library-zig),
   built fresh at the repository root, in this order:
   1. DONE: `build.zig`/`build.zig.zon` (Ghostty `vt-1.0.1` pinned), `src/rex/root.zig`,
      `src/rex/ws.zig` (pure `parseHeader`, size limits, fragmentation rules, fuzz test).
      `zig build test`; live tests need `REX_SOCKET=<socket>` (read-only hello/welcome).
   2. DONE (first cut): `src/rex/fake.zig`, a fake Rex server on a `/tmp` unix socket, API
      revision 18, snapshots from libghostty-vt. Supports hello/welcome and revision
      negotiation, reconnect tokens, `session.list/create/attach/destroy`, `data.connect`,
      `terminal.write` (echo), data HELLO/RESUME with exact byte counts, REJECT codes, and test
      hooks `feed`, `dropDataConnections`, `restart`. Simplified: no events (`seq` is always 0),
      one window and one block per session, a reduced `session.attach` view, no `key`/`resize`/
      `format`, no theme or `child_exited`. Grow it with the steps that need it.
      `ws.zig` gained a server role (`Conn.accept`) for it.
   3. DONE: `src/rex/control.zig`: hello and revision negotiation (hello under 512 bytes),
      `call` matched by id from any task, events and `connected`/`disconnected` notices through
      `nextEvent`, reconnect with backoff and the reconnect token. A short drop resumes the same
      client; a Rex restart gives `resumed=false` (finding 11), and the consumer must re-attach
      and re-read state. Not yet: our own 120 s ping, `seq`/response ordering helper for
      combining views with events (needs the real `session.attach` view, in step 7), a
      `session.bootstrap` helper.
   4. DONE: `src/rex/data.zig` (ticket via `data.connect`, HELLO, WELCOME, byte counting after
      the sink has the bytes, RESUME with the exact count and backoff within the server's
      window, `End` reasons: `block_closed` 4000, `restart_needed` for 1013/1001 canceled/
      refused resume/window passed, `failed`) and `src/rex/rex1.zig` (pure splitter of program
      output and `resize`/`theme`/`child_exited`, nonce-checked, split-safe, fuzz test). Fake
      gained `endStreams`. Not yet: the snapshot is not interpreted here (the mirror, step 5,
      does it); our own pings.
   5. DONE: `src/rex/mirror.zig`: one libghostty-vt terminal per stream behind one mutex;
      decodes the snapshot (accumulates and retries, as the spike did), splits `rex1` messages
      (resize applies to the terminal; theme, owner and exit are kept), observer callbacks,
      `redraw` by the Phase 0 rules (RIS, `TerminalFormatter` all extras `trim=false`, primary
      screen first while the alternate screen is up), `plainText`. `Data` now calls
      `Sink.welcome(nonce)` so `Mirror.initPending` + `sink()` just works. Not yet: a redraw
      after every Rex resize is the consumer's job (the `resized` observer says when); snapshot
      decode retries on every chunk (quadratic for a huge snapshot; fine so far).
   6. DONE: `src/rex/input.zig`: one call in flight per terminal, in arrival order across text
      (`terminal.write`), `client.key` and `block.event`; text queued behind a call is
      coalesced; invalid UTF-8 refused, 1 MiB backlog cap (`Backpressure`); a failed call loses
      that input only; input during a disconnect is dropped, not replayed. `Sender` abstracts
      the call so tests can record. Not yet: a viewer-facing size limit on keys/events.
   7. DONE: `src/rex/api.zig` typed calls (see [docs/phase1-result.md](../docs/phase1-result.md)).
      Ownership answered live: track the owner from `block_owner_changed`; the `resize`
      message's `owner` is only the owner at that size change.
   8. DONE: `src/rex/fuzz.zig` + `wire.zig`; `zig build fuzz --fuzz` (needs
      `mkdir -p .zig-cache/tmp`); 90 s smoke run clean. Not a campaign.
   9. DONE: live tests pass on desktop-mac (preview.21, rev 18) and linux-box (preview.22, rev 19),
      59/59 each; see docs/phase1-result.md.
2. **Phase 3 (frontend) is built; see [docs/phase3-result.md](../docs/phase3-result.md).** Its exit (a week of daily use on a phone and a laptop) is the owner's. **Next: Phase 4**, whose first step is the security review. `Control` now asks for revisions 18 to 19 (desktop-mac gets 18, linux-box 19) and surfaces
   `event_dropped` as `Event.dropped`: the bridge must re-read state on it (Phase 2). Large
   requests should be sent fragmented at 19; ours are small. `focus_history.reverse` unused. The real restart test is done on both machines.
   Phases 2–4 follow [docs/PLAN.md](../docs/PLAN.md#phases).

## Phase 2 (bridge, `src/bridge/`): exit met; owner's sign-off pending

Owner's answers (2026-11-22): history on open = last ~1,000 lines; a wide terminal shrinks to fit
and Rex's size changes only on request; a read-only ("view only") switch on the page, off by
default, plus a bridge-wide locked `--observe-only`. Built: `access.zig`, `protocol.zig`,
`hub.zig`, `server.zig`, `assets.zig` + `web/` (page, vendored xterm.js), `cli.zig`, `main.zig`
(`zig build run -- --listen-tcp 0 --random-token`; since 0.1.1 the token's address is printed only to a
terminal). Evidence, findings, limits:
[docs/phase2-result.md](../docs/phase2-result.md). Checked on desktop-mac in Chrome, through Serve
port 11443 (each refusal shown), and on the owner's Android tablet (Samsung Keyboard and Gboard
both work); linux-box ran the full suite including live tests. Phone typing works since the owner turned off the phone Tailscale app's power saving (it had
stalled the tailnet path; evidence in Findings 5). Test infrastructure is all removed (bridge stopped,
Serve 11443 and 12443 gone, `rweb-test-phone` destroyed, temp files deleted). `tailscale up` on
desktop-mac needs `--accept-routes`; stop a foreground `tailscale serve` with SIGINT on its own process.
Phone layout reworked (slide-over menu). Tip: run tests with output to a file; piping
`zig build test` into `head` can hang. `mkdir -p .zig-cache/tmp` before `--fuzz`.

## Checks run for this update

- 2026-11-25, 0.1.1 tagged-node refusal: `zig build test` 141 pass + 9 skip (no live), `web-test`, `ReleaseSafe`;
  a static Linux build run on tagged gateway-box with `--owner-from-tailscale` exits 2 with the new message.

- 2026-11-25, docs: SSH-tunnel mode proven (installed rweb on linux-box, loopback + `--token-file`, `ssh -L`
  from laptop-mac: 403 without token, 200 with, cookie afterwards, page in Chrome connected and listed
  sessions; all removed). The six Mermaid diagrams rendered without errors in Mermaid 10.9.1 (Chrome,
  loopback token server, removed). Quick-start commands checked on macOS and Linux (`shasum`/`sha256sum
  --ignore-missing`, secret recipe 43 chars). Relative links resolve; `zig build dist` ships the docs.

- 2026-11-25, Phase 5 steps 2-3: `zig build dist` on laptop-mac; reproducibility (same folder identical,
  different folder or machine not); linux-box (Rex preview.22, rev 19) `zig build test
  -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe` with `REX_SOCKET` 195 pass + 1 skip; the Mac-built
  Linux archive ran on linux-box (200 with token, 403 without). Details in docs/phase5-result.md.
  Commit `9b4df80` was made without its context-map line; this commit adds it.

- 2026-11-25, laptop-mac (Rex 0.1.0-preview.23), Phase 5 step 1: `zig build test` 186 pass + 10 skip
  (no live); with `REX_SOCKET` 148 pass + 1 skip (restart test), `rex ls` afterwards only the owner's
  sessions; `web-test` pass; `ReleaseSafe` build; `rweb --version` checked in the checkout, and in an
  export without `.git` (`commit unknown`, and with `-Dcommit=`).

- 2026-11-22, wterm trial: bundled and vendored wterm 0.6.0 + libghostty core (details and hashes in
  docs/phase3-result.md); Chrome checks of `?term=wterm` (draw, type, colour, wide/combining,
  query replies suppressed); `zig build test` green. (Test setup since removed; see the last entry.)
- 2026-11-22, Phase 3 fixes (soft keyboard live forwarding, Copy view): `zig build test` and `zig
  build web-test` (10 pass) green; Samsung-style key sequence replayed in desktop Chrome, result
  confirmed through Rex's own capture. **(Test setup since removed; see the last entry.)**
- 2026-11-22, Phase 3: desktop-mac `zig build test` 107 pass + 1 skip (live), `ReleaseSafe` too; `zig
  build web-test` 8 pass; linux-box 145 pass + 1 skip (scratch copy removed). Chrome checks of the
  page at desktop and 400 px wide (throwaway session, destroyed); `rex ls` shows only `calm-isle`
  and the owner's own session.
- 2026-11-22, final Phase 2 runs: desktop-mac `zig build test` with `REX_SOCKET`: 102 pass + 1 skip;
  linux-box (scratch copy, removed) 140 pass + 1 skip; `rex ls` shows only `calm-isle` and
  the owner's own session. Phone typing confirmed by the shell's own screen.
- 2026-11-22, linux-box: scratch copy, `zig build test` with `REX_SOCKET`: 97 pass + 1 skip incl.
  Linux peer-uid and a live bridge test on Rex rev 19; copy removed; `rex ls` only
  the owner's own session.
- 2026-11-22: bridge server tests (each access refusal over real HTTP, WebSocket end to end,
  observe-only over the wire, unix socket 0600/0700 and peer refusal); `zig build test` 89 pass +
  7 skip, six runs in a row.
- 2026-11-22: `zig build test` 76 pass + 7 skip (rex 51, bridge 25 incl. 12 hub tests against
  the fake, fuzz 36 as ordinary tests).
- 2026-11-22: revision 18 to 19 change: `zig build test` 55 pass + 7 skip; with `REX_SOCKET`
  61 pass + 1 skip (restart test gated) on desktop-mac (negotiated 18) and on linux-box (negotiated
  19, scratch copy removed). Both machines' `rex ls` show only the owner's session.
- 2026-11-22, desktop-mac: restart test `manual` mode added (`REX_RESTART_CMD=manual`). Quitting and
  reopening Rex.app did **not** restart the server (pid 2209, started 2026-11-20, kept running):
  Rex.app is a client. `rex server stop` was denied by the permission classifier, so the desktop-mac
  restart test is **not done**. The test run was stopped and its `rweb-test-live-restart`
  session killed with `rex session kill`; `rex ls` shows only `calm-isle`.
- 2026-11-22, linux-box: owner-authorized real Rex restart through the library (live test in
  `mirror.zig`): recovery as designed, 60/60 pass; scratch copy removed; `rex ls` shows only
  the owner's own session (restored with a new shell, as in Phase 0).
- 2026-11-22, linux-box: fresh `/tmp` clone of `04ea5f4`; `zig build test` 53 pass + 6 skip; with
  `REX_SOCKET` 59/59 pass; clone removed; `rex ls` shows only the owner's own session.
- 2026-11-22, desktop-mac: typed calls, fuzz targets: `zig build test` 53 pass + 6 skip, also
  `ReleaseSafe`; with `REX_SOCKET` all pass (live ownership/typed-call test); `rex ls` shows only
  `calm-isle` afterwards. Details in docs/phase1-result.md.
- 2026-11-22, desktop-mac: input queue added; `zig build test` 49 pass + 5 skip, five runs and
  `ReleaseSafe`, stable; with `REX_SOCKET`: 54/54, including a live test that submits ten
  commands one character at a time to a throwaway `rweb-test-live-input` shell on preview.21
  and sees all ten run correctly; session destroyed.
- 2026-11-22, desktop-mac: mirror added; `zig build test` 45 pass + 3 skip, five runs and
  `ReleaseSafe`, stable and leak-free; with `REX_SOCKET`: 49/49, including a live test that
  compares the mirror's text with Rex's own `terminal.format` on a throwaway
  `rweb-test-live-mirror` shell (colour, wide and combining characters) on preview.21; session
  destroyed.
- 2026-11-22, desktop-mac: data and `rex1` added; `zig build test` 38 pass + 2 skip, six runs and
  `ReleaseSafe`, stable and leak-free; with `REX_SOCKET`: 41/41, including a live test that
  streams a throwaway `rweb-test-live-data` shell on preview.21, types `echo` and reads it back;
  the session was destroyed (`rex ls` shows only `calm-isle`).
- 2026-11-22, desktop-mac: control client added; `zig build test` 22 pass + 1 skip, eight runs
  plus once in `ReleaseSafe`, stable and leak-free; with `REX_SOCKET`: 24/24 including live
  `session.list` and `server.version` on preview.21 (no sessions created).
- 2026-11-22, desktop-mac: fake server tests added; `zig build test`: 16 pass, 1 skip, three runs,
  no leaks (testing allocator). Also run once with `REX_SOCKET` set (see next line).
- 2026-11-22, desktop-mac: `zig build test` in the repository root: 7 pass, 1 skip (live). With
  `REX_SOCKET` set to the desktop-mac socket: 8/8 pass, including a control hello and welcome
  against Rex preview.21 / revision 18. No sessions were created or touched.

- Phase 0 spike runs 1–10 against Rex preview.22 / revision 19 on linux-box, Chrome 157, as listed
  in [docs/phase0-result.md](../docs/phase0-result.md). Every run destroyed its `rweb-test-` session;
  one crashed run's session was closed with `rex session kill`; `rex ls` ends with only the
  owner's session. Captures are in the session scratchpad, not in Git.
- `zig build -Doptimize=ReleaseSafe` in `spike/` succeeds with Zig 0.17.1.
- Phone run on 2026-11-22: spike with `--origin` and `--ts-user`, foreground
  `tailscale serve --https=10443` (stopped afterwards; `tailscale serve status` shows no 10443);
  access guards checked with `curl`; test session destroyed.
- `spike/restart_probe.py` twice on 2026-11-22 (owner-approved restarts of `rex.service`); both
  test sessions destroyed; `rex ls` ends with only the owner's session, restored with a new shell.

## Task routing

| Need | Load |
| --- | --- |
| Owner's running feedback from daily use (numbered, with status) | [docs/feedback.md](../docs/feedback.md) |
| Phases, architecture, constraints, risks | [docs/PLAN.md](../docs/PLAN.md) |
| What Phase 0 showed, and why the design is as it is | [docs/phase0-result.md](../docs/phase0-result.md) |
| Snapshot format, libghostty-vt, browser terminals, Serve identity, machine facts | [docs/design-research.md](../docs/design-research.md) |
| Rex protocol, streams, revisions; Ovis and herdr background | [docs/rex-web-research.md](../docs/rex-web-research.md) |
| What Phase 1 built, findings, limits | [docs/phase1-result.md](../docs/phase1-result.md) |
| Working example of every Rex call the bridge needs | `src/rex/` (the spike's `spike/src/main.zig` is in Git history up to `c5fd3c1`) |
| Live protocol reference (authoritative) | `curl --unix-socket "$XDG_RUNTIME_DIR/rex/server.sock" http://localhost/llms.txt` |
| Rex CLI usage | the `rex` skill (always pass `-s` and `-b` in tests) |
| Deployment (Phase 4) | the owner's `setup-repo` repository, with approval |

## Pins and machines

- Rex on linux-box: `0.1.0-preview.22` (commit `a086db17`), API revision 19 (accepts 0 to 19).
  Re-check with `rex version` before building; the revision moved 18 → 19 within a day.
- Rex listeners on linux-box: the user unix socket `/run/user/1000/rex/server.sock`
  (peer credentials) and a login-server socket; Tailscale listener disabled. Do not change them.
- desktop-mac: Rex.app preview.21 on 2026-11-20 (Sparkle, outside setup-repo), no boot-time Rex server;
  Tailscale.app (sandboxed, no unix-socket Serve backend).
- Tailscale 1.104.7 on linux-box (unix-socket Serve backends need ≥ 1.94; setting one needs root).
  Serve: rweb has a port of its own; other services use others.
- Zig 0.17.1 (`/usr/bin/zig`) on linux-box. libghostty-vt: Ghostty tag `vt-1.0.2` since 0.3.1 (`vt-1.0.1` before; needs ≥ 0.17.0),
  package hash `ghostty-1.4.1-dev-5UdBC4lkpgUYGLDYGJQcJoa9zOGZNB3qVMgMoS9CUH5O`; snapshot format 1.
- Deployment order for Phase 4: linux-box, then gateway-box, then desktop-mac.

- wterm fit: font and row height now shrink to fit stage width and height (Rex owns the grid size). Checked in Chrome at 1300x930 on `rweb-test-try`: 49 rows fit, nothing scrolled off. Owner reported the terminal not showing on phone/desktop before this fix; desktop is now up, phone not re-checked.

- Ovis-style sizing (wterm only): on touch screens the text keeps the +/- size and the page asks Rex to resize the terminal to fit (menu toggle "Fit Rex to this screen", localStorage `rweb.autofit`); key row now has ← → in the main row as in Ovis. Checked in Chrome at phone width on `rweb-test-try`: 71x34 at 14 px, 55x26 at 18 px. Not yet checked on the owner's phone. Bottom-sheet ⋯ menu and title tab switcher from Ovis not done.

- Ovis look (wterm): menus are bottom sheets with a title and Cancel on narrow screens; header shows the session name with the 1/N switcher; colours are Ovis's neutral dark (#181818 page, #ececec text, #1f1f1f bar, #2e2e2e lines, 6px buttons) and Rex's own colours are ignored unless "Use Rex colours" is on in the menu. Checked in Chrome at phone width only.

- Auto-fit loop fix: each device asks Rex for a size only when its own screen/font changes or a terminal is opened, never in reply to a size change by another device (owner saw the phone blink with the tablet also open). Not verified on the phone.

- Layout sizes now taken from Ovis's own phone layout (measured in its page): 14px text, 52px header with 44px borderless icon buttons, key bar #1f1f1f with 44x36 (49 wide for Shift/Enter) transparent keys, 13px monospace, 4px gaps, left-aligned, 6px radius. Checked in Chrome at phone width only.

- Ovis key bar details: expanded, the arrows form an inverted T beside the key rows with the collapse button in its top-right corner, and Esc/Tab move up beside the symbols. The ⋯ menu is a dropdown from the top right (bottom sheet dropped at the owner's request), no Cancel, closes on any outside click or the button again; menu and icon text is 13px like the keys. Checked in Chrome at phone width only.

- Ovis pane management (all widths): top bar shows the workspace name with a dim "i/N" terminal count; a tab strip under it has one tab per terminal in the workspace and a "+" that adds a terminal and switches to it. The old "1/N ▾" dropdown is gone. Checked in Chrome at phone width with a throwaway second and third terminal in `rweb-test-try` (closed again). Not done from Ovis: per-tab ⋯ menu, the machine › workspace line, the search and Chat buttons.

- Tab strip now has a ⋯ for the current terminal (rename, new, close). Rex features reviewed from its llms.txt for further UI (not built): terminal.title/pwd/process/ports/program_status, hosts.list (other Rex servers), windows and panes (focus/zoom), clipboard_read, upload/download, server.status.

- Terminal info (new protocol message `info`, Api.termInfo): the bridge asks Rex for terminal title, working folder (falls back to the foreground program's folder), foreground program, last exit code and listening ports; the page polls every 4 s while visible and shows `program · …/folder` under the workspace name (red "exit N" after a failed command) and `:port` chips beside the tab ⋯. Checked live on `rweb-test-try` with a throwaway `python3 -m http.server` (closed). Hosts/machine switching not built: the bridge talks only to its own machine's Rex socket.

- Program status and terminal actions: `info` also carries Rex's program_status (most urgent record: error > blocked > working > done) shown as a coloured dot, message and percent under the workspace name; new `term_action` message (clear, reset) behind "Clear screen" and "Reset terminal…" in the ⋯ menu. Clear verified live; the status display verified by feeding the page a synthetic `info` message because Rex's OSC 7501 sender format is not in llms.txt (my guesses recorded no status).

- Clipboard from the terminal: new `clip` message (Rex clipboard_read, newest copy up to 48 KiB) opens in the Copy view via "Copied by a program…" in the ⋯ menu; verified live with a real OSC 52 copy from a program in `rweb-test-try`. Tabs from different Rex windows get a thin divider. NOT built, by decision: file upload/download (would let the web page read and write any file on the machine; needs the Phase 4 security review first) and machine switching (bridge talks only to its own Rex socket).

- Drawer restyled to match the header and tab strip (flat rows, borderless 28px icon buttons, accent "New session", current terminal highlighted with an accent bar). Checked in Chrome at phone width only.

- Collapsed key bar is one line that scrolls sideways with the ^ button pinned at the right; the clipboard menu item is now "Text copied in the terminal…" with a one-line explanation. Checked in Chrome at 360px width.

- Expanded key bar is three rows: a full-width extras strip that scrolls sideways, then the modifiers beside an inverted-T arrow pad with the collapse button in its corner. Collapse returns to the single scrolling line. Checked in Chrome at phone width.

- Expanded key bar filled edge to edge: extras row (PgUp PgDn | ~ / \ - `) shares the full width; modifiers plus Home, End, Paste form an even 5x2 grid beside the arrow pad. Home/End/Paste move back to the extras row on collapse. Checked in Chrome at phone width.

- **2026-11-23: wterm is now the default terminal** (xterm.js stays as the fallback in the ⋯ menu, remembered per browser in `rweb.term`). Test setup removed on desktop-mac: bridge stopped, Serve 12443 off, session `rweb-test-try` killed, temp files deleted; the owner's other Serve entries and `calm-isle` untouched. Nothing of rweb runs on desktop-mac now. State: Phases 1-3 built and owner-tested on phone and tablet; Phase 3's exit (a week of daily use) is the owner's. Next: Phase 4 (security review first, covering `'wasm-unsafe-eval'` in the CSP, the loopback-forgeable identity on desktop-mac and the held-back file transfer; then release builds and a `setup-repo` module), only on the owner's go-ahead.

- **2026-11-23: security hardening done** ([docs/security-hardening-2026-11-23.md](../docs/security-hardening-2026-11-23.md)): the first review's 7 findings plus 11 more of my own (Host/DNS rebinding, secrets in argv and the URL, stale-socket deletion, WebSocket ping and fragment floods, raw JSON passthrough of key/mouse, heavy-call amplification, log forging, unpinned vendor files, missing headers, an untested code path in main.zig) are fixed with a failing-without-the-fix test each. macOS boundary: loopback TCP with an owner rule now refuses to start without `--backend-secret-file` (a secret first path segment that Tailscale Serve is pointed at); verified live through real Serve on desktop-mac (forged headers 404, via Serve 200, WebSocket connects, secret not in the log or the address bar), then removed. Checks: `REX_SOCKET=… zig build test` 125 pass + 1 skip (restart test), `web-test` 14 pass, `fuzz` pass, ReleaseSafe builds. Still open before deployment: Phase 3's week of use (owner's), the owner's approval, re-verifying the linux-box unix-socket path through real Serve, and the `setup-repo` module (requirements in §4 of the hardening doc). File transfer remains unbuilt and unapproved. The bridge is not running anywhere.

- **2026-11-23: file transfer built** ([docs/file-transfer.md](../docs/file-transfer.md)): off unless `--enable-file-transfer`; downloads through Rex's `download_begin` + `rex.data.bytes.v1` (works, verified byte-identical live), uploads written by the bridge itself into `--upload-dir` because Rex's `upload_begin` stages then deletes the file for non-app clients (measured). One-time 30 s tokens issued over the Origin-checked socket; `GET/PUT /xfer/<token>`; sanitized never-overwriting names, 0600, quoted path pasted with a trailing space; picker in the ⋯ menu. `zig build test` with `REX_SOCKET`: 147 pass + 1 skip; web-test 14; fuzz; ReleaseSafe builds. Live browser test on desktop-mac with throwaway session/folder, all removed. Found and fixed on the way: two arena-copy leaks in `api.zig`, `app.js` code placed after `main()` (now guarded by a test). Next: the linux-box unix-socket check through real Serve.

- **2026-11-23: linux-box verified** (docs/security-hardening-2026-11-23.md §6): scratch clone built there, `zig build test` with live Rex preview.22/rev 19: 194 pass + 1 skip; found and fixed a Linux-only compile error (owner check now uses `statx`). Same-user forgery on the unix socket refused at accept. Serve to a unix socket needs root, so that one chain is **not run** (the owner's `sudo`; the two commands are in §6). Loopback TCP with the secret prefix verified end to end through linux-box's real Serve (200 from another node, 403 for its own address, 404 forged, 431 for 70 headers, 403 wrong Host, WebSocket connects). Everything removed from linux-box; `rex ls` shows only the owner's own session, Serve has its original three entries.

- **2026-11-23: deployment module written in setup-repo** (commit `8becbde`, local, not pushed; `modules/rweb`, `docs/runbooks/rweb.md`, task `work-rweb-deployment`). Pins rweb commit `713a418c80cf…`, builds it on each host with a recorded checksum, makes the backend secret, runs the bridge at boot (systemd user unit with lingering on linux-box, LaunchAgent on desktop-mac) on `127.0.0.1:7695`, and `rweb-serve on` adds the Serve entry `https://<host>:12443 -> http://127.0.0.1:7695/<secret>`. Tested in throwaway homes on both hosts and through real Serve on desktop-mac; nothing applied to the live hosts. Needs from the owner: push rweb (the pin must exist on both hosts), pull + `bin/mls apply rweb` + `rweb-serve on` on each host.
