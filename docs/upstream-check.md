# Upstream check

rweb pins what it is built from and what it talks to. After each release, before new features, look at
what changed upstream of those pins and account for each change: take it, or record why not.

```sh
tools/upstream-check.sh rex        # the Rex server on this machine; no network
REX_LLMS_FILE=<copy> tools/upstream-check.sh rex
                                   # another machine's llms.txt, fetched from its socket over ssh
tools/upstream-check.sh network    # GitHub, ziglang.org and npm: run it where downloaded text is handled
                                   # (on the owner's machines, the sandbox's job profile)
```

Each line is `NAME PINNED FOUND VERDICT`. Only version-looking strings are printed. Exit 0: as pinned;
1: something to look at; 2: a check could not be made. `tools/upstream-check.test.sh` checks the Rex
half on made-up documents. The steps, from running the check on every machine to the commit, are the
`upstream-intake` skill (`.agents/skills/upstream-intake/SKILL.md`).

| Item | Pinned in | Found from | What a change means, and what to do |
| --- | --- | --- | --- |
| `rex-api-revision` | `src/rex/control.zig` `api_max_supported` | the Rex server's `llms.txt` ("describes API revision N") | A newer revision: read what changed in `llms.txt`, decide whether rweb uses any of it, raise `api_max_supported` with tests (fake and live), and record the Rex version and revision in the docs. An older server is fine down to 18. |
| `rex-llms.txt` | `tools/upstream.lock` (one `rex-llms VERSION REVISION SHA256` line per document looked at) | a SHA-256 of the server's `llms.txt` | A document not looked at yet, even at the same revision: diff it against the version recorded, check every call, event and stream rweb uses, run the live tests, then add its line to the lock. Keep the older lines while any machine may run that version: machines update at different times, and each is checked as it does (macOS, Linux, and Windows). A newer revision whose document has a line is `same`: it was looked at, and rweb keeps asking for its own. |
| `ghostty-vt` | `build.zig.zon` (the `vt-*` tag and its hash) | Ghostty's `vt-*` tags on GitHub | A new libghostty-vt: read its notes, check the snapshot format version rweb accepts, update the tag and hash, rebuild, run every test, fuzz and a live run, and regenerate `THIRD-PARTY-NOTICES.md`. |
| `zig` | `build.zig.zon` `minimum_zig_version`, setup-repo's `zig-release` | ziglang.org's releases | A new Zig: run the stale-API search from the Zig audit's checklist first (AGENTS.md, "Zig practice"), fix its hits in the same change, and rebuild Ghostty with it. |
| npm packages | `tools/vendor/packages.lock` | npm's `latest` for each | A new xterm.js, fit addon or wterm: update the lock, run `tools/vendor/rebuild.sh` (in the sandbox), test the page on desktop and the simulators. A new esbuild only matters when the wterm bundle is rebuilt: the pinned esbuild is what makes it byte-identical, so keep it unless wterm changes. |

## Results

**2026-11-27, after 0.3.0** (the network half in the sandbox's job profile on laptop-mac; the Rex half on
laptop-mac and linux-box):

| Item | Pinned | Found | To do |
| --- | --- | --- | --- |
| `rex-api-revision` | 24 | 24 (Rex 0.1.0-preview.25, both machines) | nothing |
| `rex-llms.txt` | preview.25 | the same document on both machines | nothing |
| `ghostty-vt` | 1.0.1 | 1.0.2 | **taken for 0.3.1** (below) |
| `zig` | 0.17.1 | 0.17.1 | nothing |
| `@xterm/xterm`, `@xterm/addon-fit`, `@wterm/core`, `@wterm/dom`, `@wterm/ghostty` | 6.0.0, 0.11.0, 0.6.0 ×3 | the same | nothing |
| `esbuild` | 0.25.12 | 0.28.2 | nothing: kept, as above |

**Ghostty `vt-1.0.2`, taken 2026-11-27 for 0.3.1.** What changed since `vt-1.0.1` (106 commits, read from
GitHub's comparison through the sandbox's job profile): terminal-core fixes (soft wraps and semantic prompt
marks across IL/DL, a clone's padding rows, hyperlink hashing, PageList integrity while growing), a
snapshot fix ("a restored snapshot keeps a pending wrap at any column"; `src/terminal/snapshot/` changed,
no new format version), wider skin-tone emoji clusters, mouse-encoder state across syncs, and changes
rweb does not build (fonts, GTK, kitty drag and drop, CI). Its dependencies are unchanged
(`THIRD-PARTY-NOTICES.md` regenerates byte-identical). Checked: `zig build test` with live Rex
(preview.25, revision 24) 473 passed, 5 skipped, in Debug and in ReleaseSafe; `zig build fuzz`, and 300 s
of `--fuzz` with no failure; no `rweb-test-` session left behind.

**2026-11-27, after 0.3.1** (the Rex half on laptop-mac; the network half in the sandbox's job profile):
Rex revision 24 and its `llms.txt` unchanged; `ghostty-vt` 1.0.2, Zig 0.17.1, xterm.js 6.0.0, the fit addon
0.11.0 and wterm 0.6.0 all as pinned; esbuild 0.28.2 newer, kept as above. Nothing to do before new work.

**2026-12-01, Rex 0.1.0-preview.27 (API revision 31) on the two Linux machines** (the Macs still on
preview.25, revision 24, the document recorded: the same check, added to this entry when they update).

What changed in `llms.txt` from preview.25, and what rweb does with it:

| Change | rweb |
| --- | --- |
| Device pairing: `server.pairing.open`, `confirm`, `reject`, `close`, `remove`; a `pairing` object in `server.status`; client `kind` `paired_device` and `transport` `pairing` | Not used. The pairing methods are accepted only over the server's own unix socket, which is how rweb connects; but the browser protocol maps each message to a fixed call (`src/bridge/protocol.zig`) and passes no method through, so a page cannot open a pairing window. rweb calls no `client.*` method and reads no `kind` or `transport`. |
| `idempotency_key` (optional) on `session.create`, `new_window`, `new_block`, `new_split`, `new_layer` | Not taken: rweb does not retry a timed-out `new_session` or `new_terminal`, so a key would not change anything. Worth taking if it ever retries. |
| `program_resume_records`: `source` (detected records), `env`, `reported_command`, new untrusted reasons | Not used. |
| Tunnels on unix sockets, `requested_path`, `ssh_agent` | Not used. |
| Windows path rules for `download_begin`, `list_dir` and the tar transfers | No change on macOS and Linux, where rweb runs. |

rweb asks for revisions 18 to 24, and the server (0 to 31) answers 24: rweb gets the shapes it was built
for, and its JSON reader ignores fields it does not know. `api_max_supported` stays 24. The lock now
keeps one line per document (preview.25 and preview.27); `tools/upstream-check.sh rex` passes on both.

Checked on one Linux machine (preview.27, revision 31), a clean clone of `4d43aa8` in `/tmp`, removed
after: with `REX_SOCKET` set to that machine's server, `zig build test --summary all --test-timeout 60s`
and the same with `-Doptimize=ReleaseSafe`: each 473 of 479 passed, 6 skipped, with "live: negotiated API
revision 24". All six skips come from the platform or opt-in variables: the two macOS-only transfer
tests, the two measurements, the benchmark, and the Rex restart, which needs the owner's yes. No
`rweb-test-` session left behind. (The `failed command:` lines Zig prints come from test steps that write to stderr,
not from failures: the summary says 51/51 steps succeeded.) The deployed rweb 0.3.1 on both Linux machines restarted with
the Rex server and serves.

**2026-12-03, before 0.4.0** (Rex checked on both macOS hosts, both Linux hosts and `windows-box`;
network pins checked against GitHub, ziglang.org and npm):

| Item | Pinned | Found | To do |
| --- | --- | --- | --- |
| `rex-api-revision` | 24 | 24 (Rex 0.1.0-preview.25 on both Macs' running servers) and 31 (Rex 0.1.0-preview.27 on both Linux hosts and `windows-box`) | nothing: `api_max_supported` stays 24 |
| `rex-llms.txt` | preview.25 and preview.27 | both match `tools/upstream.lock` (Windows preview.27 `llms.txt` is byte-identical to Linux preview.27) | nothing |
| `ghostty-vt` | 1.0.2 | 1.0.2 | nothing |
| `zig` | 0.17.1 | 0.17.1 | nothing |
| `@xterm/xterm`, `@xterm/addon-fit` | 6.0.0, 0.11.0 | 6.0.0, 0.11.0 | nothing |
| `@wterm/core`, `@wterm/dom`, `@wterm/ghostty` | 0.6.0 ×3 | 0.6.1 ×3 | **taken for 0.4.0** (below) |
| `esbuild` | 0.25.12 | 0.28.2 | nothing: kept, as above |

**`@wterm/*` 0.6.1, taken 2026-12-03 for 0.4.0.** One rendering fix since 0.6.0 (`fix(dom): stop
box-drawing arms at the orthogonal stroke edge`, `#311`). Rebuilt with `tools/vendor/rebuild.sh`
against the npm registry's sha512 integrities: only `wterm.js` changed (`wterm.css`,
`ghostty-vt.wasm`, `LICENSE-wterm.txt`, and the 55,081-byte embedded WebAssembly module inside
`wterm.js` are byte-identical); all five paste/input hooks rweb installs (`sendPaste`, `handleInput`,
`handleCompositionEnd`, `_onInput`, `_onCompositionEnd`) are intact. `THIRD-PARTY-NOTICES.md`
regenerated via `tools/notices.py`. Checked: `tools/vendor/rebuild.sh` exit 0 (every vendored file
rebuilds byte-identical), `tools/upstream-check.test.sh` pass, `zig build web-test` pass, and
`zig build test -Doptimize=ReleaseSafe --test-timeout 60s` pass against live Rex (preview.25,
revision 24).

**2026-12-04, for 0.4.1: rweb asks for Rex API revision 31** (`api_max_supported` 24 → 31; owner's
word). The two protocol documents in `tools/upstream.lock` (preview.25, revision 24; preview.27,
revision 31) were compared section by section. Sections that differ and that rweb touches:

| Section | Difference | rweb |
| --- | --- | --- |
| Opening the connection | the example's `api_revision` only | none |
| `client_connected`, `client_joined` and the other client events | new `kind` `paired_device`, `transport` `pairing` | rweb reads neither field |
| `session.create`, `session.new_window` | optional `idempotency_key` | not sent |
| `com.superlogical.terminal.download_begin`, `list_dir` | Windows: `/C:/x` names `C:\x`, a single leading slash is on the working directory's drive | wording about the server; rweb's Windows paths already ran against preview.27 |

Everything else that differs (pairing methods, `server.status`, `server.whoami`, `client.inspect`,
`client.list`, `session.bootstrap`, `session.list_clients`, `new_block`, `new_layer`, `new_split`, the
`com.superlogical.fs` transfers, resume records, tunnels) rweb does not call. A server that speaks only
24 is still used at 24, and one newer than 31 at 31 (test `control: a server that speaks 31 is used at
31, and a newer one at 31 too`).

Checked with `zig build test -Doptimize=ReleaseSafe --summary all` and each machine's own Rex
(throwaway `rweb-test-` sessions, none left behind; the source copied to a temporary folder on the
remote machines and removed after):

| Machine | Rex | Negotiated | Result |
| --- | --- | --- | --- |
| macOS (Apple silicon) | 0.1.0-preview.25 | 24 | 500 of 508 passed, 8 skipped |
| Linux x86-64 | 0.1.0-preview.27 | 31 | 499 of 508 passed, 9 skipped |
| Windows 11 x64 (`--test-timeout 120s`) | 0.1.0-preview.27 | 31 | 479 of 508 passed, 29 skipped |

The Windows run also found that `build.zig` no longer compiled natively on Windows: the `zig-pkg`
permission check added for 0.4.0 returned early on Windows at run time, but its POSIX mode calls were
still analysed. The check is now skipped at compile time there. (0.4.0's Windows archive was
cross-built on macOS and was not affected.)

**2026-12-05, after 0.4.1** (the Rex half on every machine rweb runs on; the network half in the sandbox's
job profile). Nothing to take in before new work.

| Item | Pinned | Found | To do |
| --- | --- | --- | --- |
| `rex-api-revision` | 31 | 24 on the Macs (running servers 0.1.0-preview.25), 31 on the two Linux machines and Windows (preview.27) | nothing |
| `rex-llms.txt` | preview.25, preview.27 | each running server serves a document already in the lock (`same` on every machine) | nothing |
| `ghostty-vt` | 1.0.2 | 1.0.2 | nothing |
| `zig` | 0.17.1 | 0.17.1 | nothing |
| `@xterm/xterm`, `@xterm/addon-fit`, `@wterm/core`, `@wterm/dom`, `@wterm/ghostty` | 6.0.0, 0.11.0, 0.6.1 ×3 | the same | nothing |
| `esbuild` | 0.25.12 | 0.28.2 | nothing: kept, as above |

The `rex` command is newer than the running server on four machines: 1.0.1 on the Macs and
1.0.1-preview.1 on the Linux machines, while their servers still serve preview.25 and preview.27. An
updated binary is not the running server: when a server restarts, run the `upstream-intake` skill for it.

**2026-12-05, after 0.5.0** (the Rex half on every machine rweb runs on; the network half in the sandbox's
job profile). Nothing to take in before new work.

| Item | Pinned | Found | To do |
| --- | --- | --- | --- |
| `rex-api-revision` | 31 | 24 on the Macs (running servers 0.1.0-preview.25), 31 on the two Linux machines and Windows (preview.27) | nothing |
| `rex-llms.txt` | preview.25, preview.27 | `same` on the Macs and both Linux machines; Windows runs the same preview.27 server process as at the last check (started 2026-12-03) | nothing |
| `ghostty-vt` | 1.0.2 | 1.0.2 | nothing |
| `zig` | 0.17.1 | 0.17.1 | nothing |
| `@xterm/xterm`, `@xterm/addon-fit`, `@wterm/core`, `@wterm/dom`, `@wterm/ghostty` | 6.0.0, 0.11.0, 0.6.1 ×3 | the same | nothing |
| `esbuild` | 0.25.12 | 0.28.2 | nothing: kept, as above |

The `rex` commands are unchanged since the last check (1.0.1 on the Macs, 1.0.1-preview.1 on the Linux
machines, preview.27 on Windows); no server has restarted onto them.

**2026-12-07, after 0.6.0** (the Rex half on both Macs and the Linux host; the network half against GitHub,
ziglang.org and npm). Nothing to take in before new work.

| Item | Pinned | Found | To do |
| --- | --- | --- | --- |
| `rex-api-revision` | 31 | 24 on both Macs (running servers 0.1.0-preview.25), 31 on `linux-box` (preview.27) | nothing |
| `rex-llms.txt` | preview.25, preview.27 | `same` on both Macs and `linux-box` | nothing |
| `ghostty-vt` | 1.0.2 | 1.0.2 | nothing |
| `zig` | 0.17.1 | 0.17.1 | nothing |
| `@xterm/xterm`, `@xterm/addon-fit`, `@wterm/core`, `@wterm/dom`, `@wterm/ghostty` | 6.0.0, 0.11.0, 0.6.1 ×3 | the same | nothing |
| `esbuild` | 0.25.12 | 0.28.2 | nothing: kept, as above |

**2026-12-10, unreleased.** Adopted libghostty-vt 1.1.0 and checked the Rex protocol served by five
machines. The browser assets and Zig toolchain still match their pins.

- **Ghostty.** The mirror benefits from fixes to restoring long grapheme clusters and hyperlinks,
  resizing dense screens, and redrawing wrapped prompts. The `GHOSTSNP` envelope stays at version 1
  with the same record headers and finish tag. The terminal record can now carry Win32 input mode
  (DEC 9001). A mirror regression test restores that bit and checks subsequent output.
  rweb uses plain text and VT for browser redraw and copy, so the HTML formatter changes do
  not affect those paths.
  rweb uses Ghostty's Zig terminal module. Selecting its `none` application runtime explicitly
  fixes a macOS configure failure when the build graph also defines the Linux target, whose default
  GTK runtime requires system font libraries.
  [Upstream release notes](https://github.com/ghostty-org/ghostty/blob/vt-1.1.0/dist/doxygen/pages/release-notes.md)
- **Rex.** Both Linux servers run `1.0.2-preview.1`, revision 37, and serve the same new protocol
  document. Both Macs run `1.0.1` and Windows runs `0.1.0-preview.27`, all serving the known
  revision-31 document. All five fingerprints match the updated lock. rweb keeps its 18–31 range.
- **Zig and npm.** The sandbox network check found Zig 0.17.1, xterm.js 6.0.0, addon-fit 0.11.0
  and all three wterm packages at 0.6.1. esbuild 0.28.2 is available. Keep 0.25.12 for
  reproducible browser bundles until wterm needs rebuilding.

| Revision 37 change | Effect on rweb at revision 31 |
| --- | --- |
| Close operations take an undo duration in place of a Boolean. Block lifecycle events can carry creator, flavor, label and close reason. | rweb omits the undo option for closes and does not restore closed sessions. Its event handling needs none of the new fields. |
| Atomic terminal input combines text, paste and keys. The paste documentation clarifies when a trailing newline submits a command. | Keep the existing ordered input queue and separate Enter action. Atomic paste-and-submit would be a distinct browser feature. |
| Terminal formatting can select a range. Block and target lookups can include a layer ID. | Existing format requests omit the range, and layout still comes from the session view. |
| Built-in Tailscale can enable outbound connections. Some client-scoped methods accept the caller's own ID. | Neither capability is exposed by the browser protocol, which maps messages to fixed Rex calls. |

Live verification used Zig 0.17.1 with `REX_SOCKET` set, in private clones of the same source.
Both `zig build test --test-timeout 60s --summary all` and the same command with
`-Doptimize=ReleaseSafe` negotiated revision 31. No throwaway Rex session remained on either host.

| Host and running Rex | Result in each build mode |
| --- | --- |
| macOS ARM64, 1.0.1 (revision 31) | 528 passed, 9 skipped |
| Linux x86-64, 1.0.2-preview.1 (revision 37) | 419 passed, 9 skipped in the rerun. Zig reused the parser test step (108 passed, 1 skipped in the preceding run). |

On Windows x64, the ReleaseSafe Rex test binary built with `zig build rex-test-bin
-Dtarget=x86_64-windows-gnu -Doptimize=ReleaseSafe` and filters for the Win32 snapshot and live
mirror passed all three selected tests (including the root import test). The mirror matched Rex's
own capture over the named pipe on preview.27.

The ReleaseSafe macOS binary reports `vt-1.1.0` and Rex API 18–31. ReleaseSafe cross-builds
for `x86_64-linux-musl` (static PIE) and `x86_64-windows-gnu` succeeded. `zig build web-test`
passed 72 tests. `zig build fuzz -Doptimize=ReleaseSafe --fuzz=100K` completed 1,811,302 runs
across the parser targets. `sh tools/upstream-check.test.sh`, Zig formatting and repostate
verification passed. `python3 tools/notices.py` regenerated all 11 notices byte-for-byte in both
a normal build tree and a full dependency fetch. The latter includes a second uucode licence for
an optional tool. The generator accepts multiple matches there only when their contents are identical.

## 2026-12-04: Zig 0.17.1's build runner crashes on a first fetch; `tools/release.sh` fetches first

The first `tools/release.sh` run for 0.4.1 stopped before the tests: the build runner (`maker`) ended
with `Segmentation fault at address 0xaaaaaaaaaaaaaaaa`. `release.sh` starts each run from an empty
source folder and an empty Zig cache, so `zig build test` there also fetches every dependency.

What was measured on macOS (Apple silicon), official Zig 0.17.1:

| Start | Runs | Crashed |
| --- | --- | --- |
| Fresh export and empty cache, then `zig build` (the fetch happens inside the build) | 11 | 6 |
| Fresh export and empty cache, then `zig build --fetch=all`, then a configure | 6 | 0 |

- The 11 runs covered today's source and 0.4.0's source with variations (with and without the
  `zig-pkg` permission check, with either version string); every dependency URL answered. The crash does
  not follow any change in rweb.
- After a crash the folder stays broken: `zig-pkg` holds 3 packages of the 41 and later builds in that
  folder crash the same way (14 of 14), until it is built once with a filled cache.
- Not reported upstream yet, and not reduced to a small case.

`tools/release.sh` now exports the commit and runs `zig build --fetch=all` as a step of its own, up to
three times, each from a new source folder and a new cache; the tests and the build run once, after it,
and a failure there still stops the release. Checked by building 0.4.1 again from its commit with the
changed script (`RWEB_RELEASE_UNSIGNED=1 tools/release.sh 9dddd58`, fetch attempt 1 of 3 succeeded):
all three archives are byte-identical to the first build's. `sh tools/release-base.test.sh` passes.
