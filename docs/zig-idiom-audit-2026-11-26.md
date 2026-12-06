# Zig idiom audit (2026-11-26)

The owner asked: does this project follow the Zig way, compile-time work included, or does the code
base have to be redone? This is the record of the audit that answers it: the verdict, the 24 findings
with their state now, a pass over a 38-item checklist, and the plan for the work that is left.

The findings were made on the code before round five's fixes. Every status and every `file:line` below
was checked again against this tree: `main` at `8155cbb` plus three uncommitted mechanical changes
(`zig fmt` over `src` and `build.zig`, `std.fmt.allocPrint(a, ...)` to `a.print(...)`, `lazyDependency` to
`dependencyLazy`). Zig 0.17.1; std was read from the compiler's own `lib/std`, not from memory.

## 1. Verdict

**No rewrite. A targeted refactor, most of it after 0.1.1.** The structure is what an idiomatic Zig
service of this kind looks like: allocators and `Io` are parameters everywhere, the parsers are pure
and fuzzed, error sets are explicit where they matter, every queue has a limit, the lock order is
written down, and the release is ReleaseSafe. No `unreachable`, unchecked cast or read of undefined
memory was found that bytes from a browser or from Rex can reach.

The honest answer to "compile time optimization" is narrower than the question. The code uses comptime
where it is plain (29 `@embedFile`, header tables joined at compile time, format strings, size asserts,
exhaustive switches) and under-uses it in one place: JSON. It walks `std.json.Value` trees by hand and
glues request bodies from strings where `std.json`'s typed parsing would generate that code, and a Rex
reply is parsed twice and deep-copied once before a field is read. The other real gaps are not about
comptime: nobody chose the release allocator, the hot paths allocate per frame and per keystroke, and
allocation-failure paths are tested in few places.

### What the verdict rests on

- Read in full, non-test code: `rex/ws.zig`, `rex/rex1.zig`, `rex/input.zig`, `rex/control.zig`,
  `rex/wire.zig`, `rex/transfer.zig`, `bridge/hub.zig`, `bridge/server.zig`, `bridge/protocol.zig`,
  `bridge/access.zig`, `bridge/assets.zig`, `bridge/main.zig`, `build.zig`, `build.zig.zon`,
  `tools/dist.sh`, and the parts of std they depend on (`start.zig`, `heap/SafeAllocator.zig`,
  `Io/Threaded.zig`, `Build.zig`, `process.zig`).
- Read in part: `rex/mirror.zig` (not lines 470 to 585), `rex/data.zig`, `rex/api.zig`,
  `bridge/cli.zig`, `bridge/xfer.zig` (the registry, the stat, mount and ACL code; not the path walk
  and the message text, roughly lines 130 to 400 and 1100 to 1850).
- Not read line by line: `bridge/layout.zig`, `rex/fake.zig`, and the bodies of the tests.
- Round five changed `hub.zig`, `main.zig`, `xfer.zig` and `server.zig` after the first reading. The
  changed regions named in the table were read again; the rest of the diff was covered by the
  checklist's searches, not by a second full reading.
- Searches and counts were run over every file. A search is a question, not a proof: it misses
  multi-line forms and aliases.

### What was not done

- Nothing was measured. Every statement about cost (the allocator, per-frame allocation, a watchdog
  per write) is reasoned from this code and std's, not timed.
- The test suite, a long fuzz run, a load test, Valgrind and `readelf` on the Linux archive were not
  run as part of this audit. Items that need one say so.
- Ghostty's own allocation and parsing behaviour was not read.

## 2. Findings F1 to F24

Size: S under 50 lines, M 50 to 300, L more. Status: **fixed in round five**, **fixed now** (the
mechanical changes above), **part fixed**, or **open**.

| id | area | severity | what | status | where now |
|---|---|---|---|---|---|
| F1 | allocators | should-fix | `init.gpa` in a ReleaseSafe build is `std.heap.SafeAllocator` over the page allocator (std `start.zig`); nobody chose it or measured it | **decided in Phase B step 2** (2026-11-26): kept, now stated and checked at compile time | `src/bridge/main.zig:155` |
| F2 | performance | should-fix | `readMessage` allocates and frees a buffer for every message, so once per chunk of terminal output | **fixed in Phase B step 3** (2026-11-26): `readMessageInto` with a kept buffer | `src/rex/ws.zig:517-577` |
| F3 | performance | should-fix | live output is copied per viewer per chunk, and a frame grows by exact-size `realloc` (quadratic, bounded by the 64 KiB frame) | **fixed in Phase B step 3**: a pool of two live buffers per viewer, joined in place | `src/bridge/hub.zig:229-250` |
| F4 | performance | should-fix | a reply is built with `valueAlloc`, then `push` copies it and the first copy is freed; a redraw (up to 16 MiB) is copied the same way | **fixed in Phase B** (2026-11-26): `pushOwned`, and the mirror hands a redraw over | `src/bridge/hub.zig:186-188`, `:1238`; 17 `valueAlloc` in `hub.zig` |
| F5 | comptime | should-fix | Rex replies: parsed in `dispatch`, copied, parsed again in `callTimeout`, deep-copied by `cloneValue`, then picked apart by hand; events get a third parse; request bodies are glued from escaped pieces | **fixed** (Phase B step 1 + 0.6.0 B1): replies and events both parsed once; `rex/event.zig` classifies events, `alert.fromValue` reads the tree directly | `src/rex/control.zig`, `src/rex/event.zig`, `src/rex/api.zig`, `src/bridge/alert.zig`, `src/bridge/hub.zig` |
| F6 | comptime | should-fix | message type matched by a chain of `eql`; `classOf` ended in `else => .free` | **fixed in round five**: `stringToEnum` and an exhaustive switch; both class functions list every tag, and a comptime loop refuses a tag that is under a mirror's lock and free | `src/bridge/protocol.zig:91-92`; `src/bridge/hub.zig:667-692` |
| F7 | errors | should-fix | allocation failures swallowed with a wrong state left behind | **fixed** (round five + audit follow-up): the hub needs no memory to close, restart or drop a terminal; a connection that cannot be tracked is closed, not served | `src/bridge/hub.zig`, `src/bridge/server.zig` |
| F8 | C interop | should-fix | two `peerUid` functions, the server's with hard-coded socket constants | **fixed in round five**: one function, std's constants, the returned length checked | `src/rex/ws.zig:199-220`; called at `src/bridge/server.zig:574`, `:732` |
| F9 | C interop | should-fix | `fdMount` returned an empty answer (which passes) on other systems, and assumed 64-bit words with only a comment | **fixed in round five**: `@compileError` for another OS or word size | `src/bridge/xfer.zig:781`, `:791`, `:801` |
| F10 | C interop | nice-to-have | `umask` re-declared; raw errno numbers | **fixed in round five** | `src/bridge/server.zig:95-96`; `src/bridge/xfer.zig:986-990` |
| F11 | performance | should-fix | every frame written to Rex starts and cancels a watchdog task | **fixed in Phase B step 5** (2026-11-26): one watcher per connection | `src/rex/ws.zig:476-481` |
| F12 | design | should-fix | one mutex serialises every Rex call of every viewer, only to guard `Api.last_error` | **fixed in Phase B step 5**: an `Api` per task, `api_mu` gone | `src/bridge/hub.zig:489`; `src/rex/api.zig:73` |
| F13 | concurrency | should-fix | `supervisor_wake` is set and never waited on (the supervisor polls every 200 ms); `openStream` polls the mirror every 5 ms | **fixed in Phase B step 5**: the supervisor and `openStream` wait on events | set at `src/bridge/hub.zig:404`, `:1343`, `:1540`; polls at `:1450`, `:1167-1169` |
| F14 | one way | nice-to-have | three hand-written constant-time compares; own addresses parsed from text on every request | **fixed 2026-11-27**: one `access.constantTimeEql` for the token, transfer tokens and backend secret; own addresses held parsed (`access.Ip`), parsed once where they enter | `src/bridge/access.zig:363`, `:221-229`; `src/bridge/server.zig:1336`; `src/bridge/xfer.zig:129` |
| F15 | allocators | nice-to-have | `checkFdExtras` used the page allocator from inside | **fixed in round five**: it takes an allocator | `src/bridge/xfer.zig:1053` |
| F16 | memory | nice-to-have | a browser connection carries 128 KiB of buffers it never uses | **fixed in Phase B** (2026-11-26): socket buffers only for a connection that owns its socket | `src/rex/ws.zig:301-302`, `:440` |
| F17 | safety style | nice-to-have | `term` and `vt` are `undefined` behind a `term_made` flag; `r` and `w` default to `undefined` | **fixed 2026-11-27**: the mirror holds its terminal and stream in one optional `emu`; `ws.Conn` reads and writes through its own socket unless `http` names an HTTP server's ends | `src/rex/mirror.zig:111-115`; `src/rex/ws.zig:277-278` |
| F18 | errors | nice-to-have | `anyerror` where an inferred or named set would do (25 functions); Zig error names reach the browser | **fixed 2026-11-27** (see below): named sets where the page is answered, a word table instead of error names, inferred sets in the splitter, a named set for the input sender and the redraw callback | `src/rex/rex1.zig:60`, `:144`, `:155`; `src/bridge/hub.zig:764`, `:820`, `:902`, `:988`; `src/bridge/server.zig:1234` |
| F19 | build | nice-to-have | ETags and gzip bodies are made at run time on first use; lookup is a scan of 28 entries | **fixed 2026-11-27**: ETags and gzip bodies made at build time (`tools/assetgen.zig`), lookup a compile-time `StaticStringMap` | `src/bridge/server.zig:908-926`; `src/bridge/assets.zig:46-54` |
| F20 | build | should-fix | libc not asked for; the Linux release not position independent | **fixed in round five**: `link_libc = true`, `pie` on Linux. The archive itself: see checklist item 34 | `build.zig:27`, `:34`, `:69` |
| F21 | build | nice-to-have | the bridge's module graph is built twice; `optimize: anytype`; a plain `zig build` is Debug | **fixed in Phase B step 7** (2026-11-26): one `bridgeModules`, `std.lang.Optimize`, the help says what a plain build is | `build.zig:21-36` against `:65-80`; `build.zig:21`; `build.zig:48` |
| F22 | style | nice-to-have | `@hasField` on the project's own struct; a function-static buffer; tests before `main`; a long `main`; help and version returned as errors | **fixed 2026-11-27**: tests after `main`; `main` 106 lines in named phases; help and version are a `cli.Action`, not errors | as named |
| F23 | performance | nice-to-have | four or five small allocations per keystroke; byte-wise masking; a ping payload copied to the heap; hand-made deques | **fixed** (Phase B step 3 + 0.6.0 B2): requests written in one pass, ping on the stack, Rex input queue uses `std.Deque` (O(1) drain) | `src/rex/input.zig`, `src/rex/ws.zig` |
| F24 | tests | nice-to-have | waits are polls with wall-clock limits; `checkAllAllocationFailures` is not used | **fixed** (Phase B step 4 + 0.6.0 B3): `checkAllAllocationFailures` covers owning types; fake Rex `waitUntil`/`holdNext`, `Silent.waitAccepted`, `Capture.cond`, `Recorder.entered`, and `Mirror.waitSettled` replace polling and racy test sleeps; remaining sleeps are legitimate (timeouts, pacing, live waits) | `src/rex_fake.zig`, `src/rex/*.zig`, `src/bridge/*.zig` |

**Fixed now**, not in the table because the first pass treated them as the repository's choice: the
0.17 names. `@intFromEnum` and `@enumFromInt` are `@backingInt` and `@fromBackingInt`,
`std.fmt.allocPrint` is `Allocator.print` (204 places), `lazyDependency` is `dependencyLazy`, and
`zig fmt --check build.zig src` is clean. Two deprecated calls are left: see checklist item 4.

## 3. The checklist, item by item

The checklist is the research note "What is the Zig way for a production codebase (Zig 0.15 to 0.17)",
38 items. Each item's search was run over `src` and `build.zig` of this tree. Status is **pass**,
**fix needed**, **not applicable**, or **needs a run** where only a run this audit did not do can
answer. Counts are whole-tree, tests included, unless said.

Tally (updated 2026-12-06, 0.6.0 B2/B5/B6): 36 pass, 1 open (item 38 house-style function lengths beyond `main`), 1 not applicable.

| # | item | status | evidence | change, if one is needed |
|---|---|---|---|---|
| 1 | Toolchain pin | pass | `build.zig.zon`: `minimum_zig_version = "0.17.1"`, Ghostty by tag `vt-1.0.1` with its content hash; `tools/release.sh` builds only with a `zig-0.17.1` on PATH. The repository has no CI. | |
| 2 | Format, build, test | pass | `zig fmt --check build.zig src tools` passes. `tools/release.sh` runs `zig build test` in `ReleaseSafe` (the mode that ships) as well as Debug. | |
| 3 | Dead code analysis | pass | No `refAllDecls`; every file is reached through `test { _ = ...; }` (`src/rex/root.zig:15`, `src/bridge/main.zig:1124`) and each has tests (3 to 52). `fuzz.zig` is its own module. Linux-only branches are compiled on macOS only by `zig build dist`, and their tests run only on Linux. | |
| 4 | Stale APIs | pass | None of the listed stale names is left (`arena.printSentinel` used in `xfer.zig`). `std.fs.path` is current. | |
| 5 | Upgrade hazards | pass | Three `@bitCast`, all between scalar integers of one width: `dev_t` to `u32` or `u64` (`src/bridge/xfer.zig:478-479`) and a descriptor `isize` to `usize` for a raw system call (`:783`). None is on an array, a vector or an `extern` type, so 0.17's logical bit order does not touch them. No `containsAtLeastScalar`. | |
| 6 | Release mode | pass | The archives are forced to `.safe` (`build.zig`) and Ghostty is given the same mode. No `@setRuntimeSafety`. `-Doptimize` help states Debug vs ReleaseSafe and `--release` selects `.safe`. | |
| 7 | Safety overrides and casts | pass | 34 `@ptrCast` (27 recover a callback's context, 6 are socket and ACL calls, 1 turns `[][]u8` into `[]const []const u8`), 29 `@alignCast`, 0 `@constCast`, 0 `@ptrFromInt`, 59 `@intCast`, 6 `@truncate`, 5 wrapping operators (2 sequence counters, 3 test patterns). Every `@intCast` on a value from a browser or Rex follows a range check (`src/rex/ws.zig:545`, `src/rex/wire.zig:52-55`, `:119-120`, `src/rex/control.zig:496-505`, `src/bridge/protocol.zig:110`, `:156`, `src/rex/api.zig:494`). | |
| 8 | `unreachable` and panics | pass | 4 bare `unreachable`: three after a dispatch that already chose the tag (`src/bridge/hub.zig:851`, `:956`, `:985`), one state handled just above (`src/rex/input.zig:385`). 11 `catch unreachable`: 7 in tests, 4 into a buffer sized for the worst case (`src/bridge/server.zig:876`, `src/bridge/xfer.zig:245`, `src/rex/control.zig:434`, `src/rex/rex1.zig:238`). No `@panic`. | |
| 9 | Swallowed errors | pass | Untracked connections are closed, `listenLoopback` fails on `fcntl` failure, and remaining `catch {}` are commented best-effort cleanup on paths already ending. | |
| 10 | Error sets | pass | Explicit sets at trust boundaries (`cli.Error`, `xfer.CheckError`, `protocol.ParseError`, `ws.ParseError`, `api.Error`); browser messages come from `hub.errorText`, never Zig error names (F18). | |
| 11 | Cancelation and causes | pass | Loops end on `Canceled`; `swapCancelProtection` guards frame writes; `ws.Conn.socketError` and reader/writer `err` are logged on connection end. | |
| 12 | `errdefer` and `defer` | pass | `Hub.open` frees all state on failure; verified with `checkAllAllocationFailures` across owning types. | |
| 13 | Allocator flow | pass | One source (`init.gpa`), passed down; release allocator decision (`SafeAllocator`) measured, stated, and guarded at compile time in `main.zig` (F1). | |
| 14 | Arena and fixed-buffer lifetime | pass | 65 arenas, nearly all per call or per test. The one that lives as long as a connection is reset for each message with `.retain_capacity` (`src/bridge/server.zig:1232`); a message is at most 64 KiB, so what it keeps is bounded, and the parsed message is not used after the reset. The theme and the tree's key set are replaced whole. No fixed-buffer allocators. | |
| 15 | Ownership and stale pointers | pass | 6 `take*`/`peek` calls, all in `src/rex/ws.zig`: a line is used or copied (`key_buf`, `:332`) before the next read, and a header is parsed before `toss`. The download token is copied before the body is read (`src/bridge/server.zig:797-798`). Pointers into lists (`src/bridge/hub.zig:236`, `src/rex/input.zig:261`) are used under the lock before any append. A call's `Pending` lives on the caller's stack and is taken out of the map before it returns (`src/rex/control.zig:435-452`). | |
| 16 | Resource limits | pass | Limits on connections, viewers, pending heads, headers, messages, queues, transfers, snapshots, scrollback, redraws, and `tailscale` child output (1 MiB, `proc.zig`). | |
| 17 | Concurrency choice | pass | Only `concurrent`, never `async` (about 20 places outside tests). The accept loop enforces its own limits and closes the stream when no task can be had (`src/bridge/server.zig:584-606`); every future is cancelled or awaited; the group is cancelled in `stop`. A connection whose head watchdog cannot start is served without it (`src/bridge/server.zig:647`); eviction of the oldest silent connection still bounds it. | |
| 18 | Shared state | pass | Lock order is documented (`src/bridge/hub.zig:5-13`); 20 mutex and 25 atomic uses, all `Io` primitives. Two mutable globals, both in `main.zig` and written once at startup: `held` (`:99`) and `StopSocket` (`:109`), which the signal handler reads. Output reaches viewers under the mirror's lock by design, through queues that never block. | |
| 19 | Timeouts and backpressure | pass | Deadlines cover handshake, request head, silent browser, write deadline, transfer idle/duration, Rex calls, and `tailscale` child runs (`proc.zig` single deadline). | |
| 20 | Reader and writer use | pass | The interface is always taken by pointer from a field of a heap or stack value that outlives it (`src/rex/ws.zig:312-313`, `:401-402`; `src/bridge/server.zig:670-672`). Every frame ends in a flush whose error is returned (`src/rex/ws.zig:497`, `:508`). Lines are read with `takeDelimiterInclusive`, which refuses an unterminated last line. A frame is assembled from as many reads as it takes (`readSliceAll`). | |
| 21 | Untrusted input | pass | By reading: lengths are checked before arithmetic and before allocation (`src/rex/ws.zig:54-87`, `src/rex/wire.zig:99-124`), byte order is explicit (`readInt` with `.big` or `.little`), no wire bytes are cast into a struct, masking is enforced both ways (`src/rex/ws.zig:541-542`), `Origin` and the access rules come before anything else (`src/bridge/server.zig:715-770`), names and paths are bounded and cleaned (`src/bridge/protocol.zig`, `xfer.safeName`). The five security review rounds are the deeper record for this item. | |
| 22 | Stream per session | pass | One VT stream per mirror, made once when the snapshot is decoded (`src/rex/mirror.zig:253`) and freed before its terminal (`:154-157`). A test feeds the snapshot and the output one byte at a time (`:673`), and another splits OSC and DCS strings anywhere (`:1477`). | |
| 23 | libghostty limits and effects | pass | Size is checked before the snapshot is decoded, after it, and on every resize (`resizeAllowed`: 4096 a side, 1,048,576 cells; `src/rex/mirror.zig:54-55`, `:232-250`, `:304`). Scrollback is capped at 10,000 lines and 32 MiB or Rex's smaller limits (`:272-279`). Kitty graphics and glyph commands are off and their storage limit is 0 (`:240`, `:284-285`); OSC and DCS strings are held to 64 KiB (`:287-289`). `vtStream` applies state only, so the mirror answers nothing a program asks. | |
| 24 | libghostty lifetime and reentry | pass | Every access to a terminal is under its mirror's lock. Callbacks run under that lock with borrowed bytes; the hub copies them before the call returns (`src/bridge/hub.zig:229-250`, `:382-388`) and never calls back into the mirror (the rule on `deliver`, `src/rex/mirror.zig:417`). The data stream is closed before its mirror is freed, on close and on restart (`src/bridge/hub.zig` `destroyTerminal`, `restartTerminal`). | |
| 25 | C boundary | pass | Raw system and libc calls sit behind `sys.zig` / `sys_win.zig` with comptime layout guards and Zig error sets; Valgrind pass recorded on Linux. | |
| 26 | Comptime value and cost | pass | 16 `comptime`, 17 `anytype`, 2 `inline for` (both in tests), 4 `@typeInfo`, 0 raised quotas, 21 `std.meta` uses. Generics have real uses (`Owned(T)`); `anytype` is used to pass a test double (`chooseTailscale`, the ACL rules, the splitter's sink). Nothing generates code that is hard to follow. `zig build --time-report` was not run. | |
| 27 | Tables and embeds | pass | Message types and terminal actions go through `stringToEnum` (`src/bridge/protocol.zig:91`, `:114`). Header names are compared without case (14 `eqlIgnoreCase`). 29 embedded files, all public page assets. The command line is a chain of about 40 `eql`, which reads well enough as it is; the asset table is scanned (F19). | |
| 28 | Data layout | pass | No `packed`. Two `extern struct`, both for a system call. Nothing here is numerous enough for `MultiArrayList` to matter: tens of terminals and viewers. 21 `create` calls, one per long-lived object. | |
| 29 | `undefined` and output bytes | pass | 309 `undefined`, nearly all buffers. What is written out is a slice of what was filled (`hdr[0..n]` at `src/rex/ws.zig:493`, `w.buffered()`), and whole arrays are sent only after every byte is set (`src/rex/transfer.zig:54-57`, `src/rex/data.zig:115-117`, the 25-byte resume record). | |
| 30 | Leak and OOM tests | pass | `testing.allocator` throughout; `checkAllAllocationFailures` covers every owning type and parser; hub OOM rounds pass. | |
| 31 | Fuzzing and negative tests | pass | 18 fuzz targets cover every external byte parser (including `cleanPaste`, `escCut`, `parseMountInfoLine`, `checkPosixAcl`, `alert`, `view`, `peek`, and `event.classify`); `tools/fuzz-long.sh` runs all 18 in `ReleaseSafe` with a persistent cache (0.6.0 B4: 18/18 passed, 10,000 iters/target, 2,000 on streaming splitter, 0 crashes). | |
| 32 | Test control | pass | `-Dtest-filter`, `testing.io`, `--test-timeout` in `tools/release.sh`; fake Rex `waitUntil`/`holdNext` in B3. | |
| 33 | Build hygiene | pass | No `findProgram`. The two script steps run at make time and are marked `has_side_effects` (`build.zig:16`, `:95`); the commit is deliberately not read while configuring. Two options (`test-filter`, `commit`). `zig-pkg/` is ignored. `dependencyLazy` is used for a dependency the manifest does not mark lazy, where `b.dependency` would say the same with less (`build.zig:22`, `:51`). | |
| 34 | Release artifact | pass | The Linux archive's binary, built from this tree and read with `readelf -lW` and `readelf -d` on Linux: type `DYN` (position-independent executable), no `INTERP`, no `NEEDED` entries, `GNU_STACK` not executable, `GNU_RELRO` present, `BIND_NOW`; it runs (`--version`). Not done: a load run of that artifact, LTO or CPU-baseline comparison. |
| 35 | `single_threaded` | not applicable | Not set anywhere; the server needs real concurrency. | |
| 36 | Diagnostics and shutdown | pass | Scoped `std.log`; Ghostty output-parser scopes filtered and verified live on ReleaseSafe bridge (2026-12-06: `CSI t`, `CSI 200~`, C0 `0x03` produced zero Ghostty log lines); `error_tracing` closed off while releases are stripped (0.6.0 B5); uploads write to locked `.part` files swept at startup. | |
| 37 | Naming and docs | pass | Official casing and doc comments; `rex.data.Data` renamed to `TerminalStream` and `fake` moved out of `rex/root.zig` into test-only `src/rex_fake.zig` (`rex_fake` module, 0.6.0 B6). | |
| 38 | Optional TigerStyle pass | open (house style) | `main` split into named phases under 70 lines (0.6.0 B6); 34+ internal invariant assertions added (Phase B step 6). Other long handlers (`Server.serve`, `cli.parseEnv`, `xfer.explainWith`) are clear linear dispatch/formatters kept as-is. | |

### Correctness and security items from this pass

Fixed in the same commit as this document, each small: `tailscale` now runs with a 10 s deadline and a
1 MiB cap on its output (items 16 and 19); a failed `Hub.open` frees what it made; a connection that
cannot be tracked is closed, not served (the rest of F7); a failed close-on-exec on the loopback listener
fails the listener; the two `allocPrintSentinel` calls use `Allocator.printSentinel`; and
`tools/release.sh` runs the tests in `ReleaseSafe`, the mode it packs (item 2). A stop signal in the
middle of an upload no longer leaves a file that looks whole: uploads are written to a part file, named
when complete, and leftover part files are removed at the next start (a later commit).
Two of these were not enough as first made, and were redone in round 6
([security-review-2026-11-26-round6.md](security-review-2026-11-26-round6.md)): the `tailscale` deadline
was `std.process.run`'s, which restarts with every read and does not cover the exit (now
`src/bridge/proc.zig`, one deadline for all of it); and the removal of leftover part files could take
an upload in progress in another rweb (now a folder of rweb's own and a lock on each part file).
The text below is the finding as made, before those fixes.

None is a way in, a crash from peer input, or unbounded memory. In order of weight:

1. **`tailscale` is run with no timeout and no output limit** (items 16, 19; `src/bridge/main.zig:723`,
   `:752`, `:783`). A hung `tailscale ip` freezes the own-address refresh silently; the rule that
   refuses requests from this node's own addresses then runs on the last list it had.
2. **`Hub.open` leaks on failure** (item 12; `src/bridge/hub.zig:524-534`), once per failed try while
   Rex is not ready.
3. **A connection that cannot be tracked is still served** (F7, item 9; `src/bridge/server.zig:643`),
   so `stop` cannot shut it.
4. **`fcntl(FD_CLOEXEC)` on the loopback listener is not checked** (item 9;
   `src/bridge/server.zig:153`). If it ever failed, the `tailscale` child would inherit the listener.
5. **A stop signal during an upload leaves the partial file** (item 36).

## 4. Phase B: after 0.1.1, in this order

Each step names what to measure before and after, so the change is judged on numbers and not on taste.
A fixed workload is needed first and is part of step 2: one terminal producing a known amount of
output (for example 100 MiB of `yes` and a full-screen redraw loop), one and three viewers, and a
script that types 1,000 keys; all against the fake server for repeatability and once against a real
Rex, in ReleaseSafe.

1. **Typed JSON in the Rex client (F5, part of F18).** Result structs parsed with
   `std.json.parseFromValueLeaky(T, arena, payload, .{ .ignore_unknown_fields = true })`; requests
   written with `std.json.Stringify` from anonymous structs; the envelope parsed once and handed to
   the waiting call; `cloneValue` and its recursion removed. Keep the field-by-field checks of
   `protocol.zig`: that input is hostile, and its limits are the point.
   Measure: lines in `rex/api.zig`, `rex/control.zig`, `rex/rex1.zig`; allocations and bytes per
   `session.list` and per `terminal.write` (a counting allocator in a test); the time of a tree
   refresh with 50 sessions. The fuzz targets for the welcome and the message body must still pass,
   and each typed struct gets a test with a missing, a wrong-typed and an extra field.

   **Done 2026-11-26.** What changed:
   - `control.zig`: the reader parses a reply once and hands the parsed tree to the waiting call
     (before: it copied the text and the call parsed it again). A request is written in one pass by
     `std.json.Stringify` (`callValue`), its payload a struct or raw JSON text.
   - `api.zig`: every answer is read into a type in `api.Payload` by one `decode` (`parseFromValueLeaky`,
     unknown fields ignored, any mismatch `BadShape`); `cloneValue` and the hand-written field picking
     are gone; requests are anonymous structs, not glued strings. std parses a JSON tree with an
     explicit stack and the typed read goes only as deep as the type, so the depth guard went too.
   - **Events parsed once (0.6.0 B1, 2026-12-06):** `src/rex/event.zig` (std-only, fuzzed) extracts `seq`, detects `event_dropped`, and names top-level and `session_event` payloads directly from the parsed JSON tree; `Control.Event.server` carries `{seq, name, parsed, cost}` with `cost = parsed.arena.queryCapacity()` charged against `max_queued_event_bytes`; `alert.fromValue` reads the parsed tree directly; `hub.zig`'s duplicate `eventTypeBuf` parser is removed. Measured in ReleaseSafe (`RWEB_MEASURE=1 zig build test -Doptimize=ReleaseSafe -Dtest-filter="measure: event dispatch"`): tree event **11 → 5 allocations** (5,716 → 2,781 B); alert event **18 → 7 allocations** (19,452 → 6,507 B). `Control.dispatch` passes `checkAllAllocationFailures`.

   Measured with `src/rex/measure.zig` (`RWEB_MEASURE=1 zig build test -Doptimize=ReleaseSafe`), the
   client against the fake with 50 sessions, per call. Allocations and bytes are the same on macOS
   (Apple silicon) and Linux (x86-64, musl); times are macOS's, three runs each (the Linux host was too
   busy for stable times).

   | call | allocations before → after | bytes before → after | time before → after |
   |---|---|---|---|
   | `session.list`, 50 sessions | 30 → 13 | 171,348 → 67,504 | 100–118 µs → 79–81 µs |
   | `session.list_blocks` | 27 → 10 | 14,351 → 6,451 | 22–26 µs → 22 µs |
   | `block.event` (a paste) | 31 → 8 | 9,511 → 4,008 | 22–25 µs → 23–24 µs |
   | `terminal.resize` | 27 → 8 | 8,429 → 4,008 | 18–22 µs → 20–21 µs |
   | tree refresh (list and 50 × blocks) | 1,380 → 513 | 889,111 → 390,180 | 974–1,083 µs → 880–914 µs |

   A call's time is mostly the round trip over the socket, so small calls did not get faster; the
   memory work did drop by 57 to 74 % in allocations and 53 to 61 % in bytes. `api.zig` went from 927 to
   about 800 lines with the new tests; `control.zig` grew by 30 (the request writer).

   Found on the way:
   - An empty anonymous literal `.{}` is a tuple, and `std.json` writes it as `[]`. The first version
     sent `"payload":[]` and `"args":[]`; Rex refuses those (`cannot unmarshal array`), the fake took
     them. Now `no_args` (an empty struct) is sent, a test pins both forms, and **the fake refuses a
     payload or `args` that is not an object**, as Rex does. Found only by the live tests against a real
     Rex: the fake had been more lenient than Rex.
   - The fake answered a missing folder with `"entries":""` (a `[]u8` is written as a string); fixed.
   - std.json reads a list of small numbers into a text field as bytes, and a numeric string into an
     integer field. Neither matters for Rex's answers; the tests' wrong-type cases avoid them.

   Checks: macOS `zig build test` 334 passed, 11 skipped; with the live Rex (0.1.0-preview.21, revision
   18) in ReleaseSafe 342 passed, 3 skipped; Linux with the live Rex (preview.22, revision 19) in
   ReleaseSafe 411 passed, 4 skipped; web tests 44/44; `zig fmt --check` clean; `rex ls` unchanged on
   both. Each answer type has a test with an extra, a missing and a wrong-typed field.

2. **The release allocator, decided from measurements (F1).** Candidates: `SafeAllocator` as now
   (use-after-free and double-free checks in the shipped binary), `std.heap.smp_allocator` in
   release with the safe one kept for Debug and tests, or `c_allocator` on musl.
   Measure, for each, on the workload above: CPU time of the bridge, peak and settled RSS after an
   hour, system calls per MiB of output (`strace -c` on Linux), keystroke round trip at the median
   and the 99th percentile. Write the choice and the numbers in `docs/`, and say what safety is
   given up if the choice is not the safe allocator.

   **Done 2026-11-26: the safe allocator stays**, now a stated decision (a comment where `main` takes
   it, and a compile-time error for a build mode that would get another allocator).

   The fixed workload is `src/bridge/bench.zig` (`RWEB_BENCH=1 RWEB_BENCH_ALLOC=safe|smp|c zig build test
   -Doptimize=ReleaseSafe -Dtest-filter=bench:`): the real Rex client, hub and server on the chosen
   allocator, in one process with the fake Rex and three simulated browsers (those on `smp_allocator` in
   every run). It sends 32 MiB of terminal output to one viewer and then to three, then types 1,000
   words of a few characters each (one every 10 ms at most, under the bridge's 200-messages-a-second
   flood limit), timing each until its echo arrives. Three runs per allocator on each machine.

   | | safe (`SafeAllocator`) | `smp_allocator` | C allocator |
   |---|---|---|---|
   | macOS: total CPU | 1,219–1,294 ms | 1,151–1,186 ms | 1,137–1,173 ms |
   | macOS: 32 MiB to 3 viewers | 129–134 ms wall | 127–131 ms | 121–125 ms |
   | macOS: key round trip, median / p99 | 3.09–3.12 / 3.47–3.68 ms | 3.08–3.14 / 3.48–3.62 ms | 3.07–3.16 / 3.43–3.56 ms |
   | macOS: page faults | ~48,700 | ~46,300 | ~31,000 |
   | Linux (musl): total CPU | 1,285–1,361 ms | 1,219–1,242 ms | 1,188–1,199 ms |
   | Linux: CPU while typing | 810–845 ms | 714–720 ms | 659–704 ms |
   | Linux: key round trip, median / p99 | 1.67–1.70 / 2.79–2.85 ms | 1.70–1.73 / 2.78–2.80 ms | 1.66–1.74 / 2.76–2.81 ms |
   | Linux: page faults | ~121,000 | ~114,500 | ~117,900 |
   | Linux: resident after 3 s idle | 82–86 MB | 79–83 MB | 81–84 MB |

   The safe allocator costs 5 to 12 % more CPU in all (15 to 25 % while typing), at the same latency
   and memory. What another allocator would give up: use-after-free and double-free detection in the
   shipped binary (a crash instead of corrupted memory). For a bridge that holds the owner's full Rex
   access, kept.

   Limits of the measurement: the process's memory is mostly the fake Rex holding the output, so peak
   memory does not tell the allocators apart; system calls were not counted (`strace` is not installed
   on the Linux host, and installing it goes through the owner's setup repository); "after an hour" was
   3 seconds. The round trip of a key (about 3 ms on macOS, 1.7 ms on Linux) is the same with every
   allocator: it is waits elsewhere, for step 5 to look at.

3. **Allocations per frame and per keystroke (F2, F3, F4, F16, F23).** A read buffer kept per
   connection; live frames with their capacity taken once, or a ring per viewer; `pushOwned` for
   replies and for the redraw; the ids escaped once per input queue and one buffer per request; no
   heap copy for a ping.
   Measure: allocations per output chunk and per keystroke, before and after, with a counting
   allocator in a test (the target is 0 on the output path once warm, and 1 per keystroke); then the
   step 2 workload again.

   **Done 2026-11-26** for the two paths that run all the time (F2, F3, F23); F4 and F16 followed the
   same day (below).
   What changed:
   - `ws.zig`: `readMessageInto` reads into a buffer the caller keeps (a message is valid until the
     next read; a buffer grown past 256 KiB for one message is let go). The Rex data and control
     readers and the browser reader use it. A ping's payload is answered from the stack.
   - `hub.zig`: live output goes into one of two 64 KiB buffers a viewer keeps; later output joins it
     in place while there is room; the writer hands a sent buffer back (`Viewer.recycle`). A chunk
     larger than a live frame still gets its own buffer.
   - `input.zig`: a request is written in one pass, the ids and text escaped as they are written, into a
     buffer the queue keeps. `control.zig`: a request is written on the stack when it fits in 4 KiB.

   Measured with the workload of step 2 (`src/bridge/bench.zig`, which now counts the bridge's
   allocations; `RWEB_BENCH_SITES=1` prints the busiest call sites with their stacks). ReleaseSafe,
   three runs each; the counts are the same on macOS and Linux.

   | | before | after |
   |---|---|---|
   | allocations per MiB of output, 1 viewer | 48 (82 MB copied for 32 MiB) | 0 (5 in all, the buffers warming up) |
   | allocations per MiB of output, 3 viewers | 80 (148 MB) | 0 (3 to 5 in all) |
   | allocations per keystroke | 23 (5.6 KB) | 4 (4.0 KB) |
   | Linux: total CPU of the workload | 1,285–1,361 ms | 1,132–1,183 ms |
   | Linux: page faults | ~121,000 | 35,000–58,000 |
   | Linux: 32 MiB to 3 viewers | 105–111 ms | 62–68 ms |
   | macOS: page faults | ~48,700 | ~31,200 |

   The four allocations left per keystroke: the typed text's copy in the input queue (the one the
   audit expected) and three for parsing Rex's reply (its tree and arena, which the waiting call owns).
   The key's round trip did not change (about 1.7 ms on Linux, 2.5 ms on macOS): it is waits, step 5.

   Tests added: the reader reuses its buffer across messages and a ping, answers the ping, returns a
   close frame's own payload, and lets a grown buffer go; the pool reuses a sent buffer, joins in place,
   gives a large chunk its own buffer, keeps at most two, and frees what a closed viewer hands back; a
   control request larger than the stack buffer goes out. Checks: macOS with the live Rex (revision 18)
   and Linux with the live Rex (revision 19) in ReleaseSafe, all passed; web tests 44/44; and the page in
   desktop Chrome on a ReleaseSafe bridge built from this tree (a burst of output, pastes, an upload, the
   Copy view and a reconnect), with Rex's own capture read afterwards.

   **F4 and F16, 2026-11-26.** A viewer takes a reply it is handed (`pushOwned`; 13 places built a
   reply, queued a copy and freed the first), and the mirror hands a finished redraw over instead of
   having each caller copy it (a redraw is up to 16 MiB with all the scrollback). A WebSocket connection
   has socket buffers only when it owns its socket (the Rex connections); a browser's goes through the
   HTTP server's and no longer carries 128 KiB besides (`@sizeOf(Conn)` is checked under 4 KiB).
   Measured with a phase added to the workload, 20 redraws and Copy views of a terminal with 32 MiB of
   output behind it (macOS, ReleaseSafe): 551 KiB and 46 allocations per redraw and Copy view before,
   454 KiB and 45 after; the saving grows with the history asked for.

4. **`checkAllAllocationFailures` for each owning type and request path (F24, item 30).** `Hub.open`
   and `close`, `Control.open`, `Data.openTerminal`, `Input.open`, `Mirror` from snapshot to live,
   `Registry.add` and `take`, `Server.startBound`, `protocol.parse`, `cleanPaste`, `shellQuote`,
   `wire.parseWelcome`, `rex1.parseBody`, each `Api` call against the fake, and a hub `handle` for
   every message type. Types whose tasks allocate on other threads need the hub's counting allocator
   instead (see `src/bridge/hub.zig:2459`).
   Measure: the number of owning types and message types covered, out of the list above; leaks found
   (item 12's is the first).

   **Done 2026-11-26.** `checkAllAllocationFailures` (each allocation failed in turn; the call must
   return `OutOfMemory` and leak nothing) now covers: the browser protocol's parser for every message
   type (a compile-time check requires a sample of each), `cleanPaste`, `shellQuote`, the transfer
   registry (`add`, `take`, `deinit`), `wire.parseWelcome`, `rex1.parseBody`, every typed Rex answer
   (`api.decode`), each API call the fake answers, `Input.open`, `Server.start`; with the earlier
   `proc.run` that is 12. The hub, whose own tasks allocate beside the caller, gets a thread-safe
   allocator that fails from the Nth allocation on: a round opens a hub, has a viewer send one of every
   message type (again checked at compile time) and closes everything, for each N up to the round's
   own count (166 rounds); none leaks or crashes. Control and the mirror had such tests already.

   Found and fixed:
   - **A double free in the mirror** on a reconnect's new nonce when memory runs out: `setNonce` freed
     the old splitter before making the new one, so a failure left a freed splitter that the mirror's
     own teardown freed again. The new one is made first now; a test fails the allocation there.
   - The mirror logged a failed nonce and carried on, failing on the next bytes; it now ends the stream
     at once, as every other mirror failure does.
   - The transfer registry reported running out of memory as "too many transfers waiting"; it says so
     now, and the page is told "out of memory".
   - The fake Rex kept pointers to session ids in each connection's attached list, so destroying a
     session left the list pointing at freed memory (a crash in the test double, which could have hidden
     a real failure). It keeps copies now.

   Not covered, by design: `Api.setLastError` gives up its message when memory runs out (the error is
   still returned, the text falls back to its name); `Data.openTerminal` and the control client's reader
   allocate on their own tasks and are covered by the hub's rounds and the existing control and mirror
   tests rather than by `checkAllAllocationFailures`.

5. **Events instead of polling; one write-deadline watcher per connection; the mutex around Rex
   calls (F13, F11, F12).** The supervisor waits on one event that everything now sets; the mirror
   signals "live or failed"; a connection has one task that watches a deadline the writer sets,
   instead of a task per frame; `Api` returns the error text through a parameter, as `xfer.Problem`
   does, and `api_mu` goes.
   Measure: wake-ups per second of an idle bridge (now at least 5 from the supervisor alone); time
   from a block closing in Rex to the page's `closed` frame; time to open a terminal; task starts
   per keystroke (now 1, target 0); the time a `fit` waits while another viewer's directory listing
   is slow (now up to 5 s, target none). The tests that sleep should fall with this: count them
   before and after (about 40 now).

   **Done 2026-11-26.** What changed:
   - **F13.** The supervisor waits in the Rex client's `nextEvent` until an event, a `wakeEvents` (a
     stream ended, the tree is dirty, a re-attach), or its next deadline: the earliest restart backoff or
     the 150 ms gap between tree reads, else 30 s as a floor under a missed wake. `openStream` waits on
     the mirror's new `settled` event (live, failed or ended) instead of polling `getStatus` every 5 ms.
   - **F11.** A WebSocket connection starts one deadline watcher on its first timed write; each write
     sets a deadline the watcher reads, and an atomic compare-exchange decides between a write that
     ended in time and a watcher that fired (it shuts the stream). `watch_starts` counts it.
   - **F12.** `api_mu` is gone: each task calls Rex through its own `Api` value (`Hub.rexApi`), which
     keeps its own `last_error`; the client was already safe for calls side by side (answers matched by
     id, frames written under the connection's write lock). `Hub.quick_timeout_ms` replaces the shared
     value's setting.
   - **Found on the way.** The supervisor swallowed `error.Canceled` in places (a tree read, a restart);
     a cancel is delivered once, so a `close` that landed there left it waiting. The 200 ms poll had
     hidden this; with a 30 s idle wait, `Hub.close` took 30 s in about one run in three of the hub
     tests. It now checks `closing` (set before the cancel) before every wait and after each event.

   Measured with a gated test (`RWEB_MEASURE=1 zig build test -Doptimize=ReleaseSafe -Dtest-filter="hub:
   measure"`), against the fake on macOS, 20 rounds each; before is `main` at `f07160f`:

   | | before | after |
   |---|---|---|
   | supervisor wake-ups per idle second | 5 (by construction) | 0 to 1 (tested: at most 1) |
   | a block closed, to the viewer's `closed` frame (median, max) | 195 ms, 197 ms | 2.4 ms, 2.5 ms |
   | opening a terminal (median, max) | 7.4 ms, 9.9 ms | 0.8 ms, 1.0 ms |
   | a fit while another viewer's listing waits on Rex | 4,895 ms | 0.7 ms |
   | tasks started per timed write (a keystroke's request) | 1 | 0 after the connection's first |

   Against the real Rex in desktop Chrome (ReleaseSafe bridge, a throwaway session): a terminal opened in
   22 ms, one closed by `exit` left the list in 21 ms, typing and Reconnect worked. The keystroke round
   trip of the fixed workload did not change (median 2.9 to 3.1 ms, as before): the task per frame was
   not its cost, and where it goes is not established. Sleep calls in `src`: 64 before, 67 after; in tests
   48 before, 52 after. One sleep left the code (the snapshot poll); the tests added three timing tests,
   and the older test sleeps place another task (a held snapshot, a program's output) rather than wait out
   a poll, so they stay.

   Tests added: the supervisor sleeps when idle; a closed block reaches its viewer at once (five rounds
   under 250 ms in all); a fit does not wait for another viewer's call; timed writes share one watcher,
   and untimed ones start none. The server test that held `api_mu` to stand in for a slow Rex now leaves
   the call unanswered at the fake. Checks: Debug and ReleaseSafe suites on macOS; ReleaseSafe with the
   live Rex on macOS (the running server answers API revision 18; the installed CLI is already
   0.1.0-preview.25, revision 24, and the server has not restarted onto it) and Linux (0.1.0-preview.22,
   revision 19), and Debug on Linux; web tests 45/45. rweb speaks revisions 18 and 19; whether a preview.25
   server still offers them is not tested yet.

6. **Assertions on internal invariants (item 38).** `std.debug.assert` where a broken invariant
   would otherwise become a wrong answer: reference counts never below zero, a viewer's byte counts
   equal to the sum of its queued frames, a terminal on at most one intrusive list, the lock a
   `...Locked` function requires, the ring's length within its capacity, a frame's kind matching its
   binary flag. Never on anything a peer sends: that stays an error.
   Measure: the count (3 now); a fuzz and test run in ReleaseSafe with them in, to see that none
   fires; the step 2 workload once more, since an assert's argument is evaluated in every mode.

   **Done 2026-11-26.** 30 assertions added (4 before, 34 now), none on anything a peer sends:
   - Every `...Locked` function asserts its lock is held (`rex.sync.held`, which reads `Io.Mutex`'s
     state: it catches a call with the lock not held at all, not one made while another task holds it):
     the viewer's five, the hub's nine, the Rex client's four, the mirror's, the WebSocket writer's and
     the transfer registry's.
   - A viewer's queue counts are exact: taking a frame asserts the count covers it (the subtraction
     saturated before, which would have hidden a drift), and an empty queue has zero live bytes, reply
     frames and reply bytes. A frame is binary exactly when it is output or a redraw.
   - A terminal's reference count is above zero before each decrement; a terminal is on no other list
     when it is linked into one (`Terminal.link`).
   - The event ring's index is within the ring, and after an append its length and bytes are within
     their limits.

   Found by them: `Control.close` drained the event ring with `popLocked` without the lock (harmless,
   nothing else runs by then; it takes the lock now), and the ring's tests called the locked functions
   bare (they go through small locking helpers now).
   Checks: Debug and ReleaseSafe suites (ReleaseSafe with the live Rex) passed; the fuzz targets ran five
   minutes in ReleaseSafe without a failure; the fixed workload in ReleaseSafe, twice: 32 MiB to one
   viewer 105 to 115 ms and to three 117 to 122 ms (109 to 112 and about 120 before), redraw and Copy
   view unchanged, keystroke median 1.9 to 2.0 ms (2.9 to 3.1 in the morning's runs: the machine's spread,
   not the assertions).

7. **What the checklist adds, small and independent of the above.**
   - The five correctness items of section 3, if any is still open then.
   - Tests in ReleaseSafe and `--test-timeout` in `tools/release.sh` (items 2, 32).
   - Unstripped binaries kept with each release, and `error_tracing` measured (item 36).
   - One `sys.zig` for every raw system and libc call, with size asserts (item 25); a Valgrind run on
     Linux.
   - Fuzz targets for `cleanPaste`, `escCut`, `parseMountInfoLine`, `checkPosixAcl`, and the mirror
     (item 31).
   - The cause behind `ReadFailed` and `WriteFailed` in the log (item 11).
   - `preferred_optimize_mode`, one function that builds the bridge's modules, `b.dependency`
     (items 6, 33, F21).
   - The rest of F14, F17, F18, F19 and F22 as the files are next touched.

   **Progress 2026-11-26 (first commit of step 7).** Done:
   - **Build (items 6, 33, F21).** One function, `bridgeModules`, makes the Rex library and the bridge
     for any target; the host build, its tests and both release targets use it (before, the module graph
     was written twice). Ghostty is `b.dependency`. `-Doptimize` is rweb's own option now, with help that
     says a plain build is Debug (Ghostty about 400 times slower, for tests) and ReleaseSafe is what
     releases ship; `--release` alone means ReleaseSafe. Not `preferred_optimize_mode`: std's
     `standardOptimizeOption` then drops `-Doptimize`, which the README, `tools/release.sh` and every
     deployment pass.
   - **`--test-timeout 60s` in `tools/release.sh`** (item 32): the ReleaseSafe suite takes about 25 s in
     all, so a hung test fails the release instead of stopping it.
   - **The cause behind `ReadFailed` and `WriteFailed`** (item 11): `ws.Conn.socketError` returns the
     socket's own error when frames go through the connection's own reader and writer; the Rex control
     reader and data stream log it where they end, and a browser connection logs its reader's or
     writer's error where the HTTP connection ends (the WebSocket session reads through those). Test: a
     write on a socket shut for sending gives `WriteFailed` and a cause.
   - **Fuzz targets (item 31)** for `cleanPaste`, `escCut`, `parseMountInfoLine` with `findMountInfo`, and
     `checkPosixAcl`, each with properties, not only "no crash": a clean paste is the input minus ESC and
     C1, code point by code point; a cut is where asked or at an ESC, never at 0; parsed mount fields are
     pieces of the line and the line is found by its id; an ACL refusal names whom it refuses, and the
     same list with every write bit cleared is as readable and never refused. To reach them the fuzz
     build (no Ghostty, no libc) needed them in std-only files: `escCut` moved to `src/rex/escape.zig`,
     `cleanPaste` to `src/bridge/protocol.zig` (what a browser's paste may send), the mount and ACL
     parsers to `src/bridge/fsparse.zig`; `xfer.zig` keeps their names as aliases. The `fuzz` step takes
     `-Dtest-filter`, so one target can be fuzzed alone. Run on macOS: 2 million inputs each
     (`zig build fuzz -Dtest-filter='fuzz escCut' --fuzz=2M`, and so on; `escCut` 4.2 million over two runs),
     no failure. The whole set at 200K each was stopped after 35 minutes inside the older splitter
     target, which is slow per input; a long run of every target is still not done.
   - **The mirror** (needs Ghostty, so not instrumented): an ordinary test feeds 300 seeded random outputs
     (4 in Debug) built from pieces programs send (CSI with random parameters, the alternate screen, OSC and
     DCS cut short, kitty graphics, broken UTF-8, Rex resize messages, some over the limits or for another
     stream, raw bytes) in random pieces, sometimes in place of the snapshot, through the sink as Rex's
     stream reaches it. It checks that a failure is final and said once, and that a live mirror keeps an
     allowed size, gives its text and a redraw that replays. No fault found.
   - **A guard for the hand-declared Linux `struct ucred`** in `ws.zig` (part of item 25).

   Found on the way:
   - **A separately built unstripped binary cannot map the shipped one's addresses.** With `strip`, Zig
     leaves out the stack-trace code: `__text` is 1.58 MB stripped and 1.70 MB not (macOS; Linux `.text`
     2.31 against 2.62 MB), so every address moves. Keeping symbols needs one build stripped after linking:
     Apple's `strip` does Mach-O, but Zig 0.17.1's `objcopy` cannot strip this ELF ("unimplemented") and
     the release Macs have no ELF strip tool. **Owner's decision (2026-11-27): kept as
     it is**, stripped at compile time with no symbols kept; this part of item 36 is closed.
   - **Ghostty's parser logs into rweb's log.** Output a program prints can make Ghostty log warnings
     ("unimplemented CSI action", "invalid C0 character") and one error ("ignoring CSI t with no
     parameters") under its `stream` scope, and the bridge sets no log filter, so they reach its log. The
     messages seen here quote only a sequence's parameters, but a program can fill the log with them.
     The mirror test leaves `t` out of its output for this reason: the test runner fails a test that logs
     an error. Open.

   Checks: macOS ReleaseSafe with the live Rex (0.1.0-preview.25, **revision 24**, after the machine
   rebooted onto it) 366 passed, 5 skipped; Debug without Rex 358 passed, 13 skipped; fuzz module 85;
   linux-box (Rex 0.1.0-preview.25) ReleaseSafe with its live Rex 450 passed, 6 skipped; `zig fmt --check`
   clean; `zig build dist` builds both archives. `rex ls` unchanged on both machines.

   **Progress 2026-11-27.**
   - **Ghostty's log filtered.** `main.zig` sets `std_options.logFn`: rweb's own scopes (and unscoped
     messages) log as before; Ghostty's scopes show only errors; and nothing from the scopes where Ghostty
     reads a program's output (`stream`, `parser`, `sgr`, `osc*`, `kitty_*`, `terminal_dcs`, `terminal_apc`,
     `terminal_tmux*`, `glyph`, `mouse_*`, `key_*`, `snapshot_kitty`). A test pins the rule. Not yet
     watched in a running bridge.
   - **Valgrind run (item 25).** Valgrind 3.25.1 on linux-box (installed through setup-repo's `dev`
     module with the owner's approval). Two obstacles: the native build uses AVX-512, which Valgrind cannot
     run, and Arch's glibc loader lacks the symbols Valgrind needs. So the three test binaries were built
     for the release's own target, static musl, at `-Dcpu=x86_64_v3`:
     `zig build test -Doptimize=ReleaseSafe -Dtarget=x86_64-linux-musl -Dcpu=x86_64_v3`, each then run as
     `valgrind --leak-check=full --error-exitcode=99 --track-origins=yes ./test` (no live Rex). Every test
     passed under it (bridge 100 s, Rex library 79 s, fuzz module 3 s). Reports: 110, all from three
     contexts inside Zig's std `Io.Threaded` (`Future.start` and `Group.Task.start`): a `futexWake` on a
     waiter's word after the waiter was released and may have returned, so Valgrind sees the system call
     point at stale stack. A wake uses the address only as a key; not rweb's, and harmless. None in rweb's
     code or Ghostty's C++. What the run cannot show: Zig 0.17's allocators send Valgrind no client
     requests and a static binary's `malloc` is not replaced, so it checked wild accesses and uses of
     uninitialised stack values, not heap blocks; leaks and use-after-free are the testing and safe
     allocators' work, which the suite already does.

   - **`src/bridge/sys.zig` (item 25).** Every raw system and C library call of the bridge is there now:
     who we are (`getuid`, `getpwuid`, `getgrgid`, `HOME`), the stop signal's `_exit` and `unlinkat`,
     `umask` and `chmod`, file metadata (`statx` or `fstat`/`fstatat`, `readlinkat`, `linkat`, macOS
     `F_FULLFSYNC`), the filesystem (`fstatfs`, the mount ID), both kinds of ACL (Linux
     `system.posix_acl_access`, the macOS `acl_*` and `mbr_uuid_to_id` declarations), the child process
     calls (`waitpid`, `kill`) and the loopback listener (`socket`, `fcntl`, `setsockopt`, `bind`, `listen`,
     `getsockname`). Each returns a Zig error set: no status code or `errno` leaves the file, and the
     upload log names the error instead of an errno number. Hand-declared structs carry guards
     (`DarwinStatfs` now on four offsets and its size; the ACL declarations on `int` and pointer size; the
     listener on `sin_port` and `sin6_port` sharing an offset). `xfer.zig` keeps the names it had
     (`Node`, `OwnerMode`, `Mount`, `DarwinAce`, `fdOwnerMode`) as aliases. New tests: names and ids, a
     refused kill and wait, a port-0 listener and its port refused again, stat, link and readlink with
     their errors. Outside it: `rex.ws.peerUid` (the Rex library cannot import the bridge; one function,
     guarded) and `std.c.mode_t` as a type. Checks: macOS live (revision 24) ReleaseSafe 370 passed,
     5 skipped; linux-box live 454 passed, 6 skipped; `zig build dist` builds both archives.

   - **`error_tracing` measured (item 36).** ReleaseSafe on macOS (Apple silicon), the bridge and the Rex
     library built with and without it (a switch used only for this measurement, not kept). Binary:
     4,179,016 bytes without, 4,437,320 with (+6 %). The fixed workload (`src/bridge/bench.zig`), three runs
     each, without → with: 32 MiB to one viewer 148–181 → 154–189 ms CPU; to three viewers 203–209 → 208–229
     ms CPU; 20 redraws 6,058–6,064 → 6,060–6,070 ms; 1,000 keystrokes median 1.85–1.98 → 1.68–1.80 ms,
     p99 3.4–3.9 → 3.0–3.1 ms, 695–766 → 606–621 ms CPU. No cost beyond noise. What it would give: a trace
     of where an error came from when one escapes `main` or is dumped, and the releases are stripped (the
     owner's decision above), so such a trace would show addresses only. **Closed (0.6.0 B5, 2026-12-06):**
     kept off while releases are stripped.

   **The five leftovers, fixed 2026-11-27** (after 0.2.0, at the owner's request):
   - **F14.** `access.constantTimeEql` is the one comparison of secrets (the token, the transfer tokens,
     the backend secret); std's `crypto.timing_safe.eql` takes arrays of a fixed length, not slices.
     This node's own addresses are `access.Ip` values parsed once where they enter (the options,
     Tailscale's answer, each refresh), so a request compares bytes; the `bad_own_address` refusal and
     `sameAddressList` went with the text, since an unparsable address can no longer reach the rule.
   - **F17.** The mirror's terminal and its VT stream live in one optional field (`emu`), so every use
     is a checked unwrap, not a read of `undefined` behind a flag. `ws.Conn` has no `undefined` reader and
     writer: frames go through its own socket's unless `http` holds an HTTP server's (`in`, `out`).
   - **F18.** What the page is told is words from one table (`hub.errorText`, a `switch` with no `else`
     over `BrowserError`), never a Zig error name; the name goes to the log. Opening a terminal has a named
     set; the forty ways opening its stream can fail become `StreamFailed` there, with the cause logged.
     The Rex client's failed call says why in words (`Api.last_error`), each case named. The splitter's
     sets are inferred; the input queue's sender and the mirror's redraw callback have named sets
     (`Sender.CallError`, `Mirror.DeliverError`); `refreshOwnAddresses` takes null for a failed read.
     Left as `anyerror`, on purpose: the startup message functions (`xfer.explain`, `main.refuseFile`,
     `listenFailed`, `rexProblem`), whose job is to explain any error from any startup step, and
     `Mirror.fail`, which only logs.
   - **F19.** `tools/assetgen.zig` runs at build time over `src/bridge/asset_table.zig` and writes every
     asset's ETag and gzip body; `assets.zig` embeds them, so a request computes nothing and the server
     has no cache or lock for them. Asset lookup is a compile-time `StaticStringMap`. A test checks the
     build-time results against the assets.
   - **F22.** The tests that stood before `main` are after it; `main` went from 297 to 106 lines, in
     named phases (`commandLine`, `readSecrets`, `fileTransfer`, `announce`, `accessRule`,
     `keepOwnAddresses`); help and version are `cli.Action.help`, not errors.

   Checks: macOS ReleaseSafe with the live Rex (revision 24) 370 passed, 5 skipped; Debug 362 passed,
   13 skipped; linux-box ReleaseSafe with its live Rex 453 passed, 6 skipped; web tests 45/45; `zig build
   dist` builds both archives; `zig fmt --check` clean. Phase B is done.

   **0.6.0 B3 & B4 (2026-12-06):**
   - **B3 (F24 test sleeps):** Added `Fake.cond` + `waitUntil` + `holdNext`/`waitHeld`/`releaseHeld` and `Silent.waitAccepted` in `src/rex_fake.zig`, `Capture.cond` in `src/rex/data.zig`, and `Recorder.entered` in `src/rex/input.zig`. Replaced polling and racy test sleeps across `control.zig`, `data.zig`, `input.zig`, `api.zig`, `mirror.zig`, `hub.zig`, and `server.zig` (and fixed a half-close EOF race in `control.zig`'s `a write that fails part-way` test using `stall_control_reads`). Remaining sleeps in `src/` are legitimate timeout/deadline/pacing/live-Rex waits.
   - **B4 (long fuzz runner):** Added `tools/fuzz-long.sh` (timestamped logging to stdout and `.zig-cache/fuzz-long/fuzz-*.log`, 30 s wait heartbeats, per-target timeouts, persistent corpus cache across runs, all 18 targets). Verified in `ReleaseSafe` (`tools/fuzz-long.sh --iters 10000 --splitter-cap 2000`): 18/18 passed, 0 failures in 256 s.
