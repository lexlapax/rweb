---
name: upstream-intake
description: Take in what changed upstream of rweb - a new Rex on any of the owner's machines, a new libghostty-vt, Zig or npm package - check whether rweb must change, run the live tests against it, and record it additively. Use for "Rex has updates", "a machine got a new Rex", "check upstream", "anything changed upstream?", and after every release (AGENTS.md makes it the step before new features).
---

# Upstream intake

rweb pins what it is built from and what it talks to. This skill runs
[docs/upstream-check.md](../../../docs/upstream-check.md): find what changed, decide what rweb does with
each change, prove it on a real Rex, and record it. It is additive: machines update Rex at different
times, so each new Rex version is taken in once, when the first machine has it, and the later machines
only add a line saying they run a document already looked at.

**Reads:** `AGENTS.md`, `repostate/context-map.md`, `docs/upstream-check.md`, `tools/upstream.lock`,
`src/rex/control.zig` (`api_max_supported`, the revision notes on `Options`), and the Rex server's own
`llms.txt`, which is the source of truth for the protocol.
**Produces:** a `tools/upstream.lock` line for each new Rex document, a dated entry under "Results" in
`docs/upstream-check.md`, code and tests only when a change needs them, the context map, and one commit.
**Approver:** the owner, for anything that changes how rweb behaves (raising `api_max_supported`, taking
a new Ghostty or Zig) and for any push. Recording a document looked at needs no approval.

## Rules that stay in force

- Work in a worktree (AGENTS.md "Worktrees"); the main checkout is what every host deploys.
- Live tests use only `rweb-test-` sessions and close them. Never touch the owner's own sessions, never
  restart a Rex server, never change Rex's listeners or config, never use `--allow-anonymous`.
- This repository is public: no host names, tailnet names or private paths in what you commit. Say
  "the Linux machines", "the Macs", or the generic names in AGENTS.md.
- The Rex half reads only the owner's machines (no network). The network half reads the internet:
  run it in the sandbox's job profile, as docs/upstream-check.md says, never from a session that has
  read private stores.
- `llms.txt` is Rex's document: keep copies in the session's scratch space, never in Git.

## Steps

1. **Start.** `python3 repostate/repostate.py status`; `send START` in the main checkout; create the
   worktree (`wt/upstream-<topic>`); `send START` and `send BEGIN_WORK` there.

2. **Which Rex runs where.** For this machine and every other one rweb runs on (`rex hosts` lists the
   reachable ones), note `rex version` (version, commit, API revision). `rex -S HOST version` reports
   the local client, not the remote: use `ssh HOST rex version` instead. An updated binary is not the
   running server until it restarts; the document the server serves (step 3) is what counts.

3. **The Rex half on every machine.**
   - Here: `tools/upstream-check.sh rex`.
   - Elsewhere: fetch the running server's document into scratch space and check the copy:
     ```sh
     # Linux: $XDG_RUNTIME_DIR/rex/server.sock; macOS: ~/Library/Application Support/rex/server.sock
     ssh HOST 'curl -fsS --unix-socket "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/rex/server.sock" http://localhost/llms.txt' > "$SCRATCH/llms-HOST.txt"
     REX_LLMS_FILE="$SCRATCH/llms-HOST.txt" tools/upstream-check.sh rex
     ```
   - `same` on both lines everywhere: nothing to take in. Go to step 8 and record only the check.
   - `CHANGED` (and perhaps `NEWER`): a document not looked at yet. Machines with the same SHA-256 run
     the same document; take it in once (steps 4 to 7).

4. **Diff the document.** Diff the new `llms.txt` against the newest one recorded. Fetch the old one
   from a machine still running that version; if none is left, read the new document's sections for
   every call rweb makes instead. The calls rweb makes:
   ```sh
   grep -rnoE '"(com\.superlogical\.[a-z_.]+|server\.[a-z_.]+|session\.[a-z_.]+|block\.[a-z_.]+|client\.[a-z_.]+)"' src | awk -F: '{print $NF}' | sort | uniq -c
   ```
   plus the data streams (`rex.data.terminal.v1`, `rex.data.bytes.v1`) and the events the hub follows.

5. **Triage every change** into one of:
   - **Breaks rweb at the revision it negotiates.** rweb asks for `api_min_supported` to
     `api_max_supported`, and the server answers the highest it shares, so new revisions above that
     do not reach rweb. A break here means a call, event, stream or field rweb uses changed its meaning
     at an old revision, or the server dropped an old revision. Fix it, with a fake-server test and a
     live test.
   - **A new capability rweb could use.** Take it only with the owner's yes: raise
     `api_max_supported`, add fake and live tests, update the `Options` notes. Otherwise record why not.
   - **Not used by rweb.** Say so in one line.
   Also ask whether the change touches rweb's security model (AGENTS.md: the bridge has the user's full
   Rex access). The browser protocol has no pass-through to Rex calls; check that still holds.

6. **Live tests against the new Rex**, on a machine that runs it: a clean clone of a pushed commit in
   a private `mktemp -d` folder (`chmod 0700`, never a shared `/tmp` path where other accounts could
   reach `zig-pkg/`), or a `git bundle` of the worktree when it is not pushed, then
   ```sh
   export REX_SOCKET=<that machine's server.sock>
   zig build test --test-timeout 60s
   zig build test -Doptimize=ReleaseSafe --test-timeout 60s
   rex session list | grep rweb-test- || echo none   # nothing left behind
   ```
   and remove the clone. The live control test prints the negotiated revision. Also look at the
   deployed rweb's log on that machine since the Rex restart (it should say "serving" again). Record
   the pass and skip counts. A fake-server pass does not prove a real Rex.

7. **Record the document.** Append to `tools/upstream.lock`, oldest first:
   `rex-llms VERSION REVISION SHA256`, with a comment line saying when and where it was checked. Keep
   older lines while any machine may run them. If `api_max_supported` stayed, add the new revisions to
   the `Options` note in `src/rex/control.zig`. Run `sh tools/upstream-check.test.sh`, and the check
   again on every machine: all `same`.

8. **Record the results** in `docs/upstream-check.md` under "Results":
   - A new document: a dated entry with the version, revision, which machines run it, the triage
     table, what was taken or why not, and the live-test commands and counts.
   - A machine catching up to a document already recorded: add one sentence to that entry ("the Macs
     moved to preview.N on DATE; the same document; check `same`"). No lock change, no new entry.
   - After a release, the network half's results as well (the sandbox's job profile; its result comes
     back as a proposal).

9. **Commit.** Update `repostate/context-map.md` (current state, checks run, next). Run
   `zig fmt --check src build.zig tools`, `sh tools/upstream-check.test.sh`,
   `python3 repostate/repostate.py verify`, and `send CHECK`. Read the staged diff for host names,
   captured terminal output and agent attribution. Commit as `upstream: <what>`; `send COMMIT`. Then
   finish the worktree (rebase on main, `merge --ff-only`, remove the worktree, delete the branch). Ask
   before pushing.

10. **Report** to the owner: which machines run which Rex, what changed, what rweb does about each change
    (nothing, recorded, or a change made), the live-test result, and the one decision you need from
    them if there is one. Do not hand them commands to run.

## When the work is a release's close-out

AGENTS.md requires this after every release, before new features. Then also drive the repostate
sub-workflow: `python3 repostate/repostate.py --workflow upstream-check send REX_CHECKED`, then
`NETWORK_CHECKED` once the sandbox's result is in, then `TRIAGE_RECORDED`, and put the results in the
commit that closes out the release. A Rex update between releases needs only the Rex half.
