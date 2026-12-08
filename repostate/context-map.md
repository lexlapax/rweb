# Agent context map

Last updated: 2026-12-08 (re-vendored repostate 1.9.4; 0.6.0 released, packaged for Homebrew/AUR, and post-release upstream check recorded; ready to deploy through `setup-repo`).
Read first; load linked context lazily. Keep this file short: the handoff and where things are. Durable
evidence goes in `docs/`; Git history holds what happened. This repository is public: nothing about the
owner's machines, tailnet, accounts or private repositories goes here (AGENTS.md). Operational detail
(machines, deployment, signing and package-upload credentials) is kept in the owner's private
`setup-repo`, not here.

## Where things are

| What | Where |
|---|---|
| Plan, phases, owner's decisions, open items | [docs/PLAN.md](../docs/PLAN.md) ("Open items") |
| The 0.6.0 plan | [docs/plan-0.6.0.md](../docs/plan-0.6.0.md) |
| 0.5.0 split layout and three views: design, steps, results | [docs/split-layout.md](../docs/split-layout.md) |
| How the bridge is built | [docs/architecture.md](../docs/architecture.md) |
| Users' install, setup and troubleshooting | [docs/user-guide.md](../docs/user-guide.md) |
| Security reviews (latest: the 0.6.0 surface) | `docs/security-review-*.md` ([2026-12-06-060](../docs/security-review-2026-12-06-060.md)) |
| Upstream checks after each release | [docs/upstream-check.md](../docs/upstream-check.md), the `upstream-intake` skill |
| Release and packaging | `tools/release.sh`, `tools/packaging.sh`, [packaging/README.md](../packaging/README.md) |
| Zig practice | [docs/zig-idiom-audit-2026-11-26.md](../docs/zig-idiom-audit-2026-11-26.md) |
| The owner's notes from daily use | [docs/feedback.md](../docs/feedback.md) |
| History rewrite of 2026-12-05 (old and new commit IDs) | [docs/history-rewrite-2026-12-05.md](../docs/history-rewrite-2026-12-05.md) |
| Workflow state | `python3 repostate/repostate.py status` (workflows `release`, `upstream-check`) |

## Handoff

Rewritten before every commit (AGENTS.md); read it first. State at 2026-12-08 (workflow tooling: re-vendored public-safe `repostate/repostate.py` 1.8.0 -> 1.9.4; no Zig or JS code changed; `zig fmt --check`, `repostate verify`, and `private-terms-check` passed).

**Released: 0.6.0** (tag `v0.6.0` at `8faabc8`): GitHub Release with signed `SHA256SUMS` / `SHA256SUMS.sig`
(macOS ARM64, Linux x86-64, Windows x86-64), Homebrew tap (`942178d`) and AUR `rweb-bin` (`7bbffbb`) at
0.6.0, winget manifests generated. The post-release upstream check is recorded in
[docs/upstream-check.md](../docs/upstream-check.md) (nothing to take in). **Next:** deploy `0.6.0` across
machines through `setup-repo` and verify through Serve.

**History rewritten** (owner's decision, 2026-12-05): private details were removed from every commit, the
seven tags re-pointed, `main` and the tags force-pushed. Commit IDs before that date no longer exist;
[docs/history-rewrite-2026-12-05.md](../docs/history-rewrite-2026-12-05.md) maps the tags. Release
binaries and archives were not rebuilt: they still report the old commit IDs. Commits are now also
checked against the owner's private-term list, kept outside the repository (`tools/private-terms-check.sh`,
run by `.githooks/pre-commit` and `.githooks/commit-msg`).

**Waiting on others:** winget: the 0.4.0 package awaits review in `microsoft/winget-pkgs` (#496491);
0.5.0 follows once it is accepted (`tools/packaging.sh` already makes its manifests).

**Waiting on GitHub support:** ticket #5106249 (opened 2026-12-06) asks GitHub to purge the commits from
before the rewrite. Check: `gh api repos/lexlapax/rweb/commits/915b82b` still answers while they are served
(it did on 2026-12-06); the ticket's replies come by email to the owner.

**In flight:** none. All 0.6.0 work ([docs/plan-0.6.0.md](../docs/plan-0.6.0.md)) is merged and released.
