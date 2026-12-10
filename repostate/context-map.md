# Agent context map

Last updated 2026-12-10. The upstream intake is on main. The latest release is 0.6.0.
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

**2026-12-10.** The unreleased upstream intake on `main` takes libghostty-vt 1.1.0 and records Rex
revision 37. Live Debug and ReleaseSafe suites passed on macOS and Linux, both negotiating 31.
[Upstream results](../docs/upstream-check.md) cover the build change, protocol decisions and checks.
Hold the next release for further work and the owner's go-ahead.

**Last release.** `v0.6.0` at `8faabc8` has signed checksums, Homebrew and AUR packages, and generated
winget manifests. Deployment of 0.6.0 and verification through Serve were left to the setup repository.
The winget 0.4.0 submission awaits review in `microsoft/winget-pkgs` (#496491) before 0.5.0.

**Still open.** GitHub support ticket #5106249 concerns removal of pre-rewrite commits. The owner
receives the replies. The [history rewrite record](../docs/history-rewrite-2026-12-05.md) maps old tags
to new commits and explains the commit IDs embedded in previously released binaries.
