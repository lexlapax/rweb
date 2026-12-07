# rweb documents

## Using rweb

- [User guide](user-guide.md): install (an archive with its signature checked, Homebrew, the AUR, or winget); reach
  it through Tailscale or an SSH tunnel; run it at boot or login on Linux, macOS and Windows; several machines;
  using the page; file transfer; knowing when to upgrade, upgrading, stopping or removing it;
  troubleshooting with `rweb doctor`; every option.
- [Changelog](../CHANGELOG.md): what changed in each version.
- [Security policy](../SECURITY.md): private vulnerability reporting, supported versions, threat model and release verification.
- [Licence](../LICENSE): MIT.
- [Third-party notices](../THIRD-PARTY-NOTICES.md): the software rweb contains or serves, with licences.
- [Contributing](../CONTRIBUTING.md): a one-person project; forks are welcome, pull requests are not taken.
- [Logo](../assets/logo/README.md): the logo's files, colours, sizes and spacing, and how its images are built.

## How it works

- [Architecture](architecture.md): components, diagrams, request checks, data and input paths, the
  browser protocol, source layout, pinned dependencies.
- [File transfer](file-transfer.md): design, limits and threat model of the optional file transfer.
- [Vendored browser code](vendored-browser-code.md): where each vendored file comes from and how
  `tools/vendor/rebuild.sh` rebuilds them byte for byte.
- [Packaging](../packaging/README.md): the Homebrew tap, AUR package, and Windows winget manifests, and how each release
  updates them.
- [Native Windows](windows.md): native Windows architecture, named-pipe transport, NTFS security checks, `.zip` packaging, and live Tailscale Serve verification (shipped in 0.4.0).
- [Split layout](split-layout.md): 0.5.0's plan and record: the three views, drawing a Rex window's splits in the browser, splitting and moving borders, and how each step was checked.
- [Plan for 0.6.0](plan-0.6.0.md): 0.6.0's analysis, steps and verification (file transfer edge cases, Zig audit leftovers, moving and floating panes, optional focus following).
- [Upstream check](upstream-check.md): what changed upstream of rweb's pins (Rex, Ghostty, Zig, the
  vendored packages), what to do about each, and the results after each release.

## How it was reviewed

Before the first release: a security review of the design, then six rounds on the release candidate;
a seventh before 0.3.0; a dedicated Windows security review plus round eight before 0.4.0; and focused
reviews for the 0.5.0 split-layout surface and 0.6.0 pane/transfer changes. Each round checks findings
against the code, adds tests for every fix, and verifies candidates live on macOS, Linux, Windows, and
simulators/phones.

- [Security review](security-review-2026-11-23.md) and [security hardening](security-hardening-2026-11-23.md)
  (before Phase 4): the threat model, every finding and its fix and test.
- [Round 1](release-review-2026-11-25.md): release readiness and a security scan.
- [Round 2](security-review-2026-11-25-round2.md): a rescan and the first internal adversarial review,
  fixed by mechanism.
- [Round 3](security-review-2026-11-25-round3.md): readiness, rescan and internal review.
- [Round 4](security-review-2026-11-25-round4.md): readiness, rescan, internal review, and the live test
  on macOS and Linux from Android and iOS browsers and a phone.
- [Round 5](security-review-2026-11-26-round5.md): readiness, rescan and an internal review by variant
  (endpoints, lookups, documented procedures); the command line redesigned around `rweb tailscale` and
  `rweb ssh`; a second pass over that new code and a Zig idiom audit.
- [Round 6](security-review-2026-11-26-round6.md): readiness and rescan of the round-5 fixes and the
  upload and `tailscale` changes made after them; fixed by one question, what can change while something
  waits.
- [Round 7](security-review-2026-11-27-round7.md): the security scan and readiness review of everything
  since round 6 (0.2.0, `rweb doctor`, the update check, signing and packages) and an internal review; the
  Origin compared on scheme and port, redirects refused.
- [Windows security review](security-review-2026-12-02-windows.md): dedicated review of native Windows
  named-pipe peer checks, NTFS ACL/reparse verification, exclusive loopback binding, and Job Object
  process execution.
- [Round 8](security-review-2026-12-03-round8.md): consolidated pre-0.4.0 security audit covering paste
  control/BiDi stripping, terminal reply guards, OSC 8 link confirmation, alert toast/rate-limit
  hardening, Linux OverlayFS refusal, Windows named-pipe kernel owner SID + `NtSetInformationFile` +
  `rweb ssh` fixes, split token/cookie rate limiting, and build/release script hardening.
- [Split layout review](security-review-2026-12-05-split.md): the 0.5.0 surface: the new browser messages,
  pane sockets, the tree frame's windows and the raised connection caps.
- [0.6.0 review](security-review-2026-12-06-060.md): the 0.6.0 surface: moving/swapping panes, tab
  reordering, floating layer operations, opt-in focus following, and the upload-disconnect rule change.
- [Zig idiom audit](zig-idiom-audit-2026-11-26.md): the code against Zig's own practice, a 38-item
  checklist, and Phase B, done in 0.2.0 and after.

## Why it is built this way

- [Plan](PLAN.md): goal, decisions, constraints and phases.
- [Design research](design-research.md): Rex's snapshot format, libghostty-vt, browser terminals,
  Tailscale Serve identity.
- [Rex web research](rex-web-research.md): Rex's protocol, streams and API revisions.

## Test and phase records

What was built in each phase, how it was tested, and what was found: [Phase 0](phase0-result.md) (the
proof that a browser can show a live Rex terminal), [Phase 1](phase1-result.md) (Rex client library),
[Phase 2](phase2-result.md) (the bridge), [Phase 3](phase3-result.md) (the page),
[Phase 4](phase4-result.md) (security review and first deployment), [Phase 5](phase5-result.md) (release
builds). Feedback from daily use: [feedback.md](feedback.md).
