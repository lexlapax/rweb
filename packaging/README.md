# Packages

Made from each signed release, never built separately: they install the release archives, checked by the
SHA-256 in the release's signed `SHA256SUMS`.

| Channel | Template | Published to |
|---|---|---|
| Homebrew (macOS ARM64, Linux x86-64) | `homebrew/rweb.rb.in` | the tap repository `lexlapax/homebrew-rweb`, `Formula/rweb.rb` |
| AUR (Arch Linux) | `aur/PKGBUILD.in`, `aur/rweb.service` | the AUR package `rweb-bin` (`ssh://aur@aur.archlinux.org/rweb-bin.git`) |

Windows x86-64 ships directly as a signed `.zip` archive (`rweb-<version>-windows-x86_64.zip`) on GitHub Releases rather than through Homebrew or the AUR.

At a release, after `tools/release.sh` and the GitHub Release:

1. `tools/packaging.sh VERSION` checks the signature on `zig-out/release/VERSION/SHA256SUMS` and writes
   `zig-out/release/VERSION/packaging/homebrew/rweb.rb` and `.../aur/PKGBUILD` with `.../aur/rweb.service`
   (the package's systemd user unit, a source of its own as AUR packages keep them, so it does not depend
   on what the archive carries). Lines starting `#: ` describe a template and are left out. The script
   stops on any failed step and checks what it wrote (the formula's class, the version, every SHA-256)
   before it says it made them.
2. Homebrew: copy `rweb.rb` to the tap's `Formula/rweb.rb`, then `brew style` and `brew audit --strict` on
   it from the tap, and commit and push the tap. The formula installs the binary, the README, the
   changelog, the third-party notices and the docs (under `docs/`, where the README links them), and a
   `brew services` entry that runs `rweb tailscale`.
3. AUR: on an Arch machine, in a clone of the `rweb-bin` AUR repository, copy `PKGBUILD` and `rweb.service`, run `makepkg -f`
   (builds without installing) and `makepkg --printsrcinfo > .SRCINFO`, then commit and push.

Checked 2026-11-27 with a trial archive and the 0.2.0 release: `brew style` and `brew audit --strict` pass
(in a temporary tap, trusted and removed again), `brew fetch` downloads the macOS archive and its SHA-256
matches; `makepkg` builds `rweb-bin` on Arch with the binary, the systemd user unit (pointing at
`/usr/bin/rweb`), the docs and the licences. Users of the tap must `brew trust lexlapax/rweb`: Homebrew
loads a third-party tap's formulae only once trusted.

**0.3.1, 2026-11-27:** from the signed release (`v0.3.1` at `4fbe928`; `SHA256SUMS` signed with
the release key and verified). The formula passes
`brew style` and `brew audit --strict` and fetches 0.3.1 (checked in a temporary tap named
`lexlapax/rweb-check`, since `lexlapax/rweb` itself is in use on laptop-mac); tap `3b2cca3`. `rweb-bin`
0.3.1 builds on Arch (both sources pass; the binary reports 0.3.1 and `vt-1.0.2`); AUR `6fc0bf8`.

**0.3.0, 2026-11-27:** made by `tools/packaging.sh 0.3.0` from the signed release (signature checked).
The tap's formula passes `brew style` and `brew audit --strict` and fetches the 0.3.0 archive with its
SHA-256 (tapped from the committed local repository, then removed); pushed as `19a54b4`. `rweb-bin` 0.3.0
builds with `makepkg` on Arch from the release download (both sources pass; the binary reports 0.3.0 at
`38f4a3f`); pushed with its `.SRCINFO` as `bc0eca2`. A local tap is cloned from its last commit, so commit
a formula before checking it that way.

Prepared 2026-11-27 for the published 0.2.0 (filled by hand from its `SHA256SUMS`, which predates signing):
the tap's `Formula/rweb.rb` passes `brew style` and `brew audit --strict` and fetches the archive (tapped from
the local repository, then removed); `rweb-bin` 0.2.0 builds with `makepkg` on Arch from the release
download (both sources pass their checksums; the binary reports 0.2.0) and has its `.SRCINFO`. **Published
2026-11-27:** the tap `lexlapax/homebrew-rweb` (tapped from GitHub and audited) and the AUR package `rweb-bin`
(pushed as the owner's AUR account), both at 0.2.0.
