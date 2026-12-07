# Packages

Made from each signed release, never built separately: they install the release archives, checked by the
SHA-256 in the release's signed `SHA256SUMS`.

| Channel | Template | Published to |
|---|---|---|
| Homebrew (macOS ARM64, Linux x86-64) | `homebrew/rweb.rb.in` | the tap repository `lexlapax/homebrew-rweb`, `Formula/rweb.rb` |
| AUR (Arch Linux) | `aur/PKGBUILD.in`, `aur/rweb.service` | the AUR package `rweb-bin` (`ssh://aur@aur.archlinux.org/rweb-bin.git`) |
| winget (Windows x86-64) | `winget/lexlapax.rweb*.yaml.in` | `microsoft/winget-pkgs`, `manifests/l/lexlapax/rweb/<version>/` (`lexlapax.rweb`) |

At a release, after `tools/release.sh` and the GitHub Release:

1. `tools/packaging.sh VERSION` checks the signature on `zig-out/release/VERSION/SHA256SUMS` and writes
   `zig-out/release/VERSION/packaging/homebrew/rweb.rb`, `.../aur/PKGBUILD` with `.../aur/rweb.service`
   (the package's systemd user unit, a source of its own as AUR packages keep them, so it does not depend
   on what the archive carries), and `.../winget/lexlapax.rweb{,.locale.en-US,.installer}.yaml` (portable
   zip manifests referencing `rweb-VERSION-windows-x86_64.zip`). Lines starting `#: ` describe a template
   and are left out. The script stops on any failed step and checks what it wrote (the formula's class,
   the version, every SHA-256) before it says it made them.
2. Homebrew: copy `rweb.rb` to the tap's `Formula/rweb.rb`, then `brew style` and `brew audit --strict` on
   it from the tap, and commit and push the tap. The formula installs the binary, the README, the
   changelog, `SECURITY.md`, the third-party notices and the docs (under `docs/`, where the README links
   them), and a `brew services` entry that runs `rweb tailscale`.
3. AUR: on an Arch machine, in a clone of the `rweb-bin` AUR repository, copy `PKGBUILD` and `rweb.service`, run `makepkg -f`
   (builds without installing) and `makepkg --printsrcinfo > .SRCINFO`, then commit and push.
4. winget: on Windows, validate the generated folder with `winget validate --manifest <dir>`, then submit a
   PR to `microsoft/winget-pkgs` adding `manifests/l/lexlapax/rweb/<version>/lexlapax.rweb*.yaml` (the
   GitHub Release `.zip` URL must already be live so automated validation can fetch and hash it). Once
   merged, `winget install lexlapax.rweb` installs `rweb.exe` as a portable command alias (`rweb`).

**0.6.0, 2026-12-07:** from the signed release (`v0.6.0` at `8faabc8`; `SHA256SUMS` signed with the
release key and verified against `tools/release-signers`). Homebrew passes `brew readall --os=all --arch=all`,
`brew style`, `brew audit --strict`, and `brew fetch` (in temporary tap `lexlapax/rweb-check`), pushed as
`942178d`. `rweb-bin` 0.6.0 builds on Arch (`makepkg -f`, both checksums pass, binary reports `rweb 0.6.0`
at `8faabc8`, `vt-1.0.2`, Rex API 18-31), pushed as `7bbffbb`. winget manifests generated, not submitted:
the 0.4.0 pull request (`#496491`) is still open.

**0.5.0, 2026-12-05:** from the signed release (`v0.5.0` at `915b82b`; `SHA256SUMS` signed with the
release key and verified, also after downloading the release back). Homebrew 7.0.19 would not tap the
earlier formula: `brew tap` loads a formula for every OS and architecture and refused one with no URL for
Intel Macs and ARM Linux. The template now has the macOS archive as the top-level URL, Linux x86-64
overriding it, and `depends_on arch:` per OS. It passes `brew readall --os=all --arch=all`, `brew style`,
`brew audit --strict` and `brew fetch` (temporary tap `lexlapax/rweb-check`), pushed as `bade351`; tapping
the tap from GitHub works again. `rweb-bin` 0.5.0 builds on Arch (`makepkg -f`, both checksums pass,
binary reports `rweb 0.5.0`, `vt-1.0.2`, Rex API 18-31), pushed as `5da049c`. winget not submitted: the
0.4.0 pull request (`#496491`) is still open.

**0.4.1, 2026-12-05:** from the signed release (`v0.4.1` at `9dddd58`; `SHA256SUMS` signed with the
release key and verified, also after downloading the release back). Homebrew passes `brew style`, `brew
audit --strict` and `brew fetch` (temporary tap `lexlapax/rweb-check`), pushed as `a095186`. `rweb-bin`
0.4.1 builds on Arch (`makepkg -f`, both checksums pass, binary reports `rweb 0.4.1` and `vt-1.0.2`),
pushed as `079c303` (the AUR key from 1Password, offered alone with `IdentitiesOnly`). winget not submitted: the 0.4.0 pull request (`#496491`) is still open.

**0.4.0, 2026-12-03:** from the signed release (`v0.4.0` at `c4f7520`; `SHA256SUMS` signed with the
release key and verified). Homebrew passes `brew style`, `brew audit --strict`, and `brew fetch` for 0.4.0
(in temporary tap `lexlapax/rweb-check`), pushed as `1288852`. `rweb-bin` 0.4.0 builds cleanly on Arch
(`makepkg -f`, both checksums pass, binary reports `rweb 0.4.0` and `vt-1.0.2`), commit `296e821`.
Windows `winget` manifests (`lexlapax.rweb` 0.4.0, schema 1.9.0) passed `winget validate` on Windows 11
and were submitted to `microsoft/winget-pkgs` (PR `#496491`).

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
