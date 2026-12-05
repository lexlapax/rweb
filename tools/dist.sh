#!/bin/sh
# Packs the release archives that `zig build dist` staged, deterministically: the same binaries
# always give the same archives (sorted member list, owner 0, fixed modes and timestamps, no
# extended attributes, gzip without name or time). Works with BSD tar (macOS) and GNU tar (Linux).
# Usage (from build.zig, in the repository root): sh tools/dist.sh VERSION DIST_DIR
# DIST_DIR/stage/<target>/rweb is what this build installed; every target folder there is packed. The
# stage is removed once packed, so a target left from an earlier build cannot be packed again later.
set -eu
version=$1
dist=$2
stage=$dist/stage
stamp=202601010000.00 # 2026-01-01 00:00 UTC, for every file in every archive
files="CHANGELOG.md LICENSE README.md SECURITY.md THIRD-PARTY-NOTICES.md assets assets/logo assets/logo/lockup-light.svg assets/logo/lockup.svg assets/screenshots assets/screenshots/desktop-light.png assets/screenshots/desktop.png assets/screenshots/menu.png assets/screenshots/phone-list.png assets/screenshots/phone-switcher.png assets/screenshots/phone.png assets/screenshots/tablet.png contrib contrib/launchd contrib/launchd/local.rweb.plist contrib/systemd contrib/systemd/rweb.service docs docs/architecture.md docs/user-guide.md rweb"

if tar --version 2>/dev/null | grep -q bsdtar; then
  tarc() { COPYFILE_DISABLE=1 tar -c -n --format ustar --uid 0 --gid 0 --uname root --gname root --no-xattrs --no-mac-metadata -f - "$@"; }
else
  tarc() { tar -c --no-recursion --format=ustar --owner=0 --group=0 --numeric-owner -f - "$@"; }
fi

rm -rf "$dist/work"
rm -f "$dist"/rweb-*.tar.gz "$dist"/rweb-*.zip "$dist/SHA256SUMS"
ls -d "$stage"/*/ >/dev/null 2>&1 || { echo "dist.sh: nothing staged in $stage" >&2; exit 1; }
for dir in "$stage"/*/; do
  target=$(basename "$dir")
  name=rweb-$version-$target
  work=$dist/work/$name
  mkdir -p "$work"
  is_win=0
  if [ -f "$dir/rweb.exe" ]; then
    is_win=1
    bin_name=rweb.exe
  else
    bin_name=rweb
  fi
  cp "$dir/$bin_name" "$work/$bin_name"
  cp CHANGELOG.md LICENSE README.md SECURITY.md THIRD-PARTY-NOTICES.md "$work/"
  mkdir -p "$work/docs" "$work/assets/logo" "$work/assets/screenshots" "$work/contrib/launchd" "$work/contrib/systemd"
  cp docs/architecture.md docs/user-guide.md "$work/docs/"
  cp assets/logo/lockup.svg assets/logo/lockup-light.svg "$work/assets/logo/"   # the README's heading
  cp assets/screenshots/desktop.png assets/screenshots/desktop-light.png assets/screenshots/menu.png assets/screenshots/phone.png assets/screenshots/phone-list.png assets/screenshots/phone-switcher.png assets/screenshots/tablet.png "$work/assets/screenshots/"   # the README's and the guide's pictures
  cp contrib/launchd/local.rweb.plist "$work/contrib/launchd/"   # the services of the user guide
  cp contrib/systemd/rweb.service "$work/contrib/systemd/"
  chmod 0755 "$work" "$work/docs" "$work/assets" "$work/assets/logo" "$work/assets/screenshots" "$work/contrib" "$work/contrib/launchd" "$work/contrib/systemd" "$work/$bin_name"
  chmod 0644 "$work/CHANGELOG.md" "$work/LICENSE" "$work/README.md" "$work/SECURITY.md" "$work/THIRD-PARTY-NOTICES.md" "$work/docs/architecture.md" "$work/docs/user-guide.md" "$work/assets/logo/lockup.svg" "$work/assets/logo/lockup-light.svg" "$work/assets/screenshots/desktop.png" "$work/assets/screenshots/desktop-light.png" "$work/assets/screenshots/menu.png" "$work/assets/screenshots/phone.png" "$work/assets/screenshots/phone-list.png" "$work/assets/screenshots/phone-switcher.png" "$work/assets/screenshots/tablet.png" "$work/contrib/launchd/local.rweb.plist" "$work/contrib/systemd/rweb.service"
  find "$work" -exec env TZ=UTC touch -t "$stamp" {} +
  if [ "$is_win" = 1 ]; then
    python3 - "$dist/work" "$dist/$name.zip" "$name" <<'PY'
import os, sys, zipfile
root, out_zip, top = sys.argv[1], sys.argv[2], sys.argv[3]
stamp = (2026, 1, 1, 0, 0, 0)
entries = []
for cur, dirs, files in os.walk(os.path.join(root, top)):
    dirs.sort()
    files.sort()
    rel_dir = os.path.relpath(cur, root).replace(os.sep, '/')
    for fn in files:
        entries.append((os.path.join(cur, fn), f"{rel_dir}/{fn}"))
entries.sort(key=lambda x: x[1])
with zipfile.ZipFile(out_zip, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for src, arc in entries:
        zi = zipfile.ZipInfo(arc, date_time=stamp)
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.create_system = 3
        mode = 0o755 if arc.endswith('.exe') else 0o644
        zi.external_attr = (0o100000 | mode) << 16
        with open(src, 'rb') as f:
            zf.writestr(zi, f.read())
PY
  else
    members=$name
    for f in $files; do members="$members $name/$f"; done
    # shellcheck disable=SC2086 # the member list is meant to split
    # Two steps, not a pipeline: a pipeline's status is gzip's, so a failed tar would still make an archive.
    (cd "$dist/work" && tarc $members) > "$dist/$name.tar"
    gzip -n -9 < "$dist/$name.tar" > "$dist/$name.tar.gz"
    rm "$dist/$name.tar"
  fi
done
rm -rf "$dist/work" "$stage"
cd "$dist"
archives=$(LC_ALL=C ls rweb-*.tar.gz rweb-*.zip 2>/dev/null || true)
[ -n "$archives" ] || { echo "dist.sh: no archives produced" >&2; exit 1; }
# shellcheck disable=SC2086
if command -v sha256sum >/dev/null 2>&1; then sha256sum $archives > SHA256SUMS; else shasum -a 256 $archives > SHA256SUMS; fi
cat SHA256SUMS
