#!/bin/sh
# Rebuilds rweb's vendored browser files (src/bridge/web/vendor/) from their npm packages and says,
# file by file, whether the result is byte-identical to what is vendored (SHA256SUMS there).
#
# Each package in tools/vendor/packages.lock is downloaded from registry.npmjs.org by exact version and
# its tarball checked against the lock's sha512 integrity; a package the lock has no integrity for yet
# is used anyway and its integrity printed, to be reviewed and recorded. Tarballs are unpacked; no
# package script is ever run. Then:
#   xterm.js, xterm.css, addon-fit.js, LICENSE-xterm.txt: taken from the xterm packages;
#   wterm.js: bundled from tools/vendor/entry.mjs by the pinned esbuild (its own binary for this
#     platform, from npm), as the vendored bundle was made;
#   wterm.css, ghostty-vt.wasm, LICENSE-wterm.txt: taken from the wterm packages (ghostty-vt.wasm is
#     the wterm project's own build around Ghostty's terminal, prebuilt in @wterm/ghostty).
# Prints only file names, package paths, hashes and integrities; never file contents.
# Usage: tools/vendor/rebuild.sh            (from anywhere in the repository; needs curl, tar, openssl)
# Exit: 0 when every vendored file was rebuilt identical, 1 otherwise.
set -eu
top=$(cd "$(dirname "$0")/../.." && pwd)
vendor=$top/src/bridge/web/vendor
lock=$top/tools/vendor/packages.lock
work=$(mktemp -d "${TMPDIR:-/tmp}/rweb-vendor.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/node_modules" "$work/out" "$work/tgz"

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
integrity() { printf 'sha512-%s' "$(openssl dgst -sha512 -binary "$1" | openssl base64 -A)"; }

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) esbuild_pkg=@esbuild/darwin-arm64 ;;
  Linux-x86_64) esbuild_pkg=@esbuild/linux-x64 ;;
  Linux-aarch64|Linux-arm64) esbuild_pkg=@esbuild/linux-arm64 ;;   # Linux on Apple silicon (a sandbox or container there)
  *) echo "rebuild.sh: no esbuild package is pinned for $(uname -s) $(uname -m); add its @esbuild package to the lock" >&2; exit 2 ;;
esac

bad=0
unpinned=0
while read -r name version want; do
  case "$name" in ''|'#'*) continue ;; esac
  case "$name" in @esbuild/*) [ "$name" = "$esbuild_pkg" ] || continue ;; esac
  base=${name##*/}
  url="https://registry.npmjs.org/$name/-/$base-$version.tgz"
  tgz="$work/tgz/$base-$version.tgz"
  curl -fsSL --proto '=https' --connect-timeout 10 --max-time 60 --max-filesize 52428800 -o "$tgz" "$url" || { echo "rebuild.sh: cannot download $url" >&2; exit 1; }
  got=$(integrity "$tgz")
  # What the registry publishes for this version (npm's own check): the tarball must match it.
  published=$(curl -fsSL --proto '=https' --connect-timeout 10 --max-time 60 --max-filesize 10485760 "https://registry.npmjs.org/$name/$version" |
    python3 -c 'import json, sys; print(json.load(sys.stdin).get("dist", {}).get("integrity", ""))')
  if [ "$published" != "$got" ]; then
    echo "MISMATCH  $name $version: the tarball's integrity is $got, the registry publishes ${published:-none}" >&2
    exit 1
  fi
  if [ "$want" = "-" ]; then
    echo "integrity $name $version $got   (matches the registry; not in the lock yet: review, record it, and re-run)" >&2
    unpinned=1
    continue
  elif [ "$want" != "$got" ]; then
    echo "MISMATCH  $name $version: the tarball's integrity is $got, the lock says $want" >&2
    exit 1
  else
    echo "verified  $name $version (the lock and the registry)"
  fi
  # Validate tarball entries before unpacking: reject links, devices, absolute paths, and `..`.
  python3 -c '
import posixpath, sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as tf:
    for m in tf.getmembers():
        if not (m.isfile() or m.isdir()):
            sys.exit(f"rebuild.sh: refusing non-regular tar member {m.name!r} (type {m.type!r})")
        p = m.name
        if p.startswith("/") or p.startswith("\\") or ".." in posixpath.normpath(p).split("/") or ".." in p.split("/") or "\x00" in p:
            sys.exit(f"rebuild.sh: refusing unsafe tar path {p!r}")
' "$tgz"
  mkdir -p "$work/node_modules/$name"
  tar -xzf "$tgz" -C "$work/node_modules/$name" --strip-components=1
done < "$lock"

if [ "$unpinned" != 0 ]; then
  echo "rebuild.sh: refusing to unpack or run unpinned packages; record the printed sha512 integrity in packages.lock first" >&2
  exit 1
fi

nm=$work/node_modules
# The files taken as they are.
cp "$nm/@xterm/xterm/lib/xterm.js" "$work/out/xterm.js"
cp "$nm/@xterm/xterm/css/xterm.css" "$work/out/xterm.css"
cp "$nm/@xterm/addon-fit/lib/addon-fit.js" "$work/out/addon-fit.js"
cp "$nm/@xterm/xterm/LICENSE" "$work/out/LICENSE-xterm.txt"

# The bundle, as recorded in docs/phase3-result.md ("The other terminal: wterm").
cp "$top/tools/vendor/entry.mjs" "$work/entry.mjs"
(cd "$work" && "$nm/$esbuild_pkg/bin/esbuild" entry.mjs --bundle --format=iife --minify --legal-comments=none \
  --define:import.meta.url='"https://rweb.invalid/vendor/"' --log-level=warning --outfile=out/wterm.js)

cp "$nm/@wterm/dom/src/terminal.css" "$work/out/wterm.css"
cp "$nm/@wterm/ghostty/wasm/ghostty-vt.wasm" "$work/out/ghostty-vt.wasm"
cp "$nm/@wterm/core/LICENSE" "$work/out/LICENSE-wterm.txt"

# The verdict, file by file.
while read -r want f; do
  if [ ! -f "$work/out/$f" ]; then echo "MISSING   $f"; bad=1; continue; fi
  got=$(sha256 "$work/out/$f")
  if [ "$got" = "$want" ]; then echo "same      $f"; else echo "DIFFERENT $f: rebuilt $got, vendored $want"; bad=1; fi
done < "$vendor/SHA256SUMS"
exit $bad
