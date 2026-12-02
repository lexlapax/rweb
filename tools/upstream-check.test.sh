#!/bin/sh
# Checks the Rex half of tools/upstream-check.sh on made-up protocol documents and a made-up lock:
# a document already looked at passes at, above and below the revision rweb asks for; a new one is
# reported; a missing one is unreadable. No Rex server and no network. Runs in a second.
# Usage: sh tools/upstream-check.test.sh   (inside the repository)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail=0
max=$(sed -n 's/^pub const api_max_supported: u32 = \([0-9]*\);/\1/p' "$here/../src/rex/control.zig")
sum() { { shasum -a 256 2>/dev/null || sha256sum; } < "$1" | cut -c1-64; }
doc() { printf '# Rex\nThis page is the server'"'"'s version. It describes API revision %s.\n%s\n' "$2" "$3" > "$t/$1"; }

doc older.txt $((max - 1)) "older"
doc pinned.txt "$max" "pinned"
doc newer.txt $((max + 7)) "newer, looked at"
doc unseen.txt $((max + 8)) "newer, not looked at"
doc changed.txt "$max" "same revision, changed text"
doc garbled.txt "x" "no revision"
{
  echo "# test lock"
  echo "rex-llms 0.0.1 $((max - 1)) $(sum "$t/older.txt")"
  echo "rex-llms 0.0.2 $max $(sum "$t/pinned.txt")"
  echo "rex-llms 0.0.3 $((max + 7)) $(sum "$t/newer.txt")"
} > "$t/lock"

# name, file, exit status wanted, a pattern the output must have
expect() {
  set +e
  RWEB_UPSTREAM_LOCK="$t/lock" REX_LLMS_FILE="$t/$2" sh "$here/upstream-check.sh" rex > "$t/out" 2>&1
  got=$?
  set -e
  if [ "$got" = "$3" ] && grep -Eq "$4" "$t/out"; then echo "ok: $1"
  else echo "FAIL: $1 (exit $got, wanted $3)"; cat "$t/out"; fail=1; fi
}
expect "a document looked at, at rweb's revision" pinned.txt 0 'rex-llms.txt +0\.0\.2 +0\.0\.2 +same'
expect "a document looked at, newer revision" newer.txt 0 "rex-api-revision +$max +$((max + 7)) +same \(newer, looked at"
expect "a document looked at, older revision" older.txt 0 'same \(older; rweb speaks it too\)'
expect "a new document, newer revision" unseen.txt 1 "rex-api-revision +$max +$((max + 8)) +NEWER"
expect "a new document is CHANGED against the newest looked at" unseen.txt 1 'rex-llms.txt +0\.0\.3 +sha256:[0-9a-f]{12} +CHANGED'
expect "changed text at the same revision" changed.txt 1 'rex-llms.txt .* CHANGED'
expect "no revision in the document" garbled.txt 2 'rex-api-revision .* unreadable'
expect "no document" missing.txt 2 'rex-llms.txt .* - +unreadable'
# The repository's own lock: every line has a version, a revision and a 64-digit hash.
if awk '$1 == "rex-llms" { n++; if (NF != 4 || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9a-f]{64}$/) bad = 1 } END { exit (bad || !n) }' "$here/upstream.lock"
then echo "ok: tools/upstream.lock is well formed"; else echo "FAIL: tools/upstream.lock has a malformed rex-llms line"; fail=1; fi
exit $fail
