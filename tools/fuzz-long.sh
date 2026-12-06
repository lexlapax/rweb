#!/usr/bin/env bash
# Long ReleaseSafe fuzz sweep across every parser target in src/fuzz.zig (0.6.0 B4).
# Each target runs alone in a persistent cache so the corpus grows across runs.
#
# Usage:
#   tools/fuzz-long.sh [--iters N] [--cache-dir DIR] [--log-file PATH] [--filter SUBSTR]
#
# Default --iters 200000 per target (~1 hour across all 18 targets, with the slower
# splitter target capped to 50000 unless --iters is lower).

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ITERS=200000
SPLITTER_CAP=50000
CACHE_DIR="$ROOT/.zig-cache/fuzz-long"
LOG_FILE=""
FILTER=""
TARGET_TIMEOUT_SEC=600

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iters) ITERS="$2"; shift 2 ;;
    --splitter-cap) SPLITTER_CAP="$2"; shift 2 ;;
    --cache-dir) CACHE_DIR="$2"; shift 2 ;;
    --log-file) LOG_FILE="$2"; shift 2 ;;
    --filter) FILTER="$2"; shift 2 ;;
    --timeout) TARGET_TIMEOUT_SEC="$2"; shift 2 ;;
    *) echo "usage: $0 [--iters N] [--splitter-cap N] [--cache-dir DIR] [--log-file PATH] [--filter SUBSTR] [--timeout SEC]" >&2; exit 2 ;;
  esac
done

mkdir -p "$CACHE_DIR"
if [[ -z "$LOG_FILE" ]]; then
  LOG_FILE="$CACHE_DIR/fuzz-$(date +%Y%m%d-%H%M%S).log"
fi

log() {
  local line
  line="$(date -u '+%Y-%m-%dT%H:%M:%SZ') $*"
  printf '%s\n' "$line" | tee -a "$LOG_FILE"
}

log "fuzz-long log: $LOG_FILE (iters=$ITERS splitter_cap=$SPLITTER_CAP cache=$CACHE_DIR)"

TARGETS=(
  "fuzz parseHeader"
  "fuzz parseHandshake"
  "fuzz parseWelcome"
  "fuzz parseBody"
  "fuzz: the streaming splitter"
  "fuzz snapshotEnd"
  "fuzz ws readMessage"
  "fuzz browser protocol"
  "fuzz session view"
  "fuzz access decision"
  "fuzz originMatches"
  "fuzz cleanPaste"
  "fuzz escCut"
  "fuzz parseMountInfoLine"
  "fuzz checkPosixAcl"
  "fuzz alert.parse"
  "fuzz event.classify"
  "fuzz peek text"
)

cd "$ROOT"
PASSED=0
FAILED=0
TOTAL_START=$(date +%s)

for name in "${TARGETS[@]}"; do
  if [[ -n "$FILTER" && "$name" != *"$FILTER"* ]]; then
    continue
  fi
  n="$ITERS"
  if [[ "$name" == *"streaming splitter"* && "$n" -gt "$SPLITTER_CAP" ]]; then
    n="$SPLITTER_CAP"
  fi
  t0=$(date +%s)
  log "START target='$name' iters=$n"
  # Run with a wall-clock timeout and periodic wait heartbeats every 30 s.
  set +e
  zig build fuzz -Doptimize=ReleaseSafe --cache-dir "$CACHE_DIR" -Dtest-filter="$name" --fuzz="$n" >>"$LOG_FILE" 2>&1 &
  pid=$!
  waited=0
  timed_out=0
  while kill -0 "$pid" 2>/dev/null; do
    sleep 1
    waited=$((waited + 1))
    if (( waited % 30 == 0 )); then
      log "WAIT target='$name' elapsed=${waited}s"
    fi
    if (( waited >= TARGET_TIMEOUT_SEC )); then
      log "TIMEOUT target='$name' after ${waited}s; killing pid=$pid"
      kill -TERM "$pid" 2>/dev/null || true
      sleep 2
      kill -KILL "$pid" 2>/dev/null || true
      timed_out=1
      break
    fi
  done
  wait "$pid"
  rc=$?
  set -e
  dur=$(( $(date +%s) - t0 ))
  if [[ "$timed_out" -eq 0 && "$rc" -eq 0 ]]; then
    PASSED=$((PASSED + 1))
    log "END target='$name' exit=0 duration=${dur}s"
  else
    FAILED=$((FAILED + 1))
    log "END target='$name' exit=$rc timed_out=$timed_out duration=${dur}s"
  fi
done

TOTAL_DUR=$(( $(date +%s) - TOTAL_START ))
if [[ "$FAILED" -eq 0 ]]; then
  log "DONE passed=$PASSED failed=0 duration=${TOTAL_DUR}s"
  exit 0
else
  log "FAILED passed=$PASSED failed=$FAILED duration=${TOTAL_DUR}s"
  exit 1
fi
