#!/bin/sh
# Screen-escape checks for NSE logging. Exits non-zero when a reverted fix
# lets a raw ESC through, drops bytes after a NUL, or breaks stdnse's tests.
set -eu
LC_ALL=C
export LC_ALL

cd "$(dirname "$0")/.."

if [ ! -x ./nmap ]; then
  echo "nse_log_escape_test: ./nmap is not built" >&2
  exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

has_raw_esc() {
  esc=$(printf '\033')
  # Keep only ESC bytes. Any leftover means a raw 0x1b was written.
  [ -n "$(tr -d -c "$esc" < "$1")" ]
}

require_marker() {
  file=$1
  label=$2
  marker=$3
  if has_raw_esc "$file"; then
    echo "nse_log_escape_test: raw ESC in $label" >&2
    exit 1
  fi
  if ! grep -F "$marker" "$file" >/dev/null; then
    echo "nse_log_escape_test: missing escaped marker in $label" >&2
    cat "$file" >&2
    exit 1
  fi
}

# A bare unittest.tests=stdnse string is not iterated by ipairs. The braces
# make it a one-element list so the stdnse suite cannot be skipped silently.
./nmap -d --datadir . --script=unittest \
  --script-args 'unittest.run,unittest.tests={stdnse}' \
  --release-mem -oN "$TMP/unittest.nmap" \
  >"$TMP/unittest.out" 2>"$TMP/unittest.err" || {
  echo "nse_log_escape_test: stdnse unittest exited non-zero" >&2
  cat "$TMP/unittest.err" >&2
  exit 1
}
if ! grep -F "Testing stdnse" "$TMP/unittest.out" >/dev/null; then
  echo "nse_log_escape_test: stdnse tests did not run" >&2
  cat "$TMP/unittest.out" >&2
  exit 1
fi
if ! grep -F "All tests passed" "$TMP/unittest.nmap" >/dev/null; then
  echo "nse_log_escape_test: stdnse unit tests failed" >&2
  cat "$TMP/unittest.nmap" >&2
  exit 1
fi

./nmap -n -Pn -v --datadir . --script tests/nse-log-escape.nse \
  >"$TMP/run.out" 2>"$TMP/run.err" || {
  echo "nse_log_escape_test: log script exited non-zero" >&2
  cat "$TMP/run.err" >&2
  exit 1
}

# This is the direct nmap.log_write line. verbose() inserts a prefix before
# the marker, so a Lua-only escape of verbose() does not satisfy it.
DIRECT='NSE: NSELOGESCAPE lab \x1B[2J marker\x00tail'
require_marker "$TMP/run.out" stdout "$DIRECT"
require_marker "$TMP/run.err" stderr "$DIRECT"

VERBOSE='PORT response: 500 NSELOGESCAPE lab \x1B[2J marker\x00tail'
if ! grep -F "$VERBOSE" "$TMP/run.out" >/dev/null; then
  echo "nse_log_escape_test: verbose line was not escaped" >&2
  cat "$TMP/run.out" >&2
  exit 1
fi

./nmap --datadir . --script-help tests/nse-log-escape.nse \
  >"$TMP/help.out" 2>"$TMP/help.err" || {
  echo "nse_log_escape_test: script-help exited non-zero" >&2
  cat "$TMP/help.err" >&2
  exit 1
}
require_marker "$TMP/help.out" "script-help" 'NSELOGESCAPEHELP \x1B[2J'

echo "nse_log_escape_test: ok"
