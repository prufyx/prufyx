#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# bash selftest.sh: proves the checker (judge.sh and check.awk) on canned outputs. No program, helm or network needed.
# Each case must come out as written below; exit 0 only when all do.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
bad=0
try() { # case-id expect-id want-status want-text
  local out rc
  out="$(bash "$HERE/judge.sh" "$1" "$HERE/selftest/cases/$1" "$HERE/selftest/expect" "$2")"; rc=$?
  if [ "$rc" = "$3" ] && case "$out" in *"$4"*) true ;; *) false ;; esac; then
    echo "ok   $1: $out"
  else
    echo "FAIL $1: wanted status $3 with \"$4\", got status $rc: $out"; bad=$((bad + 1))
  fi
}
try right base 0 "right GREEN"
try missing base 1 "RED MISSING:   do: put it back now"
try order base 1 "RED MISSING: Findings:"
try partial base 1 "RED MISSING: Verdict: UNKNOWN. 1 of 2 NOT checked."
try exit base 1 "RED exit 10, shown 11"
try forbidden forbid 1 "RED PRESENT, the page says it is not: FORBIDDEN"
try wrap wrap 0 "wrap GREEN"
try wrapbad wrap 1 "RED MISSING: - do: first part of a long line, second part of it third part ..."
try allmissing base 1 "MISSING:   do: put it back now"
try allmissing base 1 "RED MISSING: - BLOCKED: thing, field x ... y"
try noresult base 1 "RED could not run"
echo "selftest: $bad failed"
[ "$bad" -eq 0 ]
