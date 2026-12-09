#!/usr/bin/env bash
# One job: control run (+100d, knowledge package) then the full +45d run.
# usage: scripts/clock-forward-run.sh <outdir>
set -u
export PATH="$PATH:/usr/local/go/bin"
here="$(cd "$(dirname "$0")" && pwd)"
d="${1:?outdir}"
mkdir -p "$d/control" || exit 2
"$here/clock-forward-test.sh" 100 "$d/control" ./internal/knowledge/... > /dev/null 2>&1
"$here/clock-forward-test.sh" 45 "$d" ./... > /dev/null 2>&1
echo done > "$d/DONE"
