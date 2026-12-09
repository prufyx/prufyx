#!/usr/bin/env bash
# Run the public Go unit suite with the wall clock moved forward.
#
# usage: scripts/clock-forward-test.sh <days> [outdir] [go test package patterns...]
#
# How: no libfaketime is needed (Go binaries read the clock through the vDSO,
# so LD_PRELOAD would not work anyway). The script writes a patched copy of
# $GOROOT/src/time/time.go into a scratch dir, where time.Now() adds <days>
# to the wall-clock seconds (the monotonic reading is untouched), and passes it
# to `go test -overlay`. Nothing in GOROOT or the repo is edited, no root.
# Every package linking the standard time package sees the shifted clock,
# including code that calls time.Now() directly.
#
# Output: <outdir>/clock-plus<days>d.log (full go test output) and
# <outdir>/clock-plus<days>d.line (one summary line). Exit 0 only if all pass.
set -u
days="${1:-}"
case "$days" in
  ''|*[!0-9]*) echo "usage: $0 <days> [outdir] [packages...]" >&2; exit 2 ;;
esac
outdir="${2:-$HOME/work/lead-crd-ap08}"
[ "$#" -ge 2 ] && shift 2 || shift 1
pkgs=("$@")
[ "${#pkgs[@]}" -eq 0 ] && pkgs=(./...)

root="$(cd "$(dirname "$0")/.." && pwd)"
mod="$root/cli"
[ -f "$mod/go.mod" ] || { echo "no go.mod in $mod" >&2; exit 2; }
goroot="$(go env GOROOT)" || exit 2
src="$goroot/src/time/time.go"
[ -f "$src" ] || { echo "missing $src" >&2; exit 2; }

mkdir -p "$outdir" || exit 2
tmp="$(mktemp -d)" || exit 2
trap 'rm -rf "$tmp"' EXIT
secs=$((days * 86400))
# Fail closed: the anchor line must match exactly once.
n="$(grep -c '^	sec, nsec, mono := runtimeNow()$' "$src")"
[ "$n" = 1 ] || { echo "time.go anchor not found exactly once ($n)" >&2; exit 2; }
sed "s|^	sec, nsec, mono := runtimeNow()\$|	sec, nsec, mono := runtimeNow(); sec += $secs|" "$src" > "$tmp/time.go"
grep -q "sec += $secs" "$tmp/time.go" || { echo "patch failed" >&2; exit 2; }
printf '{"Replace":{"%s":"%s"}}\n' "$src" "$tmp/time.go" > "$tmp/overlay.json"

log="$outdir/clock-plus${days}d.log"
line="$outdir/clock-plus${days}d.line"
cd "$mod" || exit 2
go test -overlay "$tmp/overlay.json" -count=1 -timeout 40m "${pkgs[@]}" > "$log" 2>&1
rc=$?

okp="$(grep -c '^ok ' "$log")"
failp="$(grep -c '^FAIL	' "$log")"
tests="$(grep -E '^\s*--- FAIL: ' "$log" | sed -E 's/^\s*--- FAIL: ([^ ]+).*/\1/' | sort -u | tr '\n' ',' | sed 's/,$//')"
ntests="$(grep -E '^\s*--- FAIL: ' "$log" | sed -E 's/^\s*--- FAIL: ([^ ]+).*/\1/' | sort -u | wc -l)"
echo "CLOCK+${days}d rc=$rc pkgs_ok=$okp pkgs_fail=$failp failing_tests=$ntests [$tests]" | tee "$line"
exit "$rc"
