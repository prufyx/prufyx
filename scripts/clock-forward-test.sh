#!/usr/bin/env bash
# Run the public Go unit suite with the wall clock moved forward.
#
# usage: scripts/clock-forward-test.sh <days> [outdir] [go test package patterns...]
#   <days> = 0 runs the same command with no clock shift (baseline).
#
# Optional environment:
#   CF_TIMEOUT  go test -timeout (default 40m)
#   CF_RUN      go test -run regex
#   CF_SKIP     go test -skip regex
#   CF_EXTRA    extra go test flags, space separated (for example -v)
#   CF_TAG      suffix for the output file names
#
# How: no libfaketime is needed (Go binaries read the clock through the vDSO,
# so LD_PRELOAD would not work anyway). The script writes a patched copy of
# $GOROOT/src/time/time.go into a scratch dir, where time.Now() adds <days>
# to the wall-clock seconds (the monotonic reading is untouched), and passes it
# to `go test -overlay`. Nothing in GOROOT or the repo is edited, no root.
# Every package linking the standard time package sees the shifted clock,
# including code that calls time.Now() directly. File mtimes are NOT shifted,
# so tests that compare a real mtime with the clock are clock artefacts.
#
# The run uses umask 022 and a private 0700 TMPDIR so tests that require
# non-group/world-writable output parents are not failed by the box defaults.
#
# Output: <outdir>/clock-plus<days>d[<tag>].log (full go test output) and
# <outdir>/clock-plus<days>d[<tag>].line (one summary line).
# Exit 0 only if all pass.
set -u
umask 022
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
chmod 700 "$tmp"
mkdir -m 700 "$tmp/tmp" || exit 2
trap 'rm -rf "$tmp"' EXIT
export TMPDIR="$tmp/tmp"

ovl=()
if [ "$days" != 0 ]; then
  secs=$((days * 86400))
  # Fail closed: the anchor line must match exactly once.
  n="$(grep -c '^	sec, nsec, mono := runtimeNow()$' "$src")"
  [ "$n" = 1 ] || { echo "time.go anchor not found exactly once ($n)" >&2; exit 2; }
  sed "s|^	sec, nsec, mono := runtimeNow()\$|	sec, nsec, mono := runtimeNow(); sec += $secs|" "$src" > "$tmp/time.go"
  grep -q "sec += $secs" "$tmp/time.go" || { echo "patch failed" >&2; exit 2; }
  printf '{"Replace":{"%s":"%s"}}\n' "$src" "$tmp/time.go" > "$tmp/overlay.json"
  ovl=(-overlay "$tmp/overlay.json")
fi

args=(-count=1 -timeout "${CF_TIMEOUT:-40m}")
[ -n "${CF_RUN:-}" ] && args+=(-run "$CF_RUN")
[ -n "${CF_SKIP:-}" ] && args+=(-skip "$CF_SKIP")
# shellcheck disable=SC2206
[ -n "${CF_EXTRA:-}" ] && args+=($CF_EXTRA)

tag="${CF_TAG:-}"
log="$outdir/clock-plus${days}d${tag}.log"
line="$outdir/clock-plus${days}d${tag}.line"
cd "$mod" || exit 2
go test "${ovl[@]}" "${args[@]}" "${pkgs[@]}" > "$log" 2>&1
rc=$?

okp="$(grep -c '^ok ' "$log")"
failp="$(grep -c '^FAIL	' "$log")"
names="$(grep -E '^\s*--- FAIL: ' "$log" | sed -E 's/^\s*--- FAIL: ([^ ]+).*/\1/' | sort -u)"
ntests="$(printf '%s' "$names" | grep -c .)"
tests="$(printf '%s' "$names" | tr '\n' ',' | sed 's/,$//')"
echo "CLOCK+${days}d${tag} rc=$rc pkgs_ok=$okp pkgs_fail=$failp failing_tests=$ntests [$tests]" | tee "$line"
exit "$rc"
