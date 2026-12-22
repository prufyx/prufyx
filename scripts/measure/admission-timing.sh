#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Times the onboarding admission of one pinned public batch, two runs.
# Run on the build box. The token file is only checked here (stat); the test
# process reads it into memory. PRUFYX_TOKEN_FILE overrides its location.
set -eu

base=c36f21b520be631fc3e86c5287c06ce9c48e1e4d
head=953d7746958ec394b8fc9c58d1e5cb92023358ff
token_file=${PRUFYX_TOKEN_FILE:-$HOME/.prufyx-read-token}

fail() {
	echo "RESULT FAILED: $1" >&2
	exit 1
}

load=$(cut -d' ' -f1 /proc/loadavg)
awk -v l="$load" 'BEGIN { exit !(l < 12) }' || fail "load $load is not under 12, try again later"

case $token_file in
/*) ;;
*) fail "the token file location must be absolute" ;;
esac
[ -f "$token_file" ] && [ ! -L "$token_file" ] || fail "no token file (a regular file is needed)"
[ "$(stat -c %a "$token_file")" = 600 ] || fail "the token file must have mode 600"

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/admission-timing.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM HUP

unset GITHUB_TOKEN GH_TOKEN
git clone --quiet --bare https://github.com/prufyx/prufyx.git "$tmp/objects.git"
git --git-dir="$tmp/objects.git" fetch --quiet --no-tags origin "$head"
git --git-dir="$tmp/objects.git" update-ref refs/admission/base "$base"
git --git-dir="$tmp/objects.git" update-ref refs/admission/head "$head^"

echo "running (load $load); this can take several minutes"
status=0
(
	cd "$root/cli"
	PRUFYX_TIMING_TOKEN_FILE="$token_file" PRUFYX_TIMING_GIT_DIR="$tmp/objects.git" \
		"$HOME/bin/pf-slot" /usr/local/go/bin/go test -count=1 -v -timeout 40m \
		-run '^TestAdmissionTimingProbe$' ./internal/maintainer/knowledgegate
) >"$tmp/log" 2>&1 || status=$?

grep -o 'RESULT .*' "$tmp/log" || echo "RESULT FAILED: no result was printed"
if [ "$status" -ne 0 ]; then
	echo "go test exit $status; last lines:"
	tail -n 15 "$tmp/log" | grep -v -E 'gh[a-z]_|github_pat_' || true
fi
exit "$status"
