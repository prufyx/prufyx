#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# bash build.sh DIR COMMIT
# Builds the program from the public repository at COMMIT (40 hex digits) into DIR/prufyx. DIR/src is the clone and is removed
# at the end; the script stops when DIR/src exists already. Needs git and Go.
set -u
USAGE="usage: bash build.sh DIR COMMIT   (COMMIT: 40 hex digits)"
[ $# -eq 2 ] || { echo "$USAGE" >&2; exit 2; }
D="$1"; COMMIT="$2"
case "$COMMIT" in
  *[!0-9a-f]*) echo "$USAGE" >&2; exit 2 ;;
esac
[ "${#COMMIT}" -eq 40 ] || { echo "$USAGE" >&2; exit 2; }
[ ! -e "$D/src" ] || { echo "$D/src exists already; remove it yourself or give another DIR" >&2; exit 2; }
mkdir -p "$D/src" || exit 1
D="$(cd "$D" && pwd)"
cd "$D/src" || exit 1
git init -q . || exit 2
git remote add origin https://github.com/prufyx/prufyx.git
git fetch -q --depth 1 origin "$COMMIT" || { echo "fetch failed"; exit 3; }
git checkout -q FETCH_HEAD || exit 4
echo "commit: $(git log -1 --format=%H)"
cd cli || exit 5
GOTOOLCHAIN=local GOWORK=off GOFLAGS='-mod=vendor -buildvcs=false' go build -o "$D/prufyx" ./cmd/prufyx-community
rc=$?
echo "build exit $rc"
cd "$D" && rm -rf "$D/src"
exit $rc
