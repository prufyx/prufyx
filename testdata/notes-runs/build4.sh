#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds programs for the run*.sh scripts from one clone, one program per name
# (needs git and Go).
# usage: build4.sh CLONE PROGDIR WORKDIR name=ref...
# Run `git -C CLONE fetch origin` first: a ref must be known to the clone.
# Each ref is checked out detached in WORKDIR/name and built from its cli
# directory with the vendored modules and no toolchain download (same settings
# as testdata/page-answers/build.sh). A name may hold letters, digits, dash
# and underscore only (no slash, no dot). Remove WORKDIR yourself afterwards
# (then `git -C CLONE worktree prune`).
set -eu

USAGE="usage: build4.sh CLONE PROGDIR WORKDIR name=ref..."
[ $# -ge 4 ] || { echo "$USAGE" >&2; exit 2; }
CLONE=$1
PROGDIR=$2
WORKDIR=$3
shift 3
command -v git >/dev/null || { echo "git is missing" >&2; exit 2; }
command -v go >/dev/null || { echo "go is missing" >&2; exit 2; }
[ -d "$CLONE/.git" ] || { echo "CLONE is not a git clone: $CLONE" >&2; exit 2; }
# check every spec before building anything
for spec in "$@"; do
	case $spec in
	?*=?*) ;;
	*)
		echo "not name=ref: $spec" >&2
		exit 2
		;;
	esac
	name=${spec%%=*}
	case $name in
	*[!A-Za-z0-9_-]* | -*)
		echo "name may hold letters, digits, dash and underscore only: $name" >&2
		exit 2
		;;
	esac
	case ${spec#*=} in
	-*)
		echo "a ref must not begin with a dash: $spec" >&2
		exit 2
		;;
	esac
	[ ! -e "$WORKDIR/$name" ] || { echo "$WORKDIR/$name exists already" >&2; exit 2; }
done
mkdir -p "$PROGDIR" "$WORKDIR"
for spec in "$@"; do
	name=${spec%%=*}
	ref=${spec#*=}
	git -C "$CLONE" worktree add --detach "$WORKDIR/$name" "$ref" >/dev/null
	(cd "$WORKDIR/$name/cli" && GOTOOLCHAIN=local GOWORK=off GOFLAGS='-mod=vendor -buildvcs=false' go build -o "$PROGDIR/$name" ./cmd/prufyx-community)
	echo "built $name $(git -C "$WORKDIR/$name" rev-parse --short=9 HEAD)"
done
