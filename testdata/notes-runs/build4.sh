#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds the programs of the run*.sh scripts from one clone, one program per
# name (needs git and Go).
# usage: build4.sh CLONE PROGDIR WORKDIR name=ref...
# Each ref is checked out detached in WORKDIR/name and built from its cli
# directory with the vendored modules. Remove WORKDIR yourself afterwards
# (git -C CLONE worktree prune).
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
mkdir -p "$PROGDIR" "$WORKDIR"
for spec in "$@"; do
	case $spec in
	?*=?*) ;;
	*)
		echo "not name=ref: $spec" >&2
		exit 2
		;;
	esac
	name=${spec%%=*}
	ref=${spec#*=}
	git -C "$CLONE" worktree add --detach "$WORKDIR/$name" "$ref" >/dev/null
	(cd "$WORKDIR/$name/cli" && go build -buildvcs=false -o "$PROGDIR/$name" ./cmd/prufyx-community)
	echo "built $name $(git -C "$WORKDIR/$name" rev-parse --short=9 HEAD)"
done
