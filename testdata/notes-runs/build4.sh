#!/usr/bin/env bash
# Builds the programs of run4.sh from one clone, one program per name.
# usage: build4.sh CLONE PROGDIR WORKDIR name=ref...
# Each ref is checked out detached in WORKDIR/name and built from its cli
# directory with the vendored modules.
set -eu

CLONE=${1:?usage: build4.sh CLONE PROGDIR WORKDIR name=ref...}
PROGDIR=${2:?}
WORKDIR=${3:?}
shift 3
mkdir -p "$PROGDIR" "$WORKDIR"
for spec in "$@"; do
	name=${spec%%=*}
	ref=${spec#*=}
	git -C "$CLONE" worktree add --detach "$WORKDIR/$name" "$ref" >/dev/null
	(cd "$WORKDIR/$name/cli" && go build -buildvcs=false -o "$PROGDIR/$name" ./cmd/prufyx-community)
	echo "built $name $(git -C "$WORKDIR/$name" rev-parse --short=9 HEAD)"
done
