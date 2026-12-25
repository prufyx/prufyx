#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Second set of cases: check cncf for etcd, check project for Ceph, and the
# Strimzi pair on the merge base and the head of shelf/family-pass-limits.
# usage: run2.sh PROGDIR [main|all]   (default all; see lib.sh)
# Programs: old, and for mode all upstream-limits-etcd, scan-limit-named,
# family-base (merge base of family-pass-limits with main) and
# family-pass-limits. Ends red when a program is missing or a case did not run.
set -u

PROGDIR=${1:?usage: run2.sh PROGDIR [main|all]}
HERE=$(cd "$(dirname "$0")" && pwd)
IN=$HERE/in
# shellcheck source=lib.sh
. "$HERE/lib.sh"
TMP=$(mktemp -d)
export XDG_DATA_HOME=$TMP/data XDG_CONFIG_HOME=$TMP/config XDG_CACHE_HOME=$TMP/cache
trap 'rm -rf "$TMP"' EXIT
NOWS="2026-12-25T00:00:00Z 2026-12-24T12:00:00Z"

# The programs only accept inputs that no other user can write.
cp "$IN/etcd-argv/etcd.json" "$TMP/etcd.json"
chmod 600 "$TMP/etcd.json"
printf '%s\n' '{"id":7,"osd_objectstore":"bluestore"}' >"$TMP/osd.json"
chmod 600 "$TMP/osd.json"

emit() { # label program now command...
	local label=$1 prog=$2 now=$3
	shift 3
	"$@" >"$TMP/out.txt" 2>"$TMP/err.txt"
	local code=$?
	counted "$code" "$label"
	local first
	first=$(head -n 1 "$TMP/out.txt")
	if [ -z "$first" ]; then
		first="(stderr) $(head -n 1 "$TMP/err.txt")"
	fi
	printf '%s | %s | now %s | exit %s | %s | PASS-lines %s | limit-lines %s\n' \
		"$label" "$prog" "$now" "$code" "$first" \
		"$(grep -c 'PASS' "$TMP/out.txt")" "$(grep -c 'upgrade order limit' "$TMP/out.txt")"
}

# etcd through check cncf: the claim statuses of the json report are counted.
for pair in "3.5.33 3.7.1" "3.6.14 3.7.1" "3.5.28 3.6.0"; do
	set -- $pair
	for prog in $(progs upstream-limits-etcd); do
		runnable "$prog" "c-etcd-$1-$2" || continue
		for now in $NOWS; do
			for strict in "" "--strict-exit"; do
				emit "c-etcd-$1-$2 $strict" "$prog" "$now" "$PROGDIR/$prog" check cncf --project etcd --native-resource "$TMP/etcd.json" --from "$1" --to "$2" --knowledge=embedded --now "$now" $strict
			done
			"$PROGDIR/$prog" check cncf --project etcd --native-resource "$TMP/etcd.json" --from "$1" --to "$2" --knowledge=embedded --now "$now" --format json >"$TMP/j.txt" 2>/dev/null
			printf '   statuses c-etcd-%s-%s %s now %s: %s\n' "$1" "$2" "$prog" "$now" \
				"$(grep -o '"status":"[A-Z]*"' "$TMP/j.txt" | sort | uniq -c | tr -s ' \n' ' ')"
		done
	done
done

# Ceph through check project.
for pair in "15.2.17 18.2.0" "16.2.15 18.2.8" "17.2.7 18.2.0" "17.2.9 18.2.8"; do
	set -- $pair
	for prog in $(progs upstream-limits-etcd scan-limit-named); do
		runnable "$prog" "p-ceph-$1-$2" || continue
		for now in $NOWS 2026-09-11T21:00:00Z; do
			emit "p-ceph-$1-$2" "$prog" "$now" "$PROGDIR/$prog" check project --project ceph --selected-osd-metadata "$TMP/osd.json" --selected-osd-id 7 --from "$1" --to "$2" --selected-osd-metadata-complete --now "$now"
		done
	done
done

# Strimzi on beta.3, the merge base with main and the branch head: the answer,
# and the names of the areas that were not checked.
for input in kafka-v1 blocked-cr; do
	for prog in $(progs family-base family-pass-limits); do
		runnable "$prog" "s-strimzi-$input" || continue
		for now in $NOWS 2026-12-24T08:00:00Z; do
			"$PROGDIR/$prog" scan "$IN/$input/kafka.yaml" --resource-scope-complete --from strimzi=0.51.0 --to strimzi=1.0.0 --knowledge=embedded --now "$now" >"$TMP/s.txt" 2>/dev/null
			code=$?
			counted "$code" "s-strimzi-$input"
			printf 's-strimzi-%s | %s | now %s | exit %s | %s | PASS-lines %s\n' "$input" "$prog" "$now" "$code" "$(head -n 1 "$TMP/s.txt")" "$(grep -c 'PASS' "$TMP/s.txt")"
			sed -n '/NOT CHECKED/,$p' "$TMP/s.txt" | cut -c1-140 | sed 's/^/     /'
		done
	done
done

# The step the tests of shelf/family-pass-limits name for Strimzi, and its neighbour.
for pair in "0.50.1 0.51.0" "0.51.0 1.0.0"; do
	set -- $pair
	for prog in $(progs family-base family-pass-limits); do
		runnable "$prog" "s-strimzi-step-$1-$2" || continue
		for now in $NOWS 2026-12-24T08:00:00Z; do
			emit "s-strimzi-step-$1-$2" "$prog" "$now" "$PROGDIR/$prog" scan "$IN/kafka-v1/kafka.yaml" --resource-scope-complete --from "strimzi=$1" --to "strimzi=$2" --knowledge=embedded --now "$now"
		done
	done
done

finish
