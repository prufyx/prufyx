#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Third set: etcd steps below the limit 3.6.11 through check cncf, and the
# Strimzi pass vector of cli/internal/cncfcheck/testdata/reviewed-vectors.json
# (rule strimzi.kafka-v1beta2-api-removed.1-0, case "pass", used by
# TestReviewedTransitionCorpus) through check cncf --input.
# usage: run3.sh PROGDIR [main|all]   (default all; see lib.sh)
# Programs: old, and for mode all upstream-limits-etcd and family-pass-limits.
# Ends red when a program is missing or a case did not run.
set -u

PROGDIR=${1:?usage: run3.sh PROGDIR [main|all]}
HERE=$(cd "$(dirname "$0")" && pwd)
IN=$HERE/in
# shellcheck source=lib.sh
. "$HERE/lib.sh"
TMP=$(mktemp -d)
export XDG_DATA_HOME=$TMP/data XDG_CONFIG_HOME=$TMP/config XDG_CACHE_HOME=$TMP/cache
trap 'rm -rf "$TMP"' EXIT
NOWS="2026-12-25T00:00:00Z 2026-12-24T12:00:00Z"

cp "$IN/etcd-argv/etcd.json" "$TMP/etcd.json"
cp "$IN/strimzi-pass/input.json" "$TMP/strimzi.json"
chmod 600 "$TMP/etcd.json" "$TMP/strimzi.json"

# one_case LABEL PROGRAM NOW check-arguments...
one_case() {
	local label=$1 prog=$2 now=$3 strict
	shift 3
	for strict in "" "--strict-exit"; do
		"$PROGDIR/$prog" check cncf "$@" --knowledge=embedded --now "$now" $strict >"$TMP/out.txt" 2>"$TMP/err.txt"
		local code=$?
		counted "$code" "$label"
		local first
		first=$(head -n 1 "$TMP/out.txt")
		if [ -z "$first" ]; then
			first="(stderr) $(head -n 1 "$TMP/err.txt")"
		fi
		printf '%s %s | %s | now %s | exit %s | %s\n' "$label" "$strict" "$prog" "$now" "$code" "$first"
	done
	"$PROGDIR/$prog" check cncf "$@" --knowledge=embedded --now "$now" --format json >"$TMP/j.txt" 2>/dev/null
	printf '   statuses %s %s now %s: %s\n' "$label" "$prog" "$now" \
		"$(grep -o '"status":"[A-Z]*"' "$TMP/j.txt" | sort | uniq -c | tr -s ' \n' ' ')"
}

for pair in "3.6.5 3.7.1" "3.6.10 3.7.1"; do
	set -- $pair
	for prog in $(progs upstream-limits-etcd); do
		runnable "$prog" "c-etcd-$1-$2" || continue
		for now in $NOWS; do
			one_case "c-etcd-$1-$2" "$prog" "$now" --project etcd --native-resource "$TMP/etcd.json" --from "$1" --to "$2"
		done
	done
done

for prog in $(progs family-pass-limits); do
	runnable "$prog" "c-strimzi-0.51.0-1.0.0-pass-vector" || continue
	for now in $NOWS; do
		one_case "c-strimzi-0.51.0-1.0.0-pass-vector" "$prog" "$now" --project strimzi --input "$TMP/strimzi.json"
	done
done

finish
