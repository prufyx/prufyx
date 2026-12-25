#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Fourth set:
#   A. project checks of scan (Grafana, Loki, Argo Workflows, MariaDB Operator)
#   B. KEDA into 2.18, Volcano into 1.14, Strimzi into 1.0
#   C. Harbor and etcd steps through scan
# Each case runs with each program in PROGDIR (see lib.sh: "old" plus any number
# of others).
# usage: run4.sh PROGDIR
# Every scan case runs with --fail-on unknown, blocked and none; the line shows
# the three exit codes in that order. Every check case runs with and without
# --strict-exit. For every program other than old, the lines of its answer that
# differ from the answer of old are shown. No network, embedded knowledge only.
# The lines are a record of what each program prints; nothing here holds them
# against an expected answer. Ends red when a case did not run.
set -u

PROGDIR=${1:?usage: run4.sh PROGDIR}
HERE=$(cd "$(dirname "$0")" && pwd) || exit 2
IN=$HERE/in
NOW=2026-12-25T08:00:00Z
# shellcheck source=lib.sh
. "$HERE/lib.sh"
TMP=$(mktemp -d) || exit 2
export XDG_DATA_HOME=$TMP/data XDG_CONFIG_HOME=$TMP/config XDG_CACHE_HOME=$TMP/cache
trap 'rm -rf "$TMP"' EXIT

# scan_case NAME NOW INPUT scan-arguments...
scan_case() {
	local name=$1 now=$2 input=$3 prog policy code codes first diffed
	shift 3
	rm -f "$TMP"/o.* "$TMP"/e.*
	for prog in $(progs); do
		codes=""
		for policy in unknown blocked none; do
			"$PROGDIR/$prog" scan "$input" "$@" --knowledge=embedded --now "$now" --fail-on "$policy" >"$TMP/o.$prog.$policy" 2>"$TMP/e.$prog.$policy"
			code=$?
			counted "$code" "$name" "$TMP/o.$prog.$policy" "$TMP/e.$prog.$policy"
			codes="$codes${codes:+/}$code"
		done
		first=$(head -n 1 "$TMP/o.$prog.unknown")
		if [ -z "$first" ]; then
			first="(stderr) $(head -n 1 "$TMP/e.$prog.unknown")"
		fi
		printf '%s | %s | now %s | exit unknown/blocked/none %s | %s | PASS-lines %s | limit-lines %s\n' \
			"$name" "$prog" "$now" "$codes" "$first" \
			"$(grep -c 'PASS' "$TMP/o.$prog.unknown")" "$(grep -c 'upgrade order limit' "$TMP/o.$prog.unknown")"
	done
	for prog in $(progs); do
		[ "$prog" = old ] && continue
		diffed=$(diff "$TMP/o.old.unknown" "$TMP/o.$prog.unknown" | grep '^[<>]' | cut -c1-200 | head -n 8)
		if [ -z "$diffed" ]; then
			echo "     differing lines ($prog): none"
		else
			echo "     differing lines (< old, > $prog, default policy):"
			printf '%s\n' "$diffed" | sed 's/^/     /'
		fi
		if [ "$(grep -c 'upgrade order limit' "$TMP/o.$prog.unknown")" != 0 ]; then
			grep 'upgrade order limit' "$TMP/o.$prog.unknown" | cut -c1-420 | sed "s/^/     limit line ($prog): /"
		fi
	done
}

# check_case NAME NOW check-arguments...
check_case() {
	local name=$1 now=$2 prog strict code first
	shift 2
	for prog in $(progs); do
		for strict in "" "--strict-exit"; do
			"$PROGDIR/$prog" check "$@" --knowledge=embedded --now "$now" $strict >"$TMP/o.txt" 2>"$TMP/e.txt"
			code=$?
			counted "$code" "$name" "$TMP/o.txt" "$TMP/e.txt"
			first=$(head -n 1 "$TMP/o.txt")
			if [ -z "$first" ]; then
				first="(stderr) $(head -n 1 "$TMP/e.txt")"
			fi
			printf '%s %s | %s | now %s | exit %s | %s | PASS-lines %s\n' \
				"$name" "$strict" "$prog" "$now" "$code" "$first" "$(grep -c 'PASS' "$TMP/o.txt")"
		done
	done
}

# render TEMPLATE OUTPUT TARGET-VERSION
render() {
	sed "s/@TO@/$3/" "$1" >"$2" || exit 2
	chmod 600 "$2" || exit 2
}

# ---- A: project checks -----------------------------------------------------
# slug|template-prefix|from|to
PAIRS="
grafana|grafana|10.4.0|11.0.0
grafana|grafana|10.4.1|11.0.0
grafana|grafana|12.2.9|13.2.1
grafana|grafana|12.2.10|13.2.1
grafana|grafana|12.3.11|13.2.1
grafana|grafana|12.4.10|13.2.1
grafana|grafana|13.0.8|13.2.1
grafana|grafana|13.1.5|13.2.1
loki|loki|2.9.0|3.0.0
loki|loki|2.9.7|3.0.0
loki|loki|2.9.8|3.0.0
argo-workflows|argo|3.4.18|4.1.3
argo-workflows|argo|3.5.0|3.6.0
argo-workflows|argo|3.5.1|3.6.0
argo-workflows|argo|3.5.15|4.1.3
argo-workflows|argo|3.6.0|4.1.3
argo-workflows|argo|3.6.19|4.1.3
argo-workflows|argo|3.7.18|4.1.3
argo-workflows|argo|4.0.11|4.1.3
mariadb-operator|maria|25.8.3|25.10.4
mariadb-operator|maria|25.8.4|25.10.0
mariadb-operator|maria|25.8.4|25.10.4
"
for row in $PAIRS; do
	IFS='|' read -r slug prefix from to <<<"$row"
	for kind in block control; do
		render "$IN/projchk/$prefix-$kind.yaml" "$TMP/a-$prefix-$kind.yaml" "$to"
		scan_case "a-$slug-$from-$to-$kind" "$NOW" "$TMP/a-$prefix-$kind.yaml" --from "$slug=$from" --to "$slug=$to"
	done
done

# The same blocking inputs on two other clocks (rules are dated).
for now in 2026-12-25T00:00:00Z 2026-12-24T12:00:00Z; do
	render "$IN/projchk/grafana-block.yaml" "$TMP/c1.yaml" 11.0.0
	scan_case "a-clock-grafana-10.4.0-11.0.0-block" "$now" "$TMP/c1.yaml" --from grafana=10.4.0 --to grafana=11.0.0
	render "$IN/projchk/loki-block.yaml" "$TMP/c2.yaml" 3.0.0
	scan_case "a-clock-loki-2.9.8-3.0.0-block" "$now" "$TMP/c2.yaml" --from loki=2.9.8 --to loki=3.0.0
	render "$IN/projchk/argo-block.yaml" "$TMP/c3.yaml" 3.6.0
	scan_case "a-clock-argo-3.5.0-3.6.0-block" "$now" "$TMP/c3.yaml" --from argo-workflows=3.5.0 --to argo-workflows=3.6.0
	render "$IN/projchk/maria-block.yaml" "$TMP/c4.yaml" 25.10.4
	scan_case "a-clock-maria-25.8.4-25.10.4-block" "$now" "$TMP/c4.yaml" --from mariadb-operator=25.8.4 --to mariadb-operator=25.10.4
done

# ---- B: KEDA, Volcano, Strimzi ---------------------------------------------
# The programs only accept inputs that no other user can write.
for kind in with-type without-type; do
	cp "$IN/keda/$kind.yaml" "$TMP/keda-$kind.yaml" || exit 2
	chmod 600 "$TMP/keda-$kind.yaml" || exit 2
done
cp "$IN/settings/settings.yaml" "$TMP/settings.yaml" || exit 2
cp "$IN/kafka-v1/kafka.yaml" "$TMP/kafka-v1.yaml" || exit 2
cp "$IN/blocked-cr/kafka.yaml" "$TMP/kafka-blocked.yaml" || exit 2
chmod 600 "$TMP/settings.yaml" "$TMP/kafka-v1.yaml" "$TMP/kafka-blocked.yaml" || exit 2

for kind in with-type without-type; do
	for pair in "2.17.0 2.18.0" "2.17.2 2.18.1" "2.16.0 2.17.0"; do
		set -- $pair
		scan_case "b-keda-$1-$2-$kind" "$NOW" "$TMP/keda-$kind.yaml" --resource-scope-complete --from "keda=$1" --to "keda=$2"
	done
done

umask 077
printf '%s' '{"apiVersion":"keda.sh/v1alpha1","kind":"ScaledObject","metadata":{"name":"web"},"spec":{"scaleTargetRef":{"name":"web"},"triggers":[{"type":"cpu","metadata":{"type":"Utilization","value":"60"}}]}}' >"$TMP/keda-with-type.json"
printf '%s' '{"apiVersion":"keda.sh/v1alpha1","kind":"ScaledObject","metadata":{"name":"web"},"spec":{"scaleTargetRef":{"name":"web"},"triggers":[{"type":"cpu","metricType":"Utilization","metadata":{"value":"60"}}]}}' >"$TMP/keda-without-type.json"
for pair in "2.17.0 2.18.0" "2.17.2 2.18.1"; do
	set -- $pair
	check_case "b-check-keda-$1-$2" "$NOW" cncf --project keda --from "$1" --to "$2"
done
for kind in with-type without-type; do
	check_case "b-check-keda-2.17.0-2.18.0-$kind" "$NOW" cncf --project keda --keda-scaled-object "$TMP/keda-$kind.json" --keda-scaled-object-complete --from 2.17.0 --to 2.18.0
done

S=$TMP/settings.yaml
scan_case b-volcano-1.13.5-1.14.6 "$NOW" "$S" --resource-scope-complete --from volcano=1.13.5 --to volcano=1.14.6
scan_case b-volcano-1.13.0-1.14.0 "$NOW" "$S" --resource-scope-complete --from volcano=1.13.0 --to volcano=1.14.0
scan_case b-volcano-control-1.12.0-1.13.0 "$NOW" "$S" --resource-scope-complete --from volcano=1.12.0 --to volcano=1.13.0
scan_case b-strimzi-kafka-v1-0.51.0-1.0.0 "$NOW" "$TMP/kafka-v1.yaml" --resource-scope-complete --from strimzi=0.51.0 --to strimzi=1.0.0
scan_case b-strimzi-blocked-cr-0.51.0-1.0.0 "$NOW" "$TMP/kafka-blocked.yaml" --resource-scope-complete --from strimzi=0.51.0 --to strimzi=1.0.0
scan_case b-strimzi-control-0.50.1-0.51.0 "$NOW" "$TMP/kafka-v1.yaml" --resource-scope-complete --from strimzi=0.50.1 --to strimzi=0.51.0
cp "$IN/strimzi-pass/input.json" "$TMP/strimzi.json" || exit 2
chmod 600 "$TMP/strimzi.json" || exit 2
check_case b-check-strimzi-0.51.0-1.0.0-pass-vector "$NOW" cncf --project strimzi --input "$TMP/strimzi.json"

# ---- C: Harbor and etcd ----------------------------------------------------
scan_case c-harbor-2.13.5-2.16.0 "$NOW" "$S" --resource-scope-complete --from harbor=2.13.5 --to harbor=2.16.0
scan_case c-harbor-control-2.14.4-2.16.0 "$NOW" "$S" --resource-scope-complete --from harbor=2.14.4 --to harbor=2.16.0
scan_case c-etcd-3.5.33-3.7.1 "$NOW" "$S" --resource-scope-complete --from etcd=3.5.33 --to etcd=3.7.1
scan_case c-etcd-3.5.28-3.6.0 "$NOW" "$S" --resource-scope-complete --from etcd=3.5.28 --to etcd=3.6.0
scan_case c-etcd-control-3.6.14-3.7.1 "$NOW" "$S" --resource-scope-complete --from etcd=3.6.14 --to etcd=3.7.1

finish
