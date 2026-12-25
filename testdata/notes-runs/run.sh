#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Runs the scan and check cases of testdata/notes-runs with a reference
# program ("old") and, in mode all, with the program of the branch each case is
# about. No network, embedded knowledge only.
#
# usage: run.sh PROGDIR [main|all]      (default all; see lib.sh)
# PROGDIR holds one built program per name: old (release or main build) and,
# for mode all, the builds of the branches removed-things-blocked,
# scan-nothing-read, asked-flags, upstream-limits-etcd, scan-limit-named and
# family-pass-limits (name = branch name without its prefix).
# One line per run: case | program | policy | exit | first line of the answer
# | number of lines with PASS | number of lines with "upgrade order limit".
# Ends red when a program is missing or a case did not run.
set -u

PROGDIR=${1:?usage: run.sh PROGDIR [main|all]}
HERE=$(cd "$(dirname "$0")" && pwd)
IN=$HERE/in
NOW=2026-12-25T00:00:00Z
# shellcheck source=lib.sh
. "$HERE/lib.sh"
TMP=$(mktemp -d)
export XDG_DATA_HOME=$TMP/data XDG_CONFIG_HOME=$TMP/config XDG_CACHE_HOME=$TMP/cache
trap 'rm -rf "$TMP"' EXIT

ALL="removed-things-blocked scan-nothing-read asked-flags upstream-limits-etcd scan-limit-named family-pass-limits"

emit() { # case program policy command...
	local name=$1 prog=$2 policy=$3
	shift 3
	"$@" >"$TMP/out.txt" 2>"$TMP/err.txt"
	local code=$?
	counted "$code" "$name"
	local first
	first=$(head -n 1 "$TMP/out.txt")
	if [ -z "$first" ]; then
		first="(stderr) $(head -n 1 "$TMP/err.txt")"
	fi
	printf '%s | %s | %s | exit %s | %s | PASS-lines %s | limit-lines %s\n' \
		"$name" "$prog" "$policy" "$code" "$first" \
		"$(grep -c 'PASS' "$TMP/out.txt")" "$(grep -c 'upgrade order limit' "$TMP/out.txt")"
}

# scan_case NAME "NEW PROGRAMS" scan-arguments...
scan_case() {
	local name=$1 news=$2 prog policy
	shift 2
	for prog in $(progs $news); do
		runnable "$prog" "$name" || continue
		for policy in unknown blocked none; do
			emit "$name" "$prog" "$policy" "$PROGDIR/$prog" scan "$@" --knowledge=embedded --now "$NOW" --fail-on "$policy"
		done
	done
}

# check_case NAME "NEW PROGRAMS" check-arguments... (no --fail-on for check)
check_case() {
	local name=$1 news=$2 prog
	shift 2
	for prog in $(progs $news); do
		runnable "$prog" "$name" || continue
		emit "$name" "$prog" default "$PROGDIR/$prog" check "$@" --knowledge=embedded --now "$NOW"
	done
}

# k8s FROM TO: a fully declared Kubernetes upgrade, as the tests declare it.
k8s() {
	echo "--from kubernetes=$1 --to kubernetes=$2 --distribution official_upstream --resource-scope-complete --target-api-apply-required --kubelet-version-min $1"
}

# Exit code table: one input for each answer.
# shellcheck disable=SC2046
scan_case t-pass "$ALL" "$IN/pass/apply.yaml" $(k8s 1.24.17 1.25.16)
# shellcheck disable=SC2046
scan_case t-blocked-api "$ALL" "$IN/blocked-api/apply.yaml" $(k8s 1.24.17 1.25.16)
scan_case t-blocked-cr "$ALL" "$IN/blocked-cr/kafka.yaml" --resource-scope-complete --from strimzi=0.51.0 --to strimzi=1.0.0
# shellcheck disable=SC2046
scan_case t-unknown-workload "$ALL" "$IN/unknown-workload/apply.yaml" $(k8s 1.24.17 1.25.16)

# Bullet: removed option or feature gate (shelf/removed-things-blocked).
# shellcheck disable=SC2046
scan_case r-option removed-things-blocked "$IN/removed-option/pod.yaml" $(k8s 1.23.17 1.24.0)
scan_case r-option-no-distribution removed-things-blocked "$IN/removed-option/pod.yaml" --from kubernetes=1.23.17 --to kubernetes=1.24.0 --resource-scope-complete --target-api-apply-required --kubelet-version-min 1.23.17
# shellcheck disable=SC2046
scan_case r-option-shell-wrapper removed-things-blocked "$IN/removed-option-shell/pod.yaml" $(k8s 1.23.17 1.24.0)
# shellcheck disable=SC2046
scan_case r-option-already-past removed-things-blocked "$IN/removed-option/pod.yaml" $(k8s 1.24.0 1.25.0)
# shellcheck disable=SC2046
scan_case r-gate removed-things-blocked "$IN/removed-gate/pod.yaml" $(k8s 1.27.16 1.28.0)
# shellcheck disable=SC2046
scan_case r-gate-unseen-name removed-things-blocked "$IN/removed-gate-nosuch/pod.yaml" $(k8s 1.27.16 1.28.0)

# Bullet: nothing of the input was read (shelf/scan-nothing-read).
# shellcheck disable=SC2046
scan_case n-kustomization scan-nothing-read "$IN/nothing-kustomize/kustomization.yaml" $(k8s 1.29.6 1.30.4)
# shellcheck disable=SC2046
scan_case n-kubeconfig scan-nothing-read "$IN/nothing-kubeconfig/config.yaml" $(k8s 1.29.6 1.30.4)
# shellcheck disable=SC2046
scan_case n-unrendered-template scan-nothing-read "$IN/nothing-template" $(k8s 1.29.6 1.30.4)
# shellcheck disable=SC2046
scan_case n-control-configmap scan-nothing-read "$IN/checked-configmap/cm.yaml" $(k8s 1.29.6 1.30.4)

# Bullet: ${NAME} text on purpose (fix/asked-flags-and-literal-variables).
# shellcheck disable=SC2046
scan_case v-configmap-data asked-flags "$IN/literal-cm/apply.yaml" $(k8s 1.24.17 1.25.16)
# shellcheck disable=SC2046
scan_case v-prometheusrule asked-flags "$IN/literal-rule/apply.yaml" $(k8s 1.24.17 1.25.16)
# shellcheck disable=SC2046
scan_case v-control-removed-api-beside asked-flags "$IN/literal-blocked/apply.yaml" $(k8s 1.24.17 1.25.16)
# shellcheck disable=SC2046
scan_case v-control-workload asked-flags "$IN/unknown-workload/apply.yaml" $(k8s 1.24.17 1.25.16)
# shellcheck disable=SC2046
scan_case v-control-helm-in-data asked-flags "$IN/literal-helm/apply.yaml" $(k8s 1.24.17 1.25.16)

# Bullet: a step that skips a version (fix/upstream-limits-etcd, shelf/scan-limit-named).
LIM="upstream-limits-etcd scan-limit-named"
S=$IN/settings/settings.yaml
scan_case l-etcd-3.5.28-3.6.0 "$LIM" "$S" --resource-scope-complete --from etcd=3.5.28 --to etcd=3.6.0
scan_case l-etcd-3.5.33-3.7.1 "$LIM" "$S" --resource-scope-complete --from etcd=3.5.33 --to etcd=3.7.1
scan_case l-etcd-control-3.6.14-3.7.1 "$LIM" "$S" --resource-scope-complete --from etcd=3.6.14 --to etcd=3.7.1
scan_case l-harbor-2.13.5-2.16.0 "$LIM" "$S" --resource-scope-complete --from harbor=2.13.5 --to harbor=2.16.0
scan_case l-harbor-control-2.14.4-2.16.0 "$LIM" "$S" --resource-scope-complete --from harbor=2.14.4 --to harbor=2.16.0
scan_case l-contour-1.23.1-1.24.0 "$LIM" "$S" --resource-scope-complete --from contour=1.23.1 --to contour=1.24.0
scan_case l-contour-control-1.23.2-1.24.0 "$LIM" "$S" --resource-scope-complete --from contour=1.23.2 --to contour=1.24.0
scan_case l-ceph-15.2.17-20.2.4 "$LIM" "$S" --resource-scope-complete --from ceph=15.2.17 --to ceph=20.2.4
scan_case l-ceph-16.2.15-18.2.8 "$LIM" "$S" --resource-scope-complete --from ceph=16.2.15 --to ceph=18.2.8
scan_case l-ceph-control-17.2.9-18.2.8 "$LIM" "$S" --resource-scope-complete --from ceph=17.2.9 --to ceph=18.2.8
scan_case l-longhorn-1.11.3-1.13.1 "$LIM" "$S" --resource-scope-complete --from longhorn=1.11.3 --to longhorn=1.13.1
scan_case l-longhorn-control-1.12.2-1.13.1 "$LIM" "$S" --resource-scope-complete --from longhorn=1.12.2 --to longhorn=1.13.1
scan_case l-crossplane-2.3.0-2.5.0 "$LIM" "$S" --resource-scope-complete --from crossplane=2.3.0 --to crossplane=2.5.0
scan_case l-crossplane-control-2.4.0-2.5.0 "$LIM" "$S" --resource-scope-complete --from crossplane=2.4.0 --to crossplane=2.5.0
scan_case l-velero-1.16.2-1.19.0 "$LIM" "$S" --resource-scope-complete --from velero=1.16.2 --to velero=1.19.0
scan_case l-velero-control-1.18.0-1.19.0 "$LIM" "$S" --resource-scope-complete --from velero=1.18.0 --to velero=1.19.0
# The same limits read through check cncf (etcd, clean effective arguments).
E=$IN/etcd-argv/etcd.json
check_case c-etcd-3.5.33-3.7.1 "$LIM" cncf --project etcd --native-resource "$E" --from 3.5.33 --to 3.7.1
check_case c-etcd-control-3.6.14-3.7.1 "$LIM" cncf --project etcd --native-resource "$E" --from 3.6.14 --to 3.7.1
check_case c-etcd-3.5.28-3.6.0 "$LIM" cncf --project etcd --native-resource "$E" --from 3.5.28 --to 3.6.0

# Bullet: Volcano, KubeMod, Strimzi (shelf/family-pass-limits).
FAM=family-pass-limits
scan_case f-volcano-1.13.5-1.14.6 "$FAM" "$S" --resource-scope-complete --from volcano=1.13.5 --to volcano=1.14.6
scan_case f-volcano-1.14.6-1.15.3 "$FAM" "$S" --resource-scope-complete --from volcano=1.14.6 --to volcano=1.15.3
scan_case f-volcano-jump-1.13.5-1.15.3 "$FAM" "$S" --resource-scope-complete --from volcano=1.13.5 --to volcano=1.15.3
scan_case f-volcano-control-1.12.0-1.13.0 "$FAM" "$S" --resource-scope-complete --from volcano=1.12.0 --to volcano=1.13.0
scan_case f-kubemod-0.18.1-0.19.1 "$FAM" "$S" --resource-scope-complete --from kubemod=0.18.1 --to kubemod=0.19.1
scan_case f-kubemod-control-0.17.0-0.18.0 "$FAM" "$S" --resource-scope-complete --from kubemod=0.17.0 --to kubemod=0.18.0
scan_case f-kubemod-control-0.19.1-0.20.0 "$FAM" "$S" --resource-scope-complete --from kubemod=0.19.1 --to kubemod=0.20.0
scan_case f-strimzi-v1-0.51.0-1.0.0 "$FAM" "$IN/kafka-v1/kafka.yaml" --resource-scope-complete --from strimzi=0.51.0 --to strimzi=1.0.0
scan_case f-strimzi-control-v1-0.50.1-0.51.0 "$FAM" "$IN/kafka-v1/kafka.yaml" --resource-scope-complete --from strimzi=0.50.1 --to strimzi=0.51.0

finish
