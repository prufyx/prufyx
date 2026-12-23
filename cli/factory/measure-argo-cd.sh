#!/bin/sh
# Measurement only: run one extractor over a one-repository mirror, fetching
# the files it asks for, until it derives or fails.
# usage (from cli/): sh factory/measure-argo-cd.sh BINARY WORKDIR
set -u
pm=$1
work=$2
round=0
while [ "$round" -lt 20 ]; do
	round=$((round + 1))
	"$pm" extract run --extractor crd.version-removal.argo-cd --mirror-state "$work/state" --out "$work/out" --wants-out "$work/wants.json"
	code=$?
	if [ "$code" -ne 3 ]; then
		echo "round $round: extract exit $code"
		exit "$code"
	fi
	"$pm" factory mirror --state "$work/state" --registry factory/measure-argo-cd.yaml --wants "$work/wants.json" --concurrency 1 || exit 1
done
echo "stopped after $round rounds"
exit 1
