#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Prints on which days the built-in knowledge of a prufyx binary answers the
# cronjob example of this repository. The guides name the first and last day.
# Usage: window.sh PRUFYX
set -u
prufyx=$1
here=$(cd "$(dirname "$0")/../../examples/cronjob" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
install -m 600 "$here/rendered.yaml" "$work/rendered.yaml"
"$prufyx" db status
for now in 2026-12-23T12:00:00Z 2026-12-24T00:00:00Z 2026-12-24T12:00:00Z \
  2026-12-25T00:00:00Z 2026-12-26T00:00:00Z 2027-01-24T23:59:00Z \
  2027-01-25T00:00:00Z 2027-01-25T23:59:00Z 2027-01-26T00:00:00Z 2027-01-27T00:00:00Z; do
  "$prufyx" scan "$work/rendered.yaml" --from kubernetes=1.24.17 --to kubernetes=1.25.3 \
    --distribution official_upstream --resource-scope-complete --target-api-apply-required \
    --now "$now" >"$work/out" 2>&1
  echo "$now exit $? $(head -n 1 "$work/out")"
done
