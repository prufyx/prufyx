#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Run own-manifest steps one after another: run.sh STEPS_FILE OUT_ROOT STEP...
# LANE names a clone of the branch that carries scripts/qa-auto/kind_step.sh.
set -u
steps="$1"; root="$2"; shift 2
export PATH="$HOME/work/kind-tools/bin:$PATH"
for id in "$@"; do
  # leave 9 GB free beside the node's own limit of 6 GB
  until [ "$(awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo)" -ge 15 ]; do sleep 60; done
  echo "$(date -u +%T) start $id"
  nice -n 19 "$HOME/bin/pf-slot" "$LANE/scripts/qa-auto/kind_step.sh" --step "own.$id" --out "$root/$id" --steps "$steps"
  echo "$(date -u +%T) end $id exit $?"
done
