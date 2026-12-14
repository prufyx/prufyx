#!/usr/bin/env bash
# Report-only dry run of the CRD version extractor for the components that have
# withdrawn lines, input of TestReadmitTrial42. Nothing is applied, committed or
# pushed. usage: run.sh DERIVED_AT ID [ID ...]   (ID of crd.version-removal.<ID>)
# Expects in $HOME/work/car2c-out: pm (maintainer binary), mstate, registry.yaml.
set -u
OUT="$HOME/work/car2c-out"
PM="$OUT/pm"
STATE="$OUT/mstate"
REG="$OUT/registry.yaml"
CLI="$HOME/work/lead-audit-car2c/cli"
SLOT="$HOME/bin/pf-slot"
DERIVED="$1"; shift
SUM="$OUT/summary.txt"
log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$SUM"; }
mirror() { "$SLOT" env -C "$CLI" "$PM" factory mirror --state "$STATE" --registry "$REG" ${1:+--wants "$1"} >> "$OUT/mirror.log" 2>&1; }
for id in "$@"; do
  log "START $id"
  w="$OUT/wants-$id.json"; o="$OUT/run-$id"; rc=99
  rm -f "$w" "$OUT/prev-$id.json"
  for r in 1 2 3 4 5 6 7 8 9 10; do
    rm -rf "$o"; mkdir -p "$o"
    "$SLOT" env -C "$CLI" "$PM" extract run --extractor "crd.version-removal.$id" --mirror-state "$STATE" --out "$o" --derived-at "$DERIVED" --lease-days 90 --wants-out "$w" >> "$OUT/log-$id.txt" 2>&1; rc=$?
    log "$id round $r rc=$rc"
    if [ "$rc" -ne 3 ]; then break; fi
    if [ -f "$OUT/prev-$id.json" ] && cmp -s "$OUT/prev-$id.json" "$w"; then rc=97; break; fi
    cp "$w" "$OUT/prev-$id.json"
    mirror "$w"
    if tail -n 20 "$OUT/log-$id.txt" | grep -q "needs commit"; then mirror ""; fi
  done
  echo "$rc" > "$OUT/rc-$id.txt"
  log "END $id rc=$rc"
done
log "DONE $*"
