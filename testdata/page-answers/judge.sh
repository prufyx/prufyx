#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# judge.sh ID CASEDIR EXPECTDIR [EXPECT-ID]
# Holds CASEDIR/out.txt and CASEDIR/exit.txt against EXPECTDIR/<EXPECT-ID>.{exit,txt,has,absent} (EXPECT-ID defaults to ID).
# Prints "<ID> GREEN" or "<ID> RED <reason>"; exit status 0 for GREEN, 1 for RED.
set -u
[ $# -ge 3 ] || { echo "usage: judge.sh ID CASEDIR EXPECTDIR [EXPECT-ID]" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
id="$1"; d="$2"; e="$3/${4:-$1}"
red() { echo "$id RED $1"; exit 1; }
[ -f "$d/exit.txt" ] && [ -f "$d/out.txt" ] || red "could not run: no exit.txt or out.txt in the case folder"
[ -f "$e.exit" ] || red "no expected exit code: $e.exit"
rc="$(cat "$d/exit.txt")"
want="$(cat "$e.exit")"
[ "$rc" = "$want" ] || red "exit $rc, shown $want"
if [ -f "$e.txt" ]; then
  miss="$(awk -f "$HERE/check.awk" "$e.txt" "$d/out.txt")"
  [ "$miss" = "OK" ] || red "$miss"
fi
if [ -f "$e.has" ]; then
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    grep -F -q -e "$line" "$d/out.txt" || red "MISSING: $line"
  done < "$e.has"
fi
if [ -f "$e.absent" ]; then
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    if grep -F -q -e "$line" "$d/out.txt"; then red "PRESENT, the page says it is not: $line"; fi
  done < "$e.absent"
fi
echo "$id GREEN"
