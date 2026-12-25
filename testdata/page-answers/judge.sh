#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# judge.sh ID CASEDIR EXPECTDIR [EXPECT-ID]
# Holds CASEDIR/out.txt and CASEDIR/exit.txt against EXPECTDIR/<EXPECT-ID>.{exit,txt,has,absent} (EXPECT-ID defaults to ID).
# Prints "<ID> GREEN", or "<ID> RED <first reason>" followed by one line for every further reason (all missing lines are named);
# exit status 0 for GREEN, 1 for RED.
set -u
[ $# -ge 3 ] || { echo "usage: judge.sh ID CASEDIR EXPECTDIR [EXPECT-ID]" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
id="$1"; d="$2"; e="$3/${4:-$1}"
why=""
add() { why="${why:+$why
}$1"; }
done_() {
  if [ -z "$why" ]; then echo "$id GREEN"; exit 0; fi
  printf '%s\n' "$why" | { IFS= read -r first; echo "$id RED $first"; cat; }
  exit 1
}
if [ ! -f "$d/exit.txt" ] || [ ! -f "$d/out.txt" ]; then
  add "could not run: no exit.txt or out.txt in the case folder"; done_
fi
if [ ! -f "$e.exit" ]; then add "no expected exit code: $e.exit"; done_; fi
rc="$(cat "$d/exit.txt")"
want="$(cat "$e.exit")"
[ "$rc" = "$want" ] || add "exit $rc, shown $want"
if [ -f "$e.txt" ]; then
  miss="$(awk -f "$HERE/check.awk" "$e.txt" "$d/out.txt")"
  [ "$miss" = "OK" ] || add "$miss"
fi
if [ -f "$e.has" ]; then
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    grep -F -q -e "$line" "$d/out.txt" || add "MISSING: $line"
  done < "$e.has"
fi
if [ -f "$e.absent" ]; then
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    if grep -F -q -e "$line" "$d/out.txt"; then add "PRESENT, the page says it is not: $line"; fi
  done < "$e.absent"
fi
done_
