#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# judge.sh ID CASEDIR EXPECTDIR [EXPECT-ID]
# Holds CASEDIR/out.txt and CASEDIR/exit.txt against EXPECTDIR/<EXPECT-ID>.{exit,txt,has,absent} (EXPECT-ID defaults to ID).
# Prints "<ID> GREEN", or "<ID> RED <first reason>" followed by one line for every further reason (all missing lines are named);
# exit status 0 for GREEN, 1 for RED. GREEN needs every check to give a clear yes: an empty or odd answer of a checker,
# a failing grep, an empty output, an empty expected file or a non-numeric exit code is RED, never GREEN.
set -u
[ $# -ge 3 ] || { echo "usage: judge.sh ID CASEDIR EXPECTDIR [EXPECT-ID]" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)" || exit 2
id="$1"; d="$2"; e="$3/${4:-$1}"
why=""
add() { why="${why:+$why
}${1:-unnamed reason}"; }
done_() {
  if [ -z "$why" ]; then echo "$id GREEN"; exit 0; fi
  printf '%s\n' "$why" | { IFS= read -r first; echo "$id RED $first"; cat; }
  exit 1
}
if [ ! -f "$d/exit.txt" ] || [ ! -f "$d/out.txt" ]; then
  add "could not run: no exit.txt or out.txt in the case folder"; done_
fi
if [ ! -f "$e.exit" ]; then add "no expected exit code: $e.exit"; done_; fi
rc="$(cat "$d/exit.txt" 2>/dev/null)"
want="$(cat "$e.exit" 2>/dev/null)"
case "$rc" in '' | *[!0-9]*) add "no numeric exit code in the case folder: '$rc'" ;; esac
case "$want" in '' | *[!0-9]*) add "no numeric expected exit code in $e.exit: '$want'" ;; esac
[ "$rc" = "$want" ] || add "exit $rc, shown $want"
[ -s "$d/out.txt" ] || add "empty output (the program printed nothing)"
if [ ! -f "$e.txt" ] && [ ! -f "$e.has" ] && [ ! -f "$e.absent" ]; then
  add "no expected content: none of $e.txt, $e.has, $e.absent exists (only the exit code would be checked)"
fi
if [ -f "$e.txt" ]; then
  miss="$(awk -f "$HERE/check.awk" "$e.txt" "$d/out.txt" 2>/dev/null)"; arc=$?
  firstline="${miss%%
*}"
  if [ "$miss" = "OK" ] && [ "$arc" = 0 ]; then
    :
  elif [ -z "$miss" ]; then
    add "the checker gave no answer (exit $arc)"
  elif [ "$miss" = "OK" ]; then
    add "the checker said OK but exited $arc"
  elif [ "${firstline#MISSING: }" != "$firstline" ] && [ "$arc" = 1 ]; then
    add "$miss"
  else
    add "the checker answer is not understood (exit $arc): $firstline"
  fi
fi
if [ -f "$e.has" ]; then
  n=0
  while IFS= read -r line; do
    case "$line" in '' | *[![:space:]]*) ;; *) continue ;; esac
    [ -n "$line" ] || continue
    n=$((n + 1))
    grep -F -q -e "$line" "$d/out.txt"; g=$?
    case "$g" in
      0) ;;
      1) add "MISSING: $line" ;;
      *) add "grep failed (exit $g) on: $line" ;;
    esac
  done < "$e.has"
  [ "$n" -gt 0 ] || add "the expected file holds no line: $e.has"
fi
if [ -f "$e.absent" ]; then
  n=0
  while IFS= read -r line; do
    case "$line" in '' | *[![:space:]]*) ;; *) continue ;; esac
    [ -n "$line" ] || continue
    n=$((n + 1))
    grep -F -q -e "$line" "$d/out.txt"; g=$?
    case "$g" in
      0) add "PRESENT, the page says it is not: $line" ;;
      1) ;;
      *) add "grep failed (exit $g) on: $line" ;;
    esac
  done < "$e.absent"
  [ "$n" -gt 0 ] || add "the expected file holds no line: $e.absent"
fi
done_
