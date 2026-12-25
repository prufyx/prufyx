#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Shared by run.sh, run2.sh, run3.sh and run4.sh; source it, do not run it.
# Needs PROGDIR (set by the caller from its first argument).
# PROGDIR holds the programs to run, one executable file each. The file name is
# the label of the program in every output line. "old" must exist: it is the
# reference. Every other file in PROGDIR is one more program; each case runs
# with "old" and then with each of the others, in name order. A file that is
# not an executable regular file, or whose name has anything but letters,
# digits, dot, underscore and dash, stops the script with exit 2.
# The script ends red (exit 1) when a run did not happen: the program could not
# be started (exit 126, 127), was stopped (124 timeout, above 128 a signal), or
# printed nothing at all (no stdout and no stderr).
if [ ! -d "${PROGDIR:-}" ]; then
	echo "PROGDIR is not a directory: ${PROGDIR:-}" >&2
	exit 2
fi
if [ ! -f "$PROGDIR/old" ] || [ ! -x "$PROGDIR/old" ]; then
	echo "PROGDIR/old is missing or not executable: $PROGDIR/old" >&2
	exit 2
fi
OTHERS=""
for f in "$PROGDIR"/*; do
	[ -e "$f" ] || continue
	n=${f##*/}
	case $n in
	*[!A-Za-z0-9._-]* | -*)
		echo "program name not allowed: $n" >&2
		exit 2
		;;
	esac
	if [ ! -f "$f" ] || [ ! -x "$f" ]; then
		echo "not an executable file: $f" >&2
		exit 2
	fi
	[ "$n" = old ] && continue
	OTHERS="$OTHERS $n"
done
RAN=0
NOTRUN=0

# progs: the programs of every case, "old" first.
progs() {
	echo old
	local n
	for n in $OTHERS; do
		echo "$n"
	done
}

# counted EXITCODE LABEL FILE...: counts one finished run. The FILEs are the
# captured outputs; when all are empty nothing was printed at all.
counted() {
	local code=$1 label=$2 f any=0
	shift 2
	for f in "$@"; do
		[ -s "$f" ] && any=1
	done
	if [ "$code" -eq 126 ] || [ "$code" -eq 127 ] || [ "$code" -eq 124 ] || [ "$code" -gt 128 ]; then
		printf 'NOT RUN | %s | the program did not finish normally (exit %s)\n' "$label" "$code"
		NOTRUN=$((NOTRUN + 1))
	elif [ "$any" -eq 0 ]; then
		printf 'NOT RUN | %s | the program printed nothing at all (exit %s)\n' "$label" "$code"
		NOTRUN=$((NOTRUN + 1))
	else
		RAN=$((RAN + 1))
	fi
}

# finish: last line of every script and its exit status.
finish() {
	echo "summary: programs old${OTHERS:+ and}${OTHERS}, runs $RAN, not run $NOTRUN"
	[ "$RAN" -gt 0 ] && [ "$NOTRUN" -eq 0 ]
}
