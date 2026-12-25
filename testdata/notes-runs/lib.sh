#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Shared by run.sh, run2.sh, run3.sh and run4.sh; source it, do not run it.
# Needs PROGDIR (set by the caller from its first argument) and reads MODE
# from the second argument of the caller.
#   MODE main: only the program "old" is used, built from main. Cases that
#              compare against the build of another branch run with "old"
#              alone; the comparison itself is not part of this mode.
#   MODE all : every program the script names must be in PROGDIR. A program
#              that is missing is a case that did not run, and the script
#              ends red.
# Either way the script ends red when PROGDIR/old is missing, when a program
# could not be started (exit 126 or 127), or when no case ran at all.
MODE=${2:-all}
case $MODE in
main | all) ;;
*)
	echo "mode must be main or all, not: $MODE" >&2
	exit 2
	;;
esac
if [ ! -d "$PROGDIR" ]; then
	echo "PROGDIR is not a directory: $PROGDIR" >&2
	exit 2
fi
if [ ! -f "$PROGDIR/old" ] || [ ! -x "$PROGDIR/old" ]; then
	echo "PROGDIR/old is missing or not executable: $PROGDIR/old" >&2
	exit 2
fi
RAN=0
NOTRUN=0

# progs NAME...: the programs a case runs with, "old" first.
progs() {
	echo old
	if [ "$MODE" = all ]; then
		[ $# -eq 0 ] || printf '%s\n' "$@"
	fi
	return 0
}

# runnable PROGRAM LABEL: true when PROGDIR/PROGRAM can be started; else prints
# a NOT RUN line, counts it and returns 1.
runnable() {
	if [ -f "$PROGDIR/$1" ] && [ -x "$PROGDIR/$1" ]; then
		return 0
	fi
	printf 'NOT RUN | %s | program %s is missing in %s (build it from the branch of that name, see the header of the script)\n' "$2" "$1" "$PROGDIR"
	NOTRUN=$((NOTRUN + 1))
	return 1
}

# counted EXITCODE LABEL: counts one finished run; 126 and 127 mean the program
# could not be started, which is a case that did not run.
counted() {
	case $1 in
	126 | 127)
		printf 'NOT RUN | %s | the program could not be started (exit %s)\n' "$2" "$1"
		NOTRUN=$((NOTRUN + 1))
		;;
	*)
		RAN=$((RAN + 1))
		;;
	esac
}

# finish: last line of every script and its exit status.
finish() {
	echo "summary: mode $MODE, runs $RAN, not run $NOTRUN"
	if [ "$MODE" = main ]; then
		echo "mode main: the comparison with the builds of other branches was not run"
	fi
	[ "$RAN" -gt 0 ] && [ "$NOTRUN" -eq 0 ]
}
