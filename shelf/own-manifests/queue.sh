#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Take steps from queue.txt, first line not done yet, one at a time: queue.sh WORKDIR
# A line is "<steps file> <step>"; the line "end" stops the loop. The clone is updated before each pick.
set -u
work="$1"; own="$work/src/shelf/own-manifests"
touch "$work/out/done.txt"
while true; do
  git -C "$work/src" pull -q --ff-only
  next=""
  while read -r file step; do
    [ "$file" = end ] && { next=end; break; }
    grep -qx -- "$step" "$work/out/done.txt" || { next="$file $step"; break; }
  done < "$own/queue.txt"
  case "$next" in
    end) echo "queue finished"; break ;;
    "") sleep 30 ;;
    *) read -r file step <<<"$next"
       LANE="$work/lane" bash "$own/run.sh" "$own/$file" "$work/out" "$step"
       echo "$step" >> "$work/out/done.txt" ;;
  esac
done
