# page-answers: do the answers shown on the compare page and the home page come out of the program?
Status: `run.sh` needs a program that has the command `compare`; with any other program it stops at once with exit 2 ("no 'compare' command"). No hosted workflow starts it; run it by hand.
Needs for `run.sh`: a built prufyx with `compare`, helm, kustomize, network for the public charts, and a folder CHARTS with the charts `prometheus`, `thanos`, `argocd` and `vault` (example 3; they are not in this folder).
Run `bash selftest.sh` first (about 30 s): it proves the checker on canned outputs and drives `run.sh` with a fake program, fake helm and fake kustomize, to show that every case that cannot run or does not match ends RED. It needs nothing else.
`bash build.sh DIR COMMIT` builds the program at a public commit (40 hex digits) into DIR/prufyx; it stops if DIR/src exists.
`HELM=PATH KUSTOMIZE=PATH CHARTS=DIR bash run.sh PROGRAM OUTDIR` runs 12 cases (OUTDIR new or empty). No tool has a default; a missing or non-executable PROGRAM, HELM or KUSTOMIZE, or a missing CHARTS folder, stops the run with exit 2.
Per case, OUTDIR/<id>/ keeps cmd.txt, exit.txt, out.txt (full output) and err.txt. One line per case: `<id> GREEN`, or `<id> RED <first missing line>`. A case that cannot run (also an empty helm result, a failed pull, a killed or timed-out program) is RED. Exit 0 only when all 12 cases were judged and all are GREEN.
expect/<id>.txt holds the lines the page shows. Each must be a whole line of the output, in that order; a line that is only `...` is a gap, a line with `...` inside must begin and end as shown; a line that starts with `~~` continues the line before it (the page wraps it), and the joined line is compared whole (check.awk). Every missing line is named.
expect/<id>.exit is the exit code the page names; .has is text that must appear, .absent text that must not (claims the page makes in prose).
inputs/ holds the files of the examples; c2 and c4a use the chart defaults, versions are pinned in run.sh.
h1, h2 and h2b are the home page answers; the page shows no command, so run.sh states the one it uses. The result is a hint, not proof.
This file claims no result of `run.sh`.
