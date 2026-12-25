# page-answers: do the answers shown on the compare page and the home page come out of the program?
Run `bash selftest.sh` first: it proves the checker on canned outputs and needs nothing else.
`bash build.sh DIR COMMIT` builds the program at a public commit (40 hex digits) into DIR/prufyx; it stops if DIR/src exists.
`HELM=PATH KUSTOMIZE=PATH CHARTS=DIR bash run.sh PROGRAM OUTDIR` runs 12 cases (OUTDIR new or empty; needs network for public charts). No tool has a default; a missing one stops the run with the usage line.
CHARTS is a folder with the charts `prometheus`, `thanos`, `argocd` and `vault` (example 3; they are not in this folder).
Per case, OUTDIR/<id>/ keeps cmd.txt, exit.txt, out.txt (full output) and err.txt. One line per case: `<id> GREEN`, or `<id> RED <first missing line>`. A case that cannot run is RED. Exit 0 only when all are GREEN.
expect/<id>.txt holds the lines the page shows. Each must be a whole line of the output, in that order; a line that is only `...` is a gap, a line with `...` inside must begin and end as shown; a line that starts with `~~` continues the line before it (the page wraps it), and the joined line is compared whole (check.awk). Every missing line is named.
expect/<id>.exit is the exit code the page names; .has is text that must appear, .absent text that must not (claims the page makes in prose).
inputs/ holds the files of the examples; c2 and c4a use the chart defaults, versions are pinned in run.sh.
h1, h2 and h2b are the home page answers; the page shows no command, so run.sh states the one it uses. The result is a hint, not proof.
