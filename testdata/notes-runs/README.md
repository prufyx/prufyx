# notes-runs: scan and check cases behind release-note statements
Each case runs `prufyx scan` or `prufyx check` on a small hand-written input in `in/` and prints one line per run: case, program, policy, exit code, first answer line, number of PASS lines and of "upgrade order limit" lines. The lines are a record to read; no script holds them against an expected answer.
Needs: a built prufyx per name in one folder PROGDIR (`old` must exist), bash, git and Go for `build4.sh`. No network, no helm, no kustomize, no charts: the knowledge is the embedded one.
Build `old` from main (the commit you test):
`bash build4.sh CLONE PROGDIR WORKDIR old=origin/main`
Self-contained run, only the program `old`, for example the build of main:
`bash run.sh PROGDIR main` (likewise run2.sh, run3.sh, run4.sh)
Comparison run: `bash run.sh PROGDIR all` also needs one build per branch named in the header of the script (removed-things-blocked, scan-nothing-read, asked-flags, upstream-limits-etcd, scan-limit-named, family-pass-limits, family-base, projchecks, family, join). Then `old` is the build of the release the notes compare against. Build with `bash build4.sh CLONE PROGDIR WORKDIR name=ref ...`.
Mode `main` runs the cases with `old` alone and says so on the last line; it does not run the comparison with a branch.
Exit code: 0 only when every run started and at least one ran. A missing program (`NOT RUN` line), a program that cannot start (exit 126 or 127) or an empty PROGDIR/old ends red (1 or 2). A missing tool is never green.
The `run*.sh` scripts copy their inputs into a temporary folder, because the programs accept only inputs that no other user can write. The XDG folders point there as well; nothing is written outside it.
Files: `lib.sh` (shared checks), `run.sh` (exit-code table and the cases of the notes, scan and check), `run2.sh` (etcd, Ceph, Strimzi on two clocks), `run3.sh` (etcd below 3.6.11, Strimzi pass vector), `run4.sh` (project checks, KEDA, Volcano, Strimzi, joined limits), `build4.sh`, `in/`.
