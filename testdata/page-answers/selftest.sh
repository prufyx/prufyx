#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# bash selftest.sh: proves the checker (judge.sh and check.awk) on canned outputs, and proves that run.sh ends RED whenever
# a case cannot run or does not match (fake program, fake helm and fake kustomize written here). No real program, helm,
# kustomize, chart or network is needed. Each case must come out as written below; exit 0 only when all do.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)" || exit 2
T="$(mktemp -d)" || exit 2
trap 'rm -rf "$T"' EXIT
bad=0
ok() { echo "ok   $1"; }
fail() { echo "FAIL $1"; bad=$((bad + 1)); }
contains() { case "$1" in *"$2"*) return 0 ;; *) return 1 ;; esac; }

# ---- the judge on canned outputs (cases/ and expect/ in this folder)
try() { # case-id expect-id want-status want-text
  local out rc
  out="$(bash "$HERE/judge.sh" "$1" "$HERE/selftest/cases/$1" "$HERE/selftest/expect" "$2")"; rc=$?
  if [ "$rc" = "$3" ] && contains "$out" "$4"; then
    echo "ok   $1: $out"
  else
    echo "FAIL $1: wanted status $3 with \"$4\", got status $rc: $out"; bad=$((bad + 1))
  fi
}
try right base 0 "right GREEN"
try missing base 1 "RED MISSING:   do: put it back now"
try order base 1 "RED MISSING: Findings:"
try partial base 1 "RED MISSING: Verdict: UNKNOWN. 1 of 2 NOT checked."
try exit base 1 "RED exit 10, shown 11"
try forbidden forbid 1 "RED PRESENT, the page says it is not: FORBIDDEN"
try wrap wrap 0 "wrap GREEN"
try wrapbad wrap 1 "RED MISSING: - do: first part of a long line, second part of it third part ..."
try allmissing base 1 "MISSING:   do: put it back now"
try allmissing base 1 "RED MISSING: - BLOCKED: thing, field x ... y"
try nofolder base 1 "RED could not run"

# ---- the judge with generated cases: a checker or a result that gives no clear yes must be RED
mkdir -p "$T/cases/emptyout" "$T/cases/noexit" "$T/cases/emptyexit" "$T/cases/badexit" "$T/expect"
: > "$T/cases/emptyout/out.txt"; echo 0 > "$T/cases/emptyout/exit.txt"
echo "something" > "$T/cases/noexit/out.txt"
echo "something" > "$T/cases/emptyexit/out.txt"; : > "$T/cases/emptyexit/exit.txt"
echo "something" > "$T/cases/badexit/out.txt"; echo "zero" > "$T/cases/badexit/exit.txt"
echo 0 > "$T/expect/gen.exit"; echo "FORBIDDEN" > "$T/expect/gen.absent"
echo 0 > "$T/expect/blank.exit"; : > "$T/expect/blank.txt"
echo 0 > "$T/expect/blankhas.exit"; : > "$T/expect/blankhas.has"
gen() { # case expect want-text
  local out rc
  out="$(bash "$HERE/judge.sh" "$1" "$T/cases/$1" "$T/expect" "$2")"; rc=$?
  if [ "$rc" = 1 ] && contains "$out" "$3"; then ok "$1/$2: $out"; else fail "$1/$2: wanted RED with \"$3\", got status $rc: $out"; fi
}
gen emptyout gen "RED empty output"
gen noexit gen "RED could not run"
gen emptyexit gen "RED no numeric exit code"
gen badexit gen "RED no numeric exit code"
mkdir -p "$T/cases/one"; echo "something" > "$T/cases/one/out.txt"; echo 0 > "$T/cases/one/exit.txt"
gen one blank "RED MISSING: (the expected file holds no line to check)"
gen one blankhas "RED the expected file holds no line"
echo 0 > "$T/expect/onlyexit.exit"
gen one onlyexit "RED no expected content: none of"
printf '  \n\t\n' > "$T/expect/blankws.has"; echo 0 > "$T/expect/blankws.exit"
gen one blankws "RED the expected file holds no line"
echo 0 > "$T/expect/blankabs.exit"; : > "$T/expect/blankabs.absent"
gen one blankabs "RED the expected file holds no line"

mkdir -p "$T/awk-silent" "$T/awk-okexit1" "$T/awk-dead"
printf '%s\n' '#!/bin/sh' 'exit 0' > "$T/awk-silent/awk"
printf '%s\n' '#!/bin/sh' 'echo OK' 'exit 1' > "$T/awk-okexit1/awk"
printf '%s\n' '#!/bin/sh' 'exit 127' > "$T/awk-dead/awk"
chmod +x "$T/awk-silent/awk" "$T/awk-okexit1/awk" "$T/awk-dead/awk"
tryp() { # fake-awk-dir want-text
  local out rc
  out="$(PATH="$T/$1:$PATH" bash "$HERE/judge.sh" right "$HERE/selftest/cases/right" "$HERE/selftest/expect" base)"; rc=$?
  if [ "$rc" = 1 ] && contains "$out" "$2"; then ok "right with $1: $out"; else fail "right with $1: wanted RED with \"$2\", got status $rc: $out"; fi
}
tryp awk-silent "RED the checker gave no answer"
tryp awk-okexit1 "RED the checker said OK but exited 1"
tryp awk-dead "RED the checker gave no answer (exit 127)"

# ---- run.sh with a fake program, fake helm and fake kustomize
F="$T/fake"
mkdir -p "$F/expect" "$F/charts/prometheus" "$F/charts/thanos" "$F/charts/argocd" "$F/charts/vault"
for id in c1 c1b c2 c3a c3b c3c1 c3c2 c4a c4b h1 h2 h2b; do
  echo 0 > "$F/expect/$id.exit"
  echo "fake-ok $id" > "$F/expect/$id.txt"
done
cat > "$F/prog" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  version) echo "fake 0"; exit 0 ;;
  compare) if [ "${2:-}" = "--help" ]; then [ "${FAKE_PROG:-ok}" = nocompare ] && exit 2; exit 0; fi ;;
esac
id="$(basename "$PWD")"
case "${FAKE_PROG:-ok}" in
  ok) echo "fake-ok $id"; exit 0 ;;
  badexit) echo "fake-ok $id"; exit 3 ;;
  empty) exit 0 ;;
  wrongline) echo "other $id"; exit 0 ;;
  kill) kill -KILL $$ ;;
  hang) exec sleep 30 ;;
esac
exit 9
EOF
cat > "$F/helm" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  version) echo "v0"; exit 0 ;;
  pull)
    [ "${FAKE_HELM:-ok}" = pullfail ] && exit 1
    chart="$2"; ver=""
    while [ $# -gt 0 ]; do [ "$1" = "--version" ] && ver="$2"; shift; done
    [ "${FAKE_HELM:-ok}" = pullnofile ] && exit 0
    echo data > "$chart-$ver.tgz"; exit 0 ;;
  template)
    [ "${FAKE_HELM:-ok}" = fail ] && exit 1
    [ "${FAKE_HELM:-ok}" = empty ] && exit 0
    echo "kind: Fake"; exit 0 ;;
esac
exit 9
EOF
cat > "$F/kust" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  version) echo "v0"; exit 0 ;;
  build)
    [ "${FAKE_KUST:-ok}" = fail ] && exit 1
    [ "${FAKE_KUST:-ok}" = empty ] && exit 0
    echo "kind: Fake"; exit 0 ;;
esac
exit 9
EOF
chmod +x "$F/prog" "$F/helm" "$F/kust"

LAST=""
drive() { # label want-status env-assignment...
  local label="$1" want="$2" rc; shift 2
  LAST="$(env EXPECT_DIR="$F/expect" CASE_TIMEOUT=1 HELM_TIMEOUT=5 HELM="$F/helm" KUSTOMIZE="$F/kust" CHARTS="$F/charts" "$@" \
    bash "$HERE/run.sh" "$F/prog" "$T/out-$label" 2>&1)"; rc=$?
  if [ "$rc" = "$want" ]; then ok "run.sh $label: exit $rc"; else fail "run.sh $label: wanted exit $want, got $rc"; fi
}
has() { # label text: the last run printed the text
  if contains "$LAST" "$2"; then ok "run.sh $1 prints: $2"; else fail "run.sh $1 does not print: $2"; fi
}
drive control 0 FAKE_PROG=ok
has control "red cases: 0 of 12"
has control "c4b GREEN"
drive helm-fails 1 FAKE_HELM=fail
has helm-fails "c2 RED could not run: helm"
has helm-fails "c3a RED could not run: helm"
has helm-fails "c4a RED could not run: helm"
has helm-fails "c1 GREEN"
drive helm-empty 1 FAKE_HELM=empty
has helm-empty "c2 RED could not run: helm"
has helm-empty "gave an empty"
drive pull-fails 1 FAKE_HELM=pullfail
has pull-fails "c2 RED could not run: helm pull"
has pull-fails "c4a RED could not run: helm pull"
drive pull-no-file 1 FAKE_HELM=pullnofile
has pull-no-file "c2 RED could not run: helm pull"
has pull-no-file "left no"
drive kustomize-fails 1 FAKE_KUST=fail
has kustomize-fails "c4b RED could not run"
drive kustomize-empty 1 FAKE_KUST=empty
has kustomize-empty "c4b RED could not run"
drive program-killed 1 FAKE_PROG=kill
has program-killed "c1 RED exit 137, shown 0"
drive program-timeout 1 FAKE_PROG=hang
has program-timeout "c1 RED exit 124, shown 0"
drive program-wrong-exit 1 FAKE_PROG=badexit
has program-wrong-exit "c1 RED exit 3, shown 0"
drive program-silent 1 FAKE_PROG=empty
has program-silent "c1 RED empty output"
drive program-wrong-text 1 FAKE_PROG=wrongline
has program-wrong-text "c1 RED MISSING: fake-ok c1"
mkdir -p "$T/cp-fails" "$T/chmod-fails"
printf '%s\n' '#!/bin/sh' 'exit 1' > "$T/cp-fails/cp"
printf '%s\n' '#!/bin/sh' 'exit 1' > "$T/chmod-fails/chmod"
chmod +x "$T/cp-fails/cp" "$T/chmod-fails/chmod"
drive cp-fails 1 PATH="$T/cp-fails:$PATH"
has cp-fails "c1 RED could not run: cp"
has cp-fails "c1b RED could not run: cp"
has cp-fails "c2 RED could not run: cp"
has cp-fails "c4a RED could not run: cp"
has cp-fails "c4b RED could not run: cp"
has cp-fails "h1 RED could not run: cp"
has cp-fails "h2 RED could not run: cp"
has cp-fails "h2b RED could not run: cp"
drive chmod-fails 1 PATH="$T/chmod-fails:$PATH"
has chmod-fails "c1 RED could not run: chmod"
has chmod-fails "c2 RED could not run: chmod"
has chmod-fails "c3a RED could not run: chmod"
has chmod-fails "c4a RED could not run: chmod"
has chmod-fails "c4b RED could not run: chmod"
has chmod-fails "h1 RED could not run: chmod"
has chmod-fails "h2b RED could not run: chmod"
drive no-compare 2 FAKE_PROG=nocompare
has no-compare "no 'compare' command"
drive no-helm 2 HELM=/nonexistent/helm
has no-helm "not an executable file: /nonexistent/helm"
drive no-kustomize 2 KUSTOMIZE=/nonexistent/kustomize
has no-kustomize "not an executable file: /nonexistent/kustomize"
drive no-charts 2 CHARTS=/nonexistent/charts
has no-charts "CHARTS is not a folder: /nonexistent/charts"

echo "selftest: $bad failed"
[ "$bad" -eq 0 ]
