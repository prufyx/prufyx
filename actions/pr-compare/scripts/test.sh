#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests for the pull-request compare action: exit-code precedence, input
# validation, comment text and the pinned install. No network, no release.
# Run: bash actions/pr-compare/scripts/test.sh
# (also run by the Go test in cli/internal/actionscript).
set -u
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
lib="$here/lib.sh"
install="$here/../../../scripts/action/install.sh"
root="$(mktemp -d "${TMPDIR:-/tmp}/prufyx-pr-compare-test.XXXXXX")"
trap 'rm -rf "$root"' EXIT
fails=0
n=0
T="$(printf '\t')"

ok() { n=$((n + 1)); printf 'ok   %s\n' "$1"; }
bad() { n=$((n + 1)); fails=$((fails + 1)); printf 'FAIL %s: %s\n' "$1" "$2"; }
eq() { # name got want
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi
}

# fn runs one library function in a fresh shell and sets RC, OUT and ERR.
fn() {
  RC=0
  OUT="$(bash -c '. "$1"; shift; "$@"' _ "$lib" "$@" 2>"$root/err")" || RC=$?
  ERR="$(cat "$root/err")"
}

# --- exit-code precedence: 4, 3, 1, 2, 0 -------------------------------------
# pick_exit INTEGRITY INPUT BLOCKED UNKNOWN (counts)
pe() { fn pick_exit "$@"; eq "pick_exit $* = $WANT" "$OUT/$RC" "$WANT/0"; }
WANT=0 pe 0 0 0 0
WANT=2 pe 0 0 0 1
WANT=2 pe 0 0 0 7
WANT=1 pe 0 0 1 0
WANT=1 pe 0 0 1 3
WANT=3 pe 0 1 0 0
WANT=3 pe 0 1 2 2
WANT=4 pe 1 0 0 0
WANT=4 pe 1 1 1 1
fn pick_exit 0 0 x 0
if [ "$RC" -ne 0 ] && [ -z "$OUT" ]; then ok "pick_exit refuses a non-number"; else bad "pick_exit non-number" "rc=$RC out='$OUT'"; fi
fn pick_exit 0 0 0
if [ "$RC" -ne 0 ] && [ -z "$OUT" ]; then ok "pick_exit refuses missing arguments"; else bad "pick_exit missing" "rc=$RC out='$OUT'"; fi

# should_fail CODE FAIL_ON_UNKNOWN: exit 0 when the step must fail.
sf() { fn should_fail "$1" "$2"; eq "should_fail $1 $2 = $3" "$RC" "$3"; }
sf 0 true 1
sf 1 true 0
sf 1 false 0
sf 2 true 0
sf 2 false 1
sf 3 false 0
sf 4 false 0
sf 7 false 0
sf "" false 0
sf 2 maybe 0

# --- input validation -----------------------------------------------------------
sha1="1111111111111111111111111111111111111111"
sha2="2222222222222222222222222222222222222222"
vi() { # NAME EXPECTED-RC FRAGMENT [VAR=VALUE ...]
  local name="$1" want="$2" frag="$3"; shift 3
  RC=0
  ERR="$(env -i PATH="$PATH" PRUFYX_IN_VERSION=v0.1.0 PRUFYX_IN_BASE_REF="$sha1" PRUFYX_IN_HEAD_REF="$sha2" \
    PRUFYX_IN_POLICY=default PRUFYX_IN_KNOWLEDGE_REVISION=kr-2026-12-20-a PRUFYX_IN_OFFLINE=true \
    PRUFYX_IN_COMMENT=false PRUFYX_IN_FAIL_ON_UNKNOWN=true PRUFYX_IN_REPORT_PATH=prufyx-report.json \
    "$@" bash -c '. "$1"; validate_inputs' _ "$lib" 2>&1 >/dev/null)" || RC=$?
  if [ "$RC" != "$want" ]; then bad "$name" "rc=$RC want $want: $ERR"; return; fi
  if [ -n "$frag" ] && ! grep -qF -- "$frag" <<<"$ERR"; then bad "$name" "message lacks '$frag': $ERR"; return; fi
  ok "$name"
}
vi "valid inputs" 0 ""
vi "valid with optional inputs" 0 "" PRUFYX_IN_COMMENT=true PRUFYX_IN_FAIL_ON_UNKNOWN=false \
  "PRUFYX_IN_REPOSITORY_MAP=example-repo=https://charts.example.org" \
  "PRUFYX_IN_CHART_REFERENCE=kubernetes/apps/example/values.yaml=example-chart@3.2.0" \
  PRUFYX_IN_IGNORE_PATHS=docs/** PRUFYX_IN_CHART_CACHE_PATH=.prufyx/charts
vi "version missing" 3 "version" PRUFYX_IN_VERSION=
vi "version latest" 3 "version" PRUFYX_IN_VERSION=latest
vi "version source" 3 "version" PRUFYX_IN_VERSION=source
vi "base-ref missing" 3 "base-ref" PRUFYX_IN_BASE_REF=
vi "head-ref missing" 3 "head-ref" PRUFYX_IN_HEAD_REF=
vi "base-ref not a commit digest" 3 "base-ref" PRUFYX_IN_BASE_REF=main
vi "head-ref looks like an option" 3 "head-ref" PRUFYX_IN_HEAD_REF=--output=x
vi "knowledge-revision missing" 3 "knowledge-revision" PRUFYX_IN_KNOWLEDGE_REVISION=
vi "knowledge-revision latest" 3 "knowledge-revision" PRUFYX_IN_KNOWLEDGE_REVISION=latest
vi "knowledge-revision with a space" 3 "knowledge-revision" "PRUFYX_IN_KNOWLEDGE_REVISION=kr x"
vi "policy empty" 3 "policy" PRUFYX_IN_POLICY=
vi "policy with a newline" 3 "policy" "PRUFYX_IN_POLICY=a
b"
vi "offline false is not supported" 3 "offline" PRUFYX_IN_OFFLINE=false
vi "offline unknown value" 3 "offline" PRUFYX_IN_OFFLINE=yes
vi "comment unknown value" 3 "comment" PRUFYX_IN_COMMENT=yes
vi "fail-on-unknown unknown value" 3 "fail-on-unknown" PRUFYX_IN_FAIL_ON_UNKNOWN=maybe
vi "report-path leaves the workspace" 3 "report-path" PRUFYX_IN_REPORT_PATH=../x.json
vi "report-path absolute" 3 "report-path" PRUFYX_IN_REPORT_PATH=/tmp/x.json
vi "report-path empty" 3 "report-path" PRUFYX_IN_REPORT_PATH=
vi "chart-cache-path leaves the workspace" 3 "chart-cache-path" PRUFYX_IN_CHART_CACHE_PATH=a/../../b
vi "repository-map plain http" 3 "repository-map" PRUFYX_IN_REPOSITORY_MAP=r=http://charts.example.org
vi "repository-map with credentials" 3 "repository-map" PRUFYX_IN_REPOSITORY_MAP=r=https://user:pw@charts.example.org
vi "repository-map without a name" 3 "repository-map" PRUFYX_IN_REPOSITORY_MAP=https://charts.example.org
vi "chart-reference without a version" 3 "chart-reference" PRUFYX_IN_CHART_REFERENCE=values.yaml=example-chart
vi "chart-reference path leaves the checkout" 3 "chart-reference" PRUFYX_IN_CHART_REFERENCE=../values.yaml=example-chart@1.0.0
vi "ignore-paths leaves the checkout" 3 "ignore-paths" PRUFYX_IN_IGNORE_PATHS=../secrets/**

# --- which changed files are recognised ------------------------------------------
cl() { # name path content want
  printf '%s' "$3" >"$root/content"
  fn classify_path "$2" "$root/content"
  eq "classify $1" "$OUT/$RC" "$4/0"
}
cl "Chart.yaml" charts/a/Chart.yaml "apiVersion: v2" chart-yaml
cl "kustomization.yaml" k/kustomization.yaml "resources: []" kustomization
cl "values file" charts/a/values.yaml "a: 1" values
cl "values file, other name" charts/a/values-prod.yml "a: 1" values
cl "HelmRelease" k/hr.yaml $'apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\n' helmrelease
cl "OCIRepository" k/oci.yaml $'kind: OCIRepository\n' ocirepository
cl "HelmRepository" k/repo.yaml $'kind: HelmRepository\n' helmrepository
cl "Application" k/app.yaml $'kind: Application\n' application
cl "ApplicationSet" k/appset.yaml $'kind: ApplicationSet\n' applicationset
cl "kind with a longer name" k/x.yaml $'kind: ApplicationSetX\n' unrecognised
cl "ConfigMap" k/cm.yaml $'kind: ConfigMap\n' unrecognised
cl "markdown" docs/README.md "# title" unrecognised
cl "empty yaml" k/empty.yaml "" unrecognised

# --- the one comment text ---------------------------------------------------------
# render_comment CODE FINDINGS_FILE; context from PRUFYX_POLICY,
# PRUFYX_KNOWLEDGE_REVISION, PRUFYX_CURRENT_DIGEST, PRUFYX_PROPOSED_DIGEST,
# PRUFYX_ERROR_MESSAGE. Findings are tab separated lines:
#   PASS     file  scope
#   BLOCKED  file  finding
#   UNKNOWN  file  changed  missing input  next bounded action
rc_() { # code file [VAR=VALUE ...]
  local code="$1" f="$2"; shift 2
  RC=0
  OUT="$(env -i PATH="$PATH" PRUFYX_POLICY=default PRUFYX_KNOWLEDGE_REVISION=kr-2026-12-20-a \
    PRUFYX_CURRENT_DIGEST=1111aaaa PRUFYX_PROPOSED_DIGEST=2222bbbb "$@" \
    bash -c '. "$1"; render_comment "$2" "$3"' _ "$lib" "$code" "$f" 2>"$root/err")" || RC=$?
  ERR="$(cat "$root/err")"
}
has() { # name text
  if grep -qF -- "$2" <<<"$OUT"; then ok "$1"; else bad "$1" "lacks '$2' in: $OUT"; fi
}
lacks() {
  if grep -qiF -- "$2" <<<"$OUT"; then bad "$1" "has '$2' in: $OUT"; else ok "$1"; fi
}
marker='<!-- prufyx-action:v1 -->'
first() { printf '%s' "$OUT" | head -1; }

printf 'PASS\tk/apps/release.yaml\tchart example-chart 1.4.2 -> 1.4.3\n' >"$root/pass.tsv"
rc_ 0 "$root/pass.tsv"
eq "pass: renders" "$RC" 0
eq "pass: marker is the first line" "$(first)" "$marker"
has "pass: scoped header" "PASS (scoped). 1 changed file compared; 0 blockers, 0 unknowns."
has "pass: scope names the file" "k/apps/release.yaml"
has "pass: policy and revision" "Policy: default. Knowledge revision: kr-2026-12-20-a."
has "pass: says what it does not cover" "What this does not cover:"
has "pass: not a statement of safety everywhere" "not a statement that the change is safe everywhere"
has "pass: replay digests" "Replay: current bundle sha256:1111aaaa, proposed bundle sha256:2222bbbb."
has "pass: no change made" "Prufyx made no change to your repository or cluster. Apply stays with you."
lacks "pass: never says approved" "approved"
lacks "pass: never says safe to merge" "safe to merge"
lacks "pass: never says no issues" "no issues found"

: >"$root/none.tsv"
rc_ 0 "$root/none.tsv"
eq "nothing to compare: renders" "$RC" 0
has "nothing to compare: says so" "nothing to compare"

rc_ 0 "$root/pass.tsv" PRUFYX_PROPOSED_DIGEST=
has "pass: missing proposed digest is named" "(proposed bundle not built: input missing)"

printf 'BLOCKED\tk/op/release.yaml\texample-operator 2.3.0 -> 2.5.0: values set webhook.enabled true; needs CRD v1beta2\n' >"$root/blocked.tsv"
rc_ 1 "$root/blocked.tsv"
eq "blocked: renders" "$RC" 0
eq "blocked: marker is the first line" "$(first)" "$marker"
has "blocked: header" "BLOCKED. 1 verified blocker, 0 unknowns. Do not merge until it is resolved."
has "blocked: finding is named" "Finding 1: k/op/release.yaml"
has "blocked: finding text" "needs CRD v1beta2"
lacks "blocked: no pass header" "PASS (scoped)"

printf 'UNKNOWN\tk/a/release.yaml\tchart example-chart 3.1.0 -> 3.2.0\tthe repository object named by this release (HelmRepository "example-repo")\tadd the HelmRepository file to the checkout, or set repository-map, then re-run\n' >"$root/unknown.tsv"
rc_ 2 "$root/unknown.tsv"
eq "unknown: renders" "$RC" 0
eq "unknown: marker is the first line" "$(first)" "$marker"
has "unknown: header" "UNKNOWN. 0 blockers found, 1 claim could not be checked. This is not a pass."
has "unknown: names the file" "Unknown 1: k/a/release.yaml"
has "unknown: names the missing input" "Missing input: the repository object named by this release"
has "unknown: names the next bounded action" "Next bounded action: add the HelmRepository file"
has "unknown: nothing nearby" "Nothing nearby was used to fill the gap. The exit code of this step is 2."
if grep -q 'PASS' <<<"$OUT"; then bad "unknown: no PASS word" "$OUT"; else ok "unknown: no PASS word"; fi
lacks "unknown: never probably fine" "probably fine"

# Missing-input text: an unknown without its missing input or next action is refused.
printf 'UNKNOWN\tk/a/release.yaml\tchart x 1 -> 2\t\tadd the file\n' >"$root/u-nomissing.tsv"
rc_ 2 "$root/u-nomissing.tsv"
if [ "$RC" -ne 0 ]; then ok "unknown without a missing input is refused"; else bad "unknown without a missing input" "$OUT"; fi
printf 'UNKNOWN\tk/a/release.yaml\tchart x 1 -> 2\tthe repository object\t\n' >"$root/u-nonext.tsv"
rc_ 2 "$root/u-nonext.tsv"
if [ "$RC" -ne 0 ]; then ok "unknown without a next action is refused"; else bad "unknown without a next action" "$OUT"; fi

# Blockers win over unknowns; both are listed.
cat "$root/blocked.tsv" "$root/unknown.tsv" >"$root/both.tsv"
rc_ 1 "$root/both.tsv"
has "blocked and unknown: header counts both" "BLOCKED. 1 verified blocker, 1 unknown."
has "blocked and unknown: lists the unknown too" "Unknown 1: k/a/release.yaml"

# Exit code and findings must agree.
rc_ 0 "$root/blocked.tsv"; if [ "$RC" -ne 0 ]; then ok "code 0 with a blocker is refused"; else bad "code 0 with blocker" "$OUT"; fi
rc_ 0 "$root/unknown.tsv"; if [ "$RC" -ne 0 ]; then ok "code 0 with an unknown is refused"; else bad "code 0 with unknown" "$OUT"; fi
rc_ 1 "$root/unknown.tsv"; if [ "$RC" -ne 0 ]; then ok "code 1 without a blocker is refused"; else bad "code 1 no blocker" "$OUT"; fi
rc_ 2 "$root/none.tsv"; if [ "$RC" -ne 0 ]; then ok "code 2 without an unknown is refused"; else bad "code 2 no unknown" "$OUT"; fi
rc_ 5 "$root/none.tsv"; if [ "$RC" -ne 0 ]; then ok "code 5 is refused"; else bad "code 5" "$OUT"; fi
printf 'WHATEVER\tf\tx\n' >"$root/junk.tsv"
rc_ 0 "$root/junk.tsv"; if [ "$RC" -ne 0 ]; then ok "unknown record type is refused"; else bad "junk record" "$OUT"; fi

# Exit 3 and 4: one error line, no result heading.
for code in 3 4; do
  rc_ "$code" "$root/none.tsv" PRUFYX_ERROR_MESSAGE="input 'base-ref' is missing"
  eq "exit $code: renders" "$RC" 0
  eq "exit $code: marker is the first line" "$(first)" "$marker"
  has "exit $code: one error line" "ERROR (exit $code): input 'base-ref' is missing"
  for w in "PASS" "BLOCKED" "UNKNOWN"; do
    if grep -q "$w" <<<"$OUT"; then bad "exit $code: no $w heading" "$OUT"; else ok "exit $code: no $w heading"; fi
  done
done
rc_ 3 "$root/none.tsv" PRUFYX_ERROR_MESSAGE=
if [ "$RC" -ne 0 ]; then ok "exit 3 without a message is refused"; else bad "exit 3 no message" "$OUT"; fi

# Hostile file name: the marker appears once and no markup survives.
printf 'UNKNOWN\tk/a<!-- x -->b.yaml\tc\tm\tn\n' >"$root/host.tsv"
rc_ 2 "$root/host.tsv"
eq "hostile name: marker appears once" "$(grep -c '<!--' <<<"$OUT")" 1

# --- pinned install: integrity error is exit 4 ------------------------------------
mkdir -p "$root/bin" "$root/serve" "$root/temp" "$root/pkg/prufyx_v0.1.0_linux_amd64"
printf '#!/bin/sh\n' >"$root/pkg/prufyx_v0.1.0_linux_amd64/prufyx"; chmod +x "$root/pkg/prufyx_v0.1.0_linux_amd64/prufyx"
tar -C "$root/pkg" -czf "$root/serve/prufyx_v0.1.0_linux_amd64.tar.gz" prufyx_v0.1.0_linux_amd64
printf '%s  prufyx_v0.1.0_linux_amd64.tar.gz\n' "$(printf '0%.0s' $(seq 64))" >"$root/serve/SHA256SUMS"
printf '#!/usr/bin/env bash\nwhile [ $# -gt 0 ]; do case "$1" in --output) out="$2"; shift 2;; --proto|--retry|--connect-timeout|--max-time) shift 2;; -*) shift;; *) url="$1"; shift;; esac; done\ncp "$FAKE_SERVE/$(basename "$url")" "$out"\n' >"$root/bin/curl"
chmod +x "$root/bin/curl"
RC=0
env -i PATH="$root/bin:$PATH" HOME="$root" RUNNER_TEMP="$root/temp" RUNNER_OS=Linux RUNNER_ARCH=X64 \
  FAKE_SERVE="$root/serve" PRUFYX_IN_VERSION=v0.1.0 PRUFYX_DIE_STATUS=4 \
  bash "$install" >"$root/install.log" 2>&1 || RC=$?
eq "install: checksum mismatch exits 4" "$RC" 4
if [ ! -e "$root/temp/prufyx-action/bin/prufyx" ]; then ok "install: nothing installed after a mismatch"; else bad "install" "binary present"; fi

printf '%s passed, %s failed\n' "$((n - fails))" "$fails"
[ "$fails" -eq 0 ]
