#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The GitHub step of `prufyx check-change`, off unless the action input
# check-change is true. It only writes the merge base and the head of the pull
# request into two folders, calls prufyx and puts the report into the job
# summary. No token is used and nothing is written to the pull request.
#
# prufyx exits 10 BLOCKED or 11 UNKNOWN; this script decides, by
# check-change-fail-on, whether the step fails. It never fails when nothing was
# compared, always fails on an API version the target does not serve, and always
# fails on an error.
set -euo pipefail
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
# shellcheck source=lib.sh
. "$here/lib.sh"

temp="${RUNNER_TEMP:?RUNNER_TEMP is not set}"
bin="$temp/prufyx-action/bin/prufyx"
prepare_workdir
work="$(mktemp -d "$temp/prufyx-action/change.XXXXXX")"

format="${PRUFYX_IN_FORMAT:-text}"
case "$format" in
  text) ext=txt ;;
  markdown) ext=md ;;
  json) ext=json ;;
  *) die "input 'check-change-format' must be text, markdown or json" ;;
esac
fail_on="${PRUFYX_IN_CHECK_FAIL_ON:-unknown}"
case "$fail_on" in
  blocked | unknown | none) ;;
  *) die "input 'check-change-fail-on' must be blocked, unknown or none" ;;
esac
flags=()
for pair in "cluster-matches-old=${PRUFYX_IN_CLUSTER_MATCHES_OLD:-false}" "redact=${PRUFYX_IN_REDACT:-false}"; do
  case "${pair#*=}" in
    true) flags+=("--${pair%%=*}") ;;
    false) ;;
    *) die "input 'check-change-cluster-matches-old' and 'redact' must be true or false" ;;
  esac
done

sha_re='^([0-9a-f]{40}|[0-9a-f]{64})$'
base="${PRUFYX_IN_BASE_SHA:-}"
head_sha="${PRUFYX_IN_HEAD_SHA:-}"
[[ "$base" =~ $sha_re && "$head_sha" =~ $sha_re ]] || die "check-change runs for a pull request only"
[ -x "$bin" ] || die "the prufyx binary is missing; the install step did not run"
gitdir="$(git rev-parse --absolute-git-dir 2>/dev/null)" || die "the repository is not checked out"
base="$(git merge-base "$base" "$head_sha" 2>/dev/null)" || die "the two commits cannot be read (check out with fetch-depth: 0)"

# A commit is written from its own index into an empty folder: the checkout of
# the pull request changes no byte of it.
folder() { # folder COMMIT DIR
  mkdir "$2"
  (
    cd "$2"
    export GIT_INDEX_FILE="$2.index"
    git --git-dir="$gitdir" --work-tree="$2" read-tree "$1" &&
      git --git-dir="$gitdir" --work-tree="$2" -c core.fsmonitor=false checkout-index --all --force
  ) >/dev/null 2>&1 || die "a commit cannot be written out (check out with fetch-depth: 0)"
}
folder "$base" "$work/before"
folder "$head_sha" "$work/after"

report="$work/prufyx-change-report.$ext"
set +e
"$bin" check-change --before "$work/before" --after "$work/after" \
  --to "${PRUFYX_IN_TO:-}" --from "${PRUFYX_IN_FROM:-}" \
  --distribution "${PRUFYX_IN_DISTRIBUTION:-}" --config "${PRUFYX_IN_CONFIG:-}" \
  --repository-url "${GITHUB_SERVER_URL:-}/${GITHUB_REPOSITORY:-}" --branch "${GITHUB_BASE_REF:-}" \
  --format "$format" \
  ${flags[@]+"${flags[@]}"} >"$report" 2>"$work/stderr.txt"
code=$?
set -e
rm -rf "$work/before" "$work/after"
if [ -s "$work/stderr.txt" ]; then emit_untrusted <"$work/stderr.txt" >&2; fi
[ -s "$report" ] || die "prufyx check-change gave no report (exit $code)"

emit_untrusted <"$report"
if [ -n "${GITHUB_OUTPUT:-}" ]; then printf 'check-change-report=%s\n' "$report" >>"$GITHUB_OUTPUT"; fi
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { printf '```text\n'; head -c 900000 "$report" | LC_ALL=C tr -d '`'; printf '```\n'; } >>"$GITHUB_STEP_SUMMARY"
fi
case "$code" in
  10 | 11) ;;
  *) die "prufyx check-change failed with exit code $code" ;;
esac
said() { grep -qxF "$1" "$work/stderr.txt"; }
if [ "$code" = 11 ] && said 'prufyx: nothing was compared'; then exit 0; fi
if ! said 'prufyx: the new side uses an API version the target does not serve'; then
  case "$fail_on:$code" in
    none:* | blocked:11)
      printf 'prufyx: note: exit %s does not fail this step (fail-on %s); this is not a PASS\n' "$code" "$fail_on"
      exit 0
      ;;
  esac
fi
die "prufyx check-change: exit $code"
