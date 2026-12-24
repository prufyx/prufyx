#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The GitHub step of `prufyx compare --before --after`, off unless the action
# input compare is true. It only writes the merge base and the head of the pull
# request into two folders, calls prufyx and puts the report into the job
# summary. No token is used and nothing is written to the pull request.
#
# compare-fail-on (blocked here) is given to prufyx as --fail-on: exit 10 and
# 11 fail the step, and 0 is accepted only with prufyx's note that this policy
# lowered the verdict, or that the change holds no upgrade step. When something
# was there to compare and was not, the step fails unless the policy is none.
# An API version the target does not serve, one commit on both sides and any
# error always fail the step.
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
  *) die "input 'compare-format' must be text, markdown or json" ;;
esac
fail_on="${PRUFYX_IN_CHECK_FAIL_ON:-blocked}"
case "$fail_on" in
  blocked | unknown | none) ;;
  *) die "input 'compare-fail-on' must be blocked, unknown or none" ;;
esac
flags=()
for pair in "cluster-matches-old=${PRUFYX_IN_CLUSTER_MATCHES_OLD:-false}" "redact=${PRUFYX_IN_REDACT:-false}"; do
  case "${pair#*=}" in
    true) flags+=("--${pair%%=*}") ;;
    false) ;;
    *) die "input 'compare-cluster-matches-old' and 'redact' must be true or false" ;;
  esac
done

sha_re='^([0-9a-f]{40}|[0-9a-f]{64})$'
base="${PRUFYX_IN_BASE_SHA:-}"
head_sha="${PRUFYX_IN_HEAD_SHA:-}"
[[ "$base" =~ $sha_re && "$head_sha" =~ $sha_re ]] || die "compare runs for a pull request only"
[ -x "$bin" ] || die "the prufyx binary is missing; the install step did not run"
gitdir="$(git rev-parse --absolute-git-dir 2>/dev/null)" || die "the repository is not checked out"
base="$(git merge-base "$base" "$head_sha" 2>/dev/null)" || die "the two commits cannot be read (check out with fetch-depth: 0)"
[ "$base" != "$head_sha" ] || die "before and after are the same commit; check the checkout step"

# A submodule would be written as an empty folder, so a change of one fails.
# .gitmodules of the change cannot hide it.
changed="$(git diff --raw --no-renames --ignore-submodules=none "$base" "$head_sha" -- 2>/dev/null)" || die "the two commits cannot be compared (check out with fetch-depth: 0)"
submodule_re=$'(^|\n):(160000 [0-7]{6}|[0-7]{6} 160000) '
[[ ! "$changed" =~ $submodule_re ]] || die "the change moves, adds or removes a submodule, which is not compared"

# A commit is written from its own index into an empty folder: the checkout of
# the pull request changes no byte of it. Attributes are read from the empty
# tree, so no .gitattributes of the change rewrites a file (git 2.41 or newer).
empty_tree="$(git hash-object -t tree /dev/null)" || die "git cannot name the empty tree"
folder() { # folder COMMIT DIR
  mkdir "$2"
  (
    cd "$2"
    export GIT_INDEX_FILE="$2.index"
    git --git-dir="$gitdir" --work-tree="$2" read-tree "$1" &&
      git --attr-source="$empty_tree" --git-dir="$gitdir" --work-tree="$2" -c core.fsmonitor=false -c core.attributesFile=/dev/null checkout-index --all --force
  ) >/dev/null 2>&1 || die "a commit cannot be written out (check out with fetch-depth: 0; git 2.41 or newer is needed)"
}
folder "$base" "$work/before"
folder "$head_sha" "$work/after"

report="$work/prufyx-change-report.$ext"
set +e
"$bin" compare --before "$work/before" --after "$work/after" \
  --to "${PRUFYX_IN_TO:-}" --from "${PRUFYX_IN_FROM:-}" \
  --distribution "${PRUFYX_IN_DISTRIBUTION:-}" --config "${PRUFYX_IN_CONFIG:-}" \
  --repository-url "${GITHUB_SERVER_URL:-}/${GITHUB_REPOSITORY:-}" --branch "${GITHUB_BASE_REF:-}" \
  --format "$format" --fail-on "$fail_on" \
  ${flags[@]+"${flags[@]}"} >"$report" 2>"$work/stderr.txt"
code=$?
set -e
rm -rf "$work/before" "$work/after"
if [ -s "$work/stderr.txt" ]; then emit_untrusted <"$work/stderr.txt" >&2; fi
[ -s "$report" ] || die "prufyx compare gave no report (exit $code)"

emit_untrusted <"$report"
if [ -n "${GITHUB_OUTPUT:-}" ]; then printf 'compare-report=%s\n' "$report" >>"$GITHUB_OUTPUT"; fi
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { printf '```text\n'; head -c 900000 "$report" | LC_ALL=C tr -d '`'; printf '```\n'; } >>"$GITHUB_STEP_SUMMARY"
fi
said() { grep -qxF "$1" "$work/stderr.txt"; }
lowered() { # lowered VERDICT CODE
  said "prufyx: note: verdict $1 (exit $2) reported as exit 0 by --fail-on $fail_on; this is not a PASS"
}
nothing='nothing was compared: see the reason and the next step above; the job fails because no check ran'
case "$code" in
  10 | 11)
    if said 'prufyx: nothing was compared'; then die "$nothing"; fi
    die "prufyx compare: exit $code"
    ;;
  0) ;;
  *) die "prufyx compare failed with exit code $code" ;;
esac
if said 'prufyx: the new side uses an API version the target does not serve'; then
  die "prufyx compare: exit 0 for an API version the target does not serve"
fi
if said 'prufyx: no upgrade step in this change; nothing was compared' && ! said 'prufyx: nothing was compared'; then exit 0; fi
if [ "$fail_on" != none ] && said 'prufyx: nothing was compared'; then die "$nothing"; fi
case "$fail_on" in
  blocked) lowered UNKNOWN 11 || die "prufyx compare: exit 0 without its reason" ;;
  none) lowered UNKNOWN 11 || lowered BLOCKED 10 || die "prufyx compare: exit 0 without its reason" ;;
  *) die "prufyx compare: exit 0 under fail-on $fail_on" ;;
esac
