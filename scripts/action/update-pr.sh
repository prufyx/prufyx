#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Answers an update pull request for the composite GitHub Action. Off unless
# the action input update-pr is true.
#
# The diff runs from the base commit to the pull request head; configuration
# and manifests are the base commit's bytes. The head is never checked out or
# read except as diff text. The answer goes to the job summary, the log and a
# step output; nothing is written to the pull request and no token is used.
# With update-render true, update-render.sh then renders both sides.
#
# Exit codes of `prufyx update-pr`: 0 pass, 10 BLOCKED, 11 UNKNOWN. UNKNOWN
# never fails the step; BLOCKED fails it unless fail-on is none; anything else
# always fails it.
set -euo pipefail
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
# shellcheck source=lib.sh
. "$here/lib.sh"

temp="${RUNNER_TEMP:?RUNNER_TEMP is not set}"
bin="$temp/prufyx-action/bin/prufyx"
prepare_workdir
work="$(mktemp -d "$temp/prufyx-action/update.XXXXXX")"
report="$work/answer.txt"

in_paths="${PRUFYX_IN_PATHS:-}"
in_config="${PRUFYX_IN_CONFIG:-}"
in_failon="${PRUFYX_IN_FAIL_ON:-blocked,unknown}"
base="${PRUFYX_IN_BASE_SHA:-}"
head_sha="${PRUFYX_IN_HEAD_SHA:-}"

inside() { # inside NAME VALUE: a relative path that stays inside the tree
  case "$2" in
    -* | /* | .. | ../* | */.. | */../*) die "input '$1' must be a relative path inside the repository" ;;
  esac
}
if has_control "$in_paths"; then die "input 'paths' has a control character"; fi
split_lines paths "$in_paths"
[ "${#paths[@]}" -gt 0 ] || die "input 'paths' is empty"
args=()
for p in "${paths[@]}"; do
  inside paths "$p"
  args+=(--path "$p")
done
if [ -n "$in_config" ]; then
  if has_control "$in_config" || [[ "$in_config" == *$'\n'* ]]; then die "input 'config' must be a single line without control characters"; fi
  inside config "$in_config"
  args+=(--config "$in_config")
fi
case "$in_failon" in
  none) fail_blocked=0 ;;
  blocked | unknown | blocked,unknown | unknown,blocked) fail_blocked=1 ;;
  *) die "input 'fail-on' must be none, blocked, unknown or blocked,unknown" ;;
esac
render="${PRUFYX_IN_UPDATE_RENDER:-false}"
case "$render" in
  true | false) ;;
  *) die "input 'update-render' must be true or false" ;;
esac

# finish VERDICT: the output, the log and the summary.
finish() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then printf 'update-verdict=%s\n' "$1" >>"$GITHUB_OUTPUT"; fi
  emit_untrusted <"$report"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    { printf '```text\n'; LC_ALL=C tr -d '`' <"$report"; printf '```\n'; } >>"$GITHUB_STEP_SUMMARY"
  fi
}
quiet() { # quiet REASON (fixed text): UNKNOWN, never a failure
  printf 'Prufyx update check: UNKNOWN: %s\n' "$1" >"$report"
  if [ "$render" = true ] && [ -n "${GITHUB_OUTPUT:-}" ]; then printf 'update-render-verdict=unknown\n' >>"$GITHUB_OUTPUT"; fi
  finish unknown
  exit 0
}

sha_re='^([0-9a-f]{40}|[0-9a-f]{64})$'
[[ "$base" =~ $sha_re && "$head_sha" =~ $sha_re ]] || quiet "this run is not for a pull request"
[ -x "$bin" ] || die "the prufyx binary is missing; the install step did not run"
gitdir="$(git rev-parse --absolute-git-dir 2>/dev/null)" || quiet "the repository is not checked out"

diff="$work/update.diff"
# head closes the pipe past the bound, so a failure here is not told apart.
git -c core.quotePath=true -c core.fsmonitor=false diff --no-color --no-ext-diff --no-textconv \
  --find-renames --unified=20 --src-prefix=a/ --dst-prefix=b/ "$base...$head_sha" -- 2>/dev/null \
  | head -c 262145 >"$diff" || quiet "the diff cannot be made or is too large (check out with fetch-depth: 0)"
[ -s "$diff" ] || quiet "no diff between base and head (check out with fetch-depth: 0)"
[ "$(wc -c <"$diff" | tr -d ' ')" -le 262144 ] || quiet "the diff is larger than the reader accepts"

# The base tree is written from its own index into an empty directory, so no
# attribute or file of the pull request's checkout changes a byte of it.
tree="$work/base"
mkdir "$tree"
(
  cd "$tree"
  export GIT_INDEX_FILE="$work/index"
  git --git-dir="$gitdir" --work-tree="$tree" read-tree "$base" &&
    git --git-dir="$gitdir" --work-tree="$tree" -c core.fsmonitor=false checkout-index --all --force
) >/dev/null 2>&1 || quiet "the base commit cannot be read (check out with fetch-depth: 0)"

for p in "${paths[@]}"; do
  [ -e "$tree/$p" ] || quiet "a path to check is not in the base commit"
  links="$(find "$tree/$p" -type l -print 2>/dev/null)" || quiet "the base files cannot be listed"
  [ -z "$links" ] || quiet "a symbolic link is among the base files to check"
done
# A link elsewhere in the tree could lead anywhere; none is followed.
find "$tree" -type l -delete || quiet "the base files cannot be listed"

set +e
"$bin" update-pr --diff "$diff" --root "$tree" "${args[@]}" >"$report" 2>"$work/stderr.txt"
code=$?
set -e
if [ -s "$work/stderr.txt" ]; then emit_untrusted <"$work/stderr.txt" >&2; fi

case "$code" in
  0) finish pass ;;
  10) finish blocked ;;
  11) finish unknown ;;
  *) die "prufyx update-pr failed with exit code $code" ;;
esac

render_code=0
if [ "$render" = true ]; then
  set +e
  bash "$here/update-render.sh" "$work"
  render_code=$?
  set -e
  case "$render_code" in
    0 | 10) ;;
    *) die "the render check failed with exit code $render_code" ;;
  esac
fi

if [ "$fail_blocked" = 1 ] && { [ "$code" = 10 ] || [ "$render_code" = 10 ]; }; then
  die "prufyx found problems with this update (exit 10)"
fi
