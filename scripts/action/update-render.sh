#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Renders both sides of an update pull request with the runner's own helm and
# hands the two renders to `prufyx compare`. For a raw manifest no helm runs:
# the two sides are the files `prufyx update-render-plan` wrote. Called by
# update-pr.sh when the action input update-render is true; off by default.
#
# Argument: the work directory of update-pr.sh, holding update.diff and base/,
# the files of the base commit. helm gets only those files, the arguments that
# `prufyx update-render-plan` wrote from them, an empty kubeconfig and an empty
# environment but PATH. Nothing of the pull request head is executed. The
# renders are deleted when this script ends and are never printed.
#
# Exit codes: 0 no blocker found or no answer, 10 BLOCKED. A knowledge integrity
# failure fails.
set -euo pipefail
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
# shellcheck source=lib.sh
. "$here/lib.sh"
umask 077

work="${1:?work directory}"
bin="${RUNNER_TEMP:?RUNNER_TEMP is not set}/prufyx-action/bin/prufyx"
dir="$work/render"
mkdir "$dir" "$dir/plan" "$dir/home" "$dir/cwd"
trap 'rm -rf "$dir"' EXIT
answer="$dir/answer.txt"
max_render=8388608
max_documents=256
seconds=120

# finish VERDICT: the output, the log and the summary.
finish() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then printf 'update-render-verdict=%s\n' "$1" >>"$GITHUB_OUTPUT"; fi
  head -c 200000 "$answer" >"$dir/shown.txt"
  emit_untrusted <"$dir/shown.txt"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    { printf '```text\n'; LC_ALL=C tr -d '`' <"$dir/shown.txt"; printf '\n```\n'; } >>"$GITHUB_STEP_SUMMARY"
  fi
}
quiet() { # quiet REASON (fixed text): UNKNOWN, never a failure
  printf 'Prufyx render check: UNKNOWN: %s\n' "$1" >"$answer"
  finish unknown
  exit 0
}

flags=()
for pair in "cluster-matches-old=${PRUFYX_IN_CLUSTER_MATCHES_OLD:-false}" "redact=${PRUFYX_IN_REDACT:-false}"; do
  case "${pair#*=}" in
    true) flags+=("--${pair%%=*}") ;;
    false) ;;
    *) die "input 'update-render-cluster-matches-old' and 'redact' must be true or false" ;;
  esac
done

timeout_bin="$(command -v timeout || command -v gtimeout)" || quiet "no timeout tool on the runner"
# A released prufyx has no compare command; nothing is downloaded or rendered.
probe="$("$bin" compare 2>&1 >/dev/null || true)"
case "$probe" in
  "prufyx: Usage: prufyx compare "*) ;;
  *) quiet "this prufyx has no compare command" ;;
esac

set +e
"$bin" update-render-plan --diff "$work/update.diff" --root "$work/base" --out "$dir/plan" \
  --config "${PRUFYX_IN_CONFIG:-}" --to "${PRUFYX_IN_TO:-}" --from "${PRUFYX_IN_FROM:-}" \
  --distribution "${PRUFYX_IN_DISTRIBUTION:-}" --repository "${GITHUB_REPOSITORY:-}" \
  --base-branch "${GITHUB_BASE_REF:-}" ${flags[@]+"${flags[@]}"} >"$dir/reason.txt" 2>/dev/null
code=$?
set -e
case "$code" in
  0) ;;
  11) quiet "$(head -n 1 "$dir/reason.txt" | head -c 300)" ;;
  *) quiet "this prufyx could not plan the render" ;;
esac

read_args() { # read_args FILE: one argument a line into the array args
  args=()
  local line
  while IFS= read -r line; do args+=("$line"); done <"$1"
  [ "${#args[@]}" -gt 0 ] || quiet "the render plan is empty"
}

: >"$dir/kubeconfig"
helm_env=(env -i "PATH=$PATH" "HOME=$dir/home" "TMPDIR=$dir/home" "KUBECONFIG=$dir/kubeconfig"
  "HELM_CACHE_HOME=$dir/home/cache" "HELM_CONFIG_HOME=$dir/home/config" "HELM_DATA_HOME=$dir/home/data"
  "HELM_PLUGINS=$dir/home/plugins" "HELM_REPOSITORY_CACHE=$dir/home/cache/repository"
  "HELM_REPOSITORY_CONFIG=$dir/home/config/repositories.yaml" "HELM_REGISTRY_CONFIG=$dir/home/config/registry.json")

# render FILE: helm with the arguments in args. helm's own messages can quote
# values, so none of them is kept.
render() {
  local out="$1" status count
  set +e
  (cd "$dir/cwd" && "${helm_env[@]}" "$timeout_bin" -k 10 "$seconds" "$helm_bin" "${args[@]}" 2>/dev/null) |
    head -c "$((max_render + 1))" >"$out"
  status=${PIPESTATUS[0]}
  set -e
  [ "$(wc -c <"$out" | tr -d ' ')" -le "$max_render" ] || quiet "a render is over 8 MiB, which compare does not read"
  [ "$status" -ne 124 ] && [ "$status" -ne 137 ] || quiet "helm ran over the time limit"
  [ "$status" -eq 0 ] || quiet "helm could not render the chart (a private or unreachable repository, a missing dependency or a values error)"
  count="$(awk '/^---([ \t\r]|$)/ { if (held) n++; held = 0; next } !/^[ \t\r]*(#|$)/ { held = 1 } END { print n + held }' "$out")"
  [ "$count" -le "$max_documents" ] || quiet "a render has more than 256 documents, which compare does not read"
}

# A raw manifest is its own two sides: no helm, and no second render.
if [ -f "$dir/plan/plain-new.yaml" ]; then
  plain=true
  cp "$dir/plan/plain-old.yaml" "$dir/render-old.yaml"
  cp "$dir/plan/plain-new.yaml" "$dir/render-new.yaml"
  sides=(--old render-old.yaml --new render-new.yaml)
else
  plain=false
  helm_bin="$(command -v helm)" || quiet "helm is not on the runner"
  case "$helm_bin" in /*) ;; *) quiet "helm is not on the runner" ;; esac
  read_args "$dir/plan/helm-old"
  render "$dir/render-old.yaml"
  render "$dir/render-old-again.yaml"
  read_args "$dir/plan/helm-new"
  render "$dir/render-new.yaml"
  render "$dir/render-new-again.yaml"
  sides=(--old render-old.yaml --old-again render-old-again.yaml --new render-new.yaml --new-again render-new-again.yaml)
fi

expect="$(head -n 1 "$dir/plan/expect")"
if [ -n "$expect" ] && ! grep -qF -- "$expect" "$dir/render-new.yaml"; then
  quiet "the new render does not use the new tag, so nothing was compared"
fi

read_args "$dir/plan/compare"
set +e
(cd "$dir" && "$timeout_bin" -k 10 "$seconds" "$bin" compare "${sides[@]}" "${args[@]}") >"$dir/compare.txt" 2>"$dir/compare.err"
code=$?
set -e
if [ -s "$dir/compare.err" ]; then emit_untrusted <"$dir/compare.err" >&2; fi
case "$code" in
  10) verdict=blocked ;;
  11) verdict=unknown ;;
  2) quiet "compare did not accept the renders" ;;
  3) die "prufyx compare failed the knowledge integrity check (exit 3)" ;;
  *) quiet "compare did not finish" ;;
esac

if [ "$plain" = true ]; then
  heading="What was compared, without rendering:"
else
  version="$("${helm_env[@]}" "$helm_bin" version --short 2>/dev/null | head -c 64 | tr -cd 'A-Za-z0-9.+-')" || version=unknown
  heading="What was rendered, with helm $version:"
fi
{
  cat "$dir/compare.txt"
  printf '\n%s\n' "$heading"
  cat "$dir/plan/note"
} >"$answer"
finish "$verdict"
if [ "$verdict" = blocked ]; then exit 10; fi
