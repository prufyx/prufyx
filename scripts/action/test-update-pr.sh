#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Script-level tests for update-pr.sh: a small git repository, a fake prufyx
# binary, no network. Run: bash scripts/action/test-update-pr.sh
# (also run by the Go test in cli/internal/actionscript).
set -u
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
root="$(mktemp -d "${TMPDIR:-/tmp}/prufyx-update-pr-test.XXXXXX")"
trap 'rm -rf "$root"' EXIT
fails=0
n=0

ok() { n=$((n + 1)); printf 'ok   %s\n' "$1"; }
bad() { n=$((n + 1)); fails=$((fails + 1)); printf 'FAIL %s: %s\n' "$1" "$2"; }

g() { git -C "$root/repo" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false "$@"; }

new_env() {
  rm -rf "$root/w" "$root/repo"
  mkdir -p "$root/w/temp/prufyx-action/bin" "$root/repo/manifests"
  : >"$root/w/out"; : >"$root/w/summary"
  cat >"$root/w/temp/prufyx-action/bin/prufyx" <<'FAKE'
#!/usr/bin/env bash
# fake prufyx: record argv, the diff and the base tree it was given
printf '%s\n' "$@" >"$FAKE_DIR/argv"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --diff) cp "$2" "$FAKE_DIR/diff" ;;
    --root) cp -R "$2" "$FAKE_DIR/tree" ;;
  esac
  shift
done
printf '%s\n' "${FAKE_STDOUT:-Prufyx update check: UNKNOWN: fake}"
exit "${FAKE_EXIT:-11}"
FAKE
  chmod +x "$root/w/temp/prufyx-action/bin/prufyx"
  git init -q "$root/repo"
  printf 'image: a:1.0.0\n' >"$root/repo/manifests/d.yaml"
  printf 'base: config\n' >"$root/repo/prufyx.yaml"
}

# commit_pair commits the base, then a head that rewrites manifest and config.
commit_pair() {
  g add -A; g commit -qm base
  BASE="$(g rev-parse HEAD)"
  printf 'image: a:1.1.0\n' >"$root/repo/manifests/d.yaml"
  printf 'head: config\n' >"$root/repo/prufyx.yaml"
  printf '* text eol=crlf ident\n' >"$root/repo/.gitattributes"
  g add -A; g commit -qm head
  HEAD_SHA="$(g rev-parse HEAD)"
}

# run_step [VAR=VALUE ...]
run_step() {
  RC=0
  (cd "$root/repo" && env -i PATH="$PATH" HOME="$root/w" RUNNER_TEMP="$root/w/temp" \
    GITHUB_OUTPUT="$root/w/out" GITHUB_STEP_SUMMARY="$root/w/summary" FAKE_DIR="$root/w" \
    PRUFYX_IN_PATHS=manifests PRUFYX_IN_CONFIG=prufyx.yaml \
    PRUFYX_IN_BASE_SHA="$BASE" PRUFYX_IN_HEAD_SHA="$HEAD_SHA" \
    "$@" bash "$here/update-pr.sh") >"$root/w/log" 2>&1 || RC=$?
}

verdict_is() { grep -qx "update-verdict=$1" "$root/w/out"; }
not_run() { [ ! -e "$root/w/argv" ]; }

# --- config and manifests come from the base commit ---------------------------
new_env; commit_pair; run_step
[ "$RC" -eq 0 ] && verdict_is unknown && ok "unknown is green" || bad "unknown is green" "rc=$RC $(cat "$root/w/log")"
[ "$(cat "$root/w/tree/prufyx.yaml")" = 'base: config' ] && ok "config read from base" || bad "base config" "$(cat "$root/w/tree/prufyx.yaml")"
printf 'image: a:1.0.0\n' >"$root/w/want"
cmp -s "$root/w/want" "$root/w/tree/manifests/d.yaml" && ok "manifests are the base bytes" || bad "base manifests" "$(cat "$root/w/tree/manifests/d.yaml")"
grep -q '^+image: a:1.1.0' "$root/w/diff" && ok "diff is base to head" || bad "diff" "$(cat "$root/w/diff")"
grep -qx -- --config "$root/w/argv" && grep -qx prufyx.yaml "$root/w/argv" && grep -qx manifests "$root/w/argv" && ok "arguments" || bad "arguments" "$(cat "$root/w/argv")"
grep -q 'UNKNOWN: fake' "$root/w/summary" && ok "summary written" || bad "summary" "$(cat "$root/w/summary")"

# --- the checkout cannot hide a change from the diff --------------------------
new_env; commit_pair
printf '* -diff\n' >"$root/repo/.gitattributes"; g add -A; g commit -qm attrs; HEAD_SHA="$(g rev-parse HEAD)"; run_step
grep -q '^+image: a:1.1.0' "$root/w/diff" && ! grep -q '^Binary files ' "$root/w/diff" && ok "-diff attribute ignored" || bad "-diff attribute" "$(cat "$root/w/diff" "$root/w/log")"

new_env; commit_pair
g update-index --add --cacheinfo "160000,$BASE,sub"; g commit -qm link; BASE="$(g rev-parse HEAD)"
g update-index --cacheinfo "160000,$HEAD_SHA,sub"
printf '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n\tignore = all\n' >"$root/repo/.gitmodules"
g add .gitmodules; g commit -qm bump; HEAD_SHA="$(g rev-parse HEAD)"; run_step
grep -q '^+Subproject commit ' "$root/w/diff" && ok "ignored submodule still shown" || bad "submodule" "$(cat "$root/w/diff" "$root/w/log")"

# --- writing the base tree runs no global filter and smudges no LFS file ------
new_env; printf '*.yaml filter=probe\n' >"$root/repo/manifests/.gitattributes"; commit_pair
printf '[filter "probe"]\n\tsmudge = sed s/1.0.0/9.9.9/\n' >"$root/w/.gitconfig"; run_step
[ "$(cat "$root/w/tree/manifests/d.yaml")" = 'image: a:1.0.0' ] && ok "no global filter" || bad "global filter" "$(cat "$root/w/tree/manifests/d.yaml" "$root/w/log")"

new_env; printf '*.yaml filter=probe\n' >"$root/repo/manifests/.gitattributes"; commit_pair
g config filter.probe.smudge "printf '%s' \"\$GIT_LFS_SKIP_SMUDGE\" >'$root/w/skip'; cat"; run_step
[ "$(cat "$root/w/skip" 2>/dev/null)" = 1 ] && ok "LFS smudge skipped" || bad "LFS skip" "$(cat "$root/w/log")"

# --- result handling ----------------------------------------------------------
for fail_on in blocked,unknown unknown; do
  new_env; commit_pair; run_step FAKE_EXIT=11 PRUFYX_IN_FAIL_ON="$fail_on"
  [ "$RC" -eq 0 ] && verdict_is unknown && ok "unknown never fails ($fail_on)" || bad "unknown $fail_on" "rc=$RC"
done
new_env; commit_pair; run_step FAKE_EXIT=10
[ "$RC" -ne 0 ] && verdict_is blocked && ok "blocked fails" || bad "blocked" "rc=$RC"
new_env; commit_pair; run_step FAKE_EXIT=10 PRUFYX_IN_FAIL_ON=none
[ "$RC" -eq 0 ] && verdict_is blocked && ok "blocked with fail-on none" || bad "blocked none" "rc=$RC"
new_env; commit_pair; run_step FAKE_EXIT=0
[ "$RC" -eq 0 ] && verdict_is pass && ok "pass" || bad "pass" "rc=$RC"
for code in 1 2 3 99; do
  new_env; commit_pair; run_step FAKE_EXIT="$code" PRUFYX_IN_FAIL_ON=none
  if [ "$RC" -ne 0 ] && ! verdict_is pass; then ok "exit $code fails"; else bad "exit $code" "rc=$RC"; fi
done
new_env; commit_pair; run_step PRUFYX_IN_FAIL_ON='x;id'
[ "$RC" -ne 0 ] && not_run && ok "bad fail-on" || bad "bad fail-on" "rc=$RC"

# --- nothing to read is a quiet UNKNOWN ---------------------------------------
quiet() { # quiet NAME
  if [ "$RC" -eq 0 ] && verdict_is unknown && not_run && grep -q 'UNKNOWN' "$root/w/summary"; then ok "$1"; else bad "$1" "rc=$RC $(cat "$root/w/log")"; fi
}
new_env; commit_pair; run_step PRUFYX_IN_BASE_SHA= PRUFYX_IN_HEAD_SHA=; quiet "not a pull request"
new_env; commit_pair; run_step PRUFYX_IN_BASE_SHA=0123456789012345678901234567890123456789; quiet "base not in checkout"
new_env; commit_pair; run_step PRUFYX_IN_BASE_SHA=--output=x; quiet "base is not a sha"
new_env; commit_pair; run_step PRUFYX_IN_PATHS=nothing; quiet "path not in base"
new_env; ln -s /etc/hostname "$root/repo/manifests/link.yaml"; commit_pair; run_step; quiet "symlink under a path"
new_env; commit_pair; head -c 300000 /dev/zero | tr '\0' 'a' >"$root/repo/big.txt"; g add -A; g commit -qm big
HEAD_SHA="$(g rev-parse HEAD)"; run_step; quiet "oversized diff"

# --- inputs -------------------------------------------------------------------
for p in ../x /etc 'a/../../x' -x ''; do
  new_env; commit_pair; run_step PRUFYX_IN_PATHS="$p"
  [ "$RC" -ne 0 ] && not_run && ok "path '$p' refused" || bad "path '$p'" "rc=$RC"
done
new_env; commit_pair; run_step PRUFYX_IN_CONFIG=../x
[ "$RC" -ne 0 ] && not_run && ok "config outside refused" || bad "config outside" "rc=$RC"

# --- output is never a workflow command ---------------------------------------
new_env; commit_pair; run_step FAKE_STDOUT=$'::set-output name=pwn::1'
awk '/^::stop-commands::/ { t="::" substr($0, 18) "::"; inside=1; next } inside && $0==t { inside=0; next }
  !inside && /^::/ && !/title=Prufyx/ { print }' "$root/w/log" >"$root/w/cmds"
[ ! -s "$root/w/cmds" ] && ok "output is quoted" || bad "workflow command" "$(cat "$root/w/cmds")"

# --- off by default -----------------------------------------------------------
action="$here/../../action.yml"
awk '/^  update-pr:/{f=1;next} f&&/^  [a-z]/{f=0} f' "$action" | grep -q 'default: "false"' && ok "input defaults off" || bad "default" "no false default"
grep -qF "inputs.update-pr == 'true'" "$action" && [ "$(grep -c 'scripts/action/update-pr.sh' "$action")" = 1 ] && ok "one gated step" || bad "step" "not gated"
awk '/- name: Check the update/{f=1} f' "$action" | grep -q 'GH_TOKEN\|github.token' && bad "no token" "the step gets a token" || ok "no token"

printf '%s checks, %s failed\n' "$n" "$fails"
[ "$fails" -eq 0 ]
