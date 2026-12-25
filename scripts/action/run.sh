#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Runs `prufyx scan` for the composite GitHub Action.
#
# Every input arrives as PRUFYX_IN_* in the environment. Each one is validated
# and then added to an argument array; the command is run as
# "$bin" scan "${args[@]}" without a shell string, so a quote, `$(...)`,
# backtick or newline in a value is data, never code.
#
# Exit codes of `prufyx scan`: 0 pass, 10 BLOCKED, 11 undecided (UNKNOWN),
# 2 invalid input, 3 knowledge integrity failure. 2 and 3 and anything else
# always fail the step; 10 and 11 fail it only when listed in `fail-on`.
set -euo pipefail
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
# shellcheck source=lib.sh
. "$here/lib.sh"

temp="${RUNNER_TEMP:?RUNNER_TEMP is not set}"
bin="$temp/prufyx-action/bin/prufyx"
# One directory per invocation, so a second use of the action in the same job
# does not delete the first one's report.
prepare_workdir
outdir="$(mktemp -d "$temp/prufyx-action/out.XXXXXX")"
chmod 700 "$outdir"

one_line() { # one_line NAME VALUE: no newline or control characters
  if has_control "$2" || [[ "$2" == *$'\n'* ]]; then
    die "input '$1' must be a single line without control characters"
  fi
}
no_dash() { # no_dash NAME VALUE: a value must not look like a flag
  case "$2" in -*) die "input '$1' must not start with '-'" ;; esac
}

# --- inputs ---------------------------------------------------------------
in_paths="${PRUFYX_IN_PATHS:-}"
in_from="${PRUFYX_IN_FROM:-}"
in_to="${PRUFYX_IN_TO:-}"
in_format="${PRUFYX_IN_FORMAT:-json}"
in_redact="${PRUFYX_IN_REDACT:-false}"
in_basis="${PRUFYX_IN_REQUIRE_BASIS:-}"
in_db="${PRUFYX_IN_KNOWLEDGE_DB:-}"
in_failon="${PRUFYX_IN_FAIL_ON:-blocked,unknown}"
in_config="${PRUFYX_IN_CONFIG:-}"
in_dist="${PRUFYX_IN_DISTRIBUTION:-}"
in_scope="${PRUFYX_IN_RESOURCE_SCOPE_COMPLETE:-}"
in_apply="${PRUFYX_IN_TARGET_API_APPLY_REQUIRED:-}"

args=()

# paths: one per line, each added as its own argument.
if has_control "$in_paths"; then die "input 'paths' has a control character"; fi
split_lines paths "$in_paths"
[ "${#paths[@]}" -gt 0 ] || die "input 'paths' is empty; list the manifest files or directories to scan, one per line"
for p in ${paths[@]+"${paths[@]}"}; do
  no_dash paths "$p"
  args+=("$p")
done

# to / from: COMPONENT=VERSION, one per line.
comp_re='[a-z0-9][a-z0-9_.-]*=[A-Za-z0-9][A-Za-z0-9._+-]*'
if has_control "$in_to"; then die "input 'to' has a control character"; fi
if has_control "$in_from"; then die "input 'from' has a control character"; fi
split_lines tos "$in_to"
split_lines froms "$in_from"
[ "${#tos[@]}" -gt 0 ] || [ -n "$in_config" ] || die "input 'to' is empty; pass COMPONENT=VERSION such as kubernetes=1.25.3, or a 'config' file that sets the targets"
for v in ${tos[@]+"${tos[@]}"}; do
  grep -Eqx "$comp_re" <<<"$v" || die "input 'to' entries must look like COMPONENT=VERSION (for example kubernetes=1.25.3)"
  args+=(--to "$v")
done
for v in ${froms[@]+"${froms[@]}"}; do
  grep -Eqx "$comp_re" <<<"$v" || die "input 'from' entries must look like COMPONENT=VERSION (for example kubernetes=1.24.17)"
  args+=(--from "$v")
done

# format
case "$in_format" in
  json) ext=json ;;
  sarif) ext=sarif ;;
  markdown) ext=md ;;
  *) die "input 'format' must be json, sarif or markdown" ;;
esac

# booleans
case "$in_redact" in
  true) args+=(--redact) ;;
  false | "") ;;
  *) die "input 'redact' must be true or false" ;;
esac
case "$in_scope" in
  true | false) args+=("--resource-scope-complete=$in_scope") ;;
  "") ;;
  *) die "input 'resource-scope-complete' must be true, false or empty" ;;
esac
case "$in_apply" in
  true | false) args+=("--target-api-apply-required=$in_apply") ;;
  "") ;;
  *) die "input 'target-api-apply-required' must be true, false or empty" ;;
esac

# distribution
case "$in_dist" in
  official_upstream | custom_build) args+=(--distribution "$in_dist") ;;
  "") ;;
  *) die "input 'distribution' must be official_upstream or custom_build" ;;
esac

# kubelet versions: prufyx validates them itself and refuses a malformed one
# (exit 2), so no value is judged or changed here. The --flag=value form keeps
# each value inside one argument, whatever it holds. Empty declares nothing.
if [ -n "${PRUFYX_IN_KUBELET_VERSION_MIN:-}" ]; then
  args+=("--kubelet-version-min=$PRUFYX_IN_KUBELET_VERSION_MIN")
fi
if [ -n "${PRUFYX_IN_KUBELET_VERSION_MAX:-}" ]; then
  args+=("--kubelet-version-max=$PRUFYX_IN_KUBELET_VERSION_MAX")
fi

# require-basis: comma separated words from the documented set.
if [ -n "$in_basis" ]; then
  one_line require-basis "$in_basis"
  grep -Eqx '(reviewed|mechanical|empirical|consensus|lead)(,(reviewed|mechanical|empirical|consensus|lead))*' <<<"$in_basis" \
    || die "input 'require-basis' must be a comma separated list of reviewed, mechanical, empirical, consensus, lead"
  args+=(--require-basis "$in_basis")
fi

# knowledge-db and config: a single path each.
if [ -n "$in_db" ]; then
  one_line knowledge-db "$in_db"; no_dash knowledge-db "$in_db"
  args+=(--knowledge-db "$in_db")
fi
if [ -n "$in_config" ]; then
  one_line config "$in_config"; no_dash config "$in_config"
  args+=(--config "$in_config")
fi

# fail-on: "none", or a comma separated list of blocked and unknown.
one_line fail-on "$in_failon"
# "unknown" means unknown or worse, so it also fails on BLOCKED.
fail_blocked=0; fail_unknown=0
case "$in_failon" in
  none) ;;
  blocked) fail_blocked=1 ;;
  unknown) fail_blocked=1; fail_unknown=1 ;;
  blocked,unknown | unknown,blocked) fail_blocked=1; fail_unknown=1 ;;
  *) die "input 'fail-on' must be none, blocked, unknown or blocked,unknown" ;;
esac

[ -x "$bin" ] || die "the prufyx binary is missing; the install step did not run"

# --- run -------------------------------------------------------------------
report="$outdir/report.$ext"
errfile="$outdir/stderr.txt"
set +e
"$bin" scan "${args[@]}" --format "$in_format" >"$report" 2>"$errfile"
code=$?
set -e
# Standard error is the tool's own text and can carry file names from the
# repository (including names with newlines), so it is printed only inside a
# stop-commands block.
if [ -s "$errfile" ]; then
  emit_untrusted <"$errfile" >&2
fi

case "$code" in
  0) verdict=pass ;;
  10) verdict=blocked ;;
  11) verdict=unknown ;;
  3) verdict=integrity-failure ;;
  2) verdict=invalid-input ;;
  *) verdict=error ;;
esac

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    printf 'exit-code=%s\n' "$code"
    printf 'verdict=%s\n' "$verdict"
    if [ -s "$report" ]; then printf 'report-file=%s\n' "$report"; fi
  } >>"$GITHUB_OUTPUT"
fi

# --- step summary ------------------------------------------------------------
# The Markdown report escapes manifest and rule text itself; it is written
# as produced. A report from a failed run is not written.
if [ "$code" = 0 ] || [ "$code" = 10 ] || [ "$code" = 11 ]; then
  summary_src="$report"
  if [ "$in_format" != markdown ]; then
    summary_src="$outdir/summary.md"
    set +e
    "$bin" scan "${args[@]}" --format markdown >"$summary_src" 2>/dev/null
    scode=$?
    set -e
    [ "$scode" = "$code" ] || { printf '%s\n' "Prufyx: the summary run gave a different answer than the report run; summary not written." >"$summary_src"; }
  fi
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    size="$(wc -c <"$summary_src" | tr -d ' ')"
    if [ "$size" -gt 900000 ]; then
      printf '%s\n' "Prufyx: the Markdown report is larger than the job summary limit; download the report file instead." >>"$GITHUB_STEP_SUMMARY"
    else
      cat "$summary_src" >>"$GITHUB_STEP_SUMMARY"
    fi
  fi
fi

# --- result ------------------------------------------------------------------
case "$code" in
  0) echo "Prufyx: pass for the declared scope." ;;
  10) echo "Prufyx: BLOCKED."
      if [ "$fail_blocked" = 1 ]; then die "prufyx found problems that must be fixed (exit 10)"; fi ;;
  11) # A manifest that uses an API version the target does not serve is a
      # fact from the reviewed removal table, not a missing review: it fails
      # the step under every fail-on except none. So does a template document
      # that was not read in full (summary.unrenderedDocuments; an older program
      # does not write it), and a scan that read or checked nothing of the input
      # (summary.nothingChecked; for a program that does not write it, zero
      # documents read and no chart values path read). When fail-on is not none the
      # answer must be confirmed from a JSON report; any deviation (the second
      # scan not exiting 11, empty or unparsable output) fails closed.
      notserved=0
      if [ "$in_failon" != none ] && [ "$fail_unknown" != 1 ]; then
        if [ "$in_format" = json ]; then
          # The first report is already JSON; no second scan.
          [ -s "$report" ] || die "the JSON report is empty, so the gaps could not be confirmed; failing closed (exit 11)"
          jsonreport="$(cat "$report")"
        else
          set +e
          jsonreport="$("$bin" scan "${args[@]}" --format json 2>/dev/null)"
          jcode=$?
          set -e
          [ "$jcode" = 11 ] || die "could not confirm the gaps: the confirming scan exited $jcode, not 11; failing closed"
          [ -n "$jsonreport" ] || die "could not confirm the gaps: the confirming scan printed nothing; failing closed"
        fi
        # The answer is read from what the tool prints, never from "exit
        # status 1 means no". Status 1 is also what a tool that was killed,
        # could not start or hit a broken pipe can report, so it cannot tell
        # "checked, no such gap" from "could not check". Anything but the one
        # expected word fails closed.
        if command -v jq >/dev/null 2>&1; then
          set +e
          answer="$(printf '%s' "$jsonreport" | jq -r 'if ([.. | objects | select(.reason? == "API_VERSION_NOT_SERVED")] | length) > 0 then "gap-found" elif ([.. | objects | select(.reason? == "REMOVED_IN_TARGET")] | length) > 0 then "removed-found" elif (.summary.unrenderedDocuments // 0) > 0 then "unrendered" elif .summary.nothingChecked == true then "nothing-checked" elif (.summary.documentsRead | type) != "number" then "no-count" elif .summary.documentsRead == 0 and ([.paths[]? | select((.chart.pathsRead? // 0) > 0)] | length) == 0 then "nothing-checked" else "gap-absent" end' 2>/dev/null)"
          jqcode=$?
          set -e
          [ "$jqcode" = 0 ] || die "could not parse the JSON report to confirm the gaps; failing closed"
        else
          # Without jq: the report must look like one JSON object, and the
          # reason is matched with optional whitespace around the colon.
          grep -Eq '^[[:space:]]*\{' <<<"$jsonreport" || die "the confirming report is not a JSON object; failing closed"
          set +e
          hits="$(grep -Ec '"reason"[[:space:]]*:[[:space:]]*"(API_VERSION_NOT_SERVED|REMOVED_IN_TARGET)"' <<<"$jsonreport" 2>/dev/null)"
          grepcode=$?
          set -e
          case "$grepcode:$hits" in
            0:[1-9]*)
              # Both fail the step; this only picks the words.
              answer=removed-found
              if grep -Eq '"reason"[[:space:]]*:[[:space:]]*"API_VERSION_NOT_SERVED"' <<<"$jsonreport"; then answer=gap-found; fi ;;
            1:0) answer=gap-absent ;;
            *) die "could not search the JSON report to confirm the gaps; failing closed" ;;
          esac
          if [ "$answer" = gap-absent ]; then
            set +e
            hits="$(grep -Ec '"unrenderedDocuments"[[:space:]]*:[[:space:]]*[1-9]' <<<"$jsonreport" 2>/dev/null)"
            grepcode=$?
            set -e
            case "$grepcode:$hits" in
              0:[1-9]*) answer=unrendered ;;
              1:0) ;;
              *) die "could not search the JSON report for unread templates; failing closed" ;;
            esac
          fi
          if [ "$answer" = gap-absent ]; then
            report_has() { # report_has PATTERN: sets found to 1 or 0, else fails closed
              set +e
              n="$(grep -Ec -- "$1" <<<"$jsonreport" 2>/dev/null)"
              rc=$?
              set -e
              case "$rc:$n" in
                0:[1-9]*) found=1 ;;
                1:0) found=0 ;;
                *) die "could not search the JSON report for what was checked; failing closed" ;;
              esac
            }
            report_has '"nothingChecked"[[:space:]]*:[[:space:]]*true'
            if [ "$found" = 1 ]; then
              answer=nothing-checked
            else
              report_has '"documentsRead"[[:space:]]*:[[:space:]]*[0-9]'
              [ "$found" = 1 ] || die "the report does not count the documents read; failing closed"
              report_has '"documentsRead"[[:space:]]*:[[:space:]]*0([^0-9]|$)'
              if [ "$found" = 1 ]; then
                report_has '"pathsRead"[[:space:]]*:[[:space:]]*[1-9]'
                [ "$found" = 1 ] || answer=nothing-checked
              fi
            fi
          fi
        fi
        case "$answer" in
          gap-found) notserved=1 ;;
          removed-found) notserved=2 ;;
          unrendered) notserved=3 ;;
          nothing-checked) notserved=4 ;;
          gap-absent) ;;
          *) die "could not confirm the gaps from the JSON report; failing closed" ;;
        esac
      fi
      if [ "$notserved" = 1 ]; then
        echo "Prufyx: UNKNOWN: manifests use API versions the target does not serve (API_VERSION_NOT_SERVED); migrate them before upgrading."
        die "manifests use API versions the target does not serve (API_VERSION_NOT_SERVED, exit 11); migrate them to a served API version. The step outputs stay verdict=unknown and exit-code=11."
      fi
      if [ "$notserved" = 2 ]; then
        echo "Prufyx: UNKNOWN: manifests use things the target release removed (REMOVED_IN_TARGET); fix them before upgrading."
        die "manifests use things the target release removed (REMOVED_IN_TARGET, exit 11); the report names them. The step outputs stay verdict=unknown and exit-code=11."
      fi
      if [ "$notserved" = 3 ]; then
        echo "Prufyx: UNKNOWN: some template documents were not read in full; render them (for example with helm template) and scan the output."
        die "some template documents were not read in full (exit 11); the report names them. The step outputs stay verdict=unknown and exit-code=11."
      fi
      if [ "$notserved" = 4 ]; then
        echo "Prufyx: UNKNOWN: nothing of the input was checked; check that 'paths' names rendered manifests. Custom resources and chart values usually count only when declared complete (input resource-scope-complete, or declarations in prufyx.yaml); declare only what is true. The report names what was not checked."
        die "nothing of the input was checked (exit 11); only fail-on: none passes this. The step outputs stay verdict=unknown and exit-code=11."
      fi
      echo "Prufyx: UNKNOWN: no blocker in the checks that ran, but some areas were not checked."
      if [ "$fail_unknown" != 1 ]; then
        printf '::warning title=Prufyx::%s\n' "UNKNOWN (exit 11): not every area was checked, so this is not a pass. The report names what was not checked. Set fail-on: blocked,unknown (the default) to stop the job on this." >&2
      fi
      if [ "$fail_unknown" = 1 ]; then die "prufyx could not decide everything (exit 11)"; fi ;;
  3) die "prufyx knowledge integrity failure (exit 3); nothing was checked" ;;
  2) die "prufyx did not accept the inputs (exit 2); see the message above" ;;
  *) die "prufyx failed with exit code $code" ;;
esac
