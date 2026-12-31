#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The oldest-supported-client gate: builds the pinned client (checked out in
# ${GITHUB_WORKSPACE}/oldest) and runs `db verify` with it on a candidate
# package. An unverifiable gate is a failed gate: if the client cannot be
# built, or refuses the package, the run fails.
#
# Environment:
#   OLDEST_REF, OLDEST_VERSION   the pin
#   PACKAGE, PACKAGE_DIGEST, REVISION   the candidate
#   CANDIDATE_ROOT      rehearsal only: the throwaway root the candidate is
#                       signed under; empty means the client's own root
#   MODE                first | state | recovery | capability
#   PREV_PKG, PREV_DIGEST, PREV_REVISION   the verified live package, or empty
#   GITHUB_WORKSPACE, RUNNER_TEMP, GITHUB_STEP_SUMMARY
set -euo pipefail
refuse() { echo "::error::the oldest supported client (${OLDEST_VERSION}, ${OLDEST_REF}) refuses this package or cannot be built; the feed keeps the last package. See cli/docs/knowledge-publisher.md."; exit 1; }
out="${RUNNER_TEMP}/oldest"
mkdir -m 700 "${out}"
oroot="${GITHUB_WORKSPACE}/oldest/cli/internal/knowledgepin/root.json"
[ -s "${oroot}" ] || refuse
(cd "${GITHUB_WORKSPACE}/oldest/cli" && GOTOOLCHAIN=local GOPROXY=off go build -trimpath -buildvcs=false \
  -ldflags "-X github.com/prufyx/prufyx/cli/internal/buildidentity.Version=${OLDEST_VERSION}" \
  -o "${out}/prufyx" ./cmd/prufyx-community) || refuse
obootstrap=(--bootstrap-root "${oroot}" --bootstrap-root-digest "sha256:$(sha256sum "${oroot}" | cut -d' ' -f1)")
cbootstrap=("${obootstrap[@]}")
if [ -n "${CANDIDATE_ROOT:-}" ]; then
  [ -s "${CANDIDATE_ROOT}" ] || refuse
  cbootstrap=(--bootstrap-root "${CANDIDATE_ROOT}" --bootstrap-root-digest "sha256:$(sha256sum "${CANDIDATE_ROOT}" | cut -d' ' -f1)")
fi
if [ "${MODE}" = capability ]; then
  # An engine capability change: the oldest client may refuse the package, but
  # only cleanly (exit 15, the too-new text), never as an integrity or usage
  # failure, and only if the same binary still verifies the previous package,
  # which proves it builds and runs the whole signature and metadata path. The
  # package content is checked by the self-verification of the package.
  if "${out}/prufyx" db verify "${PACKAGE}" --profile cncf-projects \
      "${cbootstrap[@]}" --expected-package-digest "${PACKAGE_DIGEST}" --expected-revision "${REVISION}" --format json \
      > "${out}/receipt.json" 2> "${out}/stderr.txt"; then
    orc=0
  else
    orc=$?
  fi
  cat "${out}/stderr.txt" >&2
  if [ "${orc}" = 0 ]; then
    jq -e '.status == "VERIFIED"' "${out}/receipt.json" > /dev/null || refuse
    echo "- oldest supported client ${OLDEST_VERSION} (${OLDEST_REF}) accepts the package" >> "${GITHUB_STEP_SUMMARY}"
  else
    # A package that names a minimum client (the listed family) must never be
    # refused by the oldest client: only the capability cause is a clean
    # refusal here.
    ! grep -q "upgrade prufyx to >=" "${out}/stderr.txt" || refuse
    [ "${orc}" = 15 ] && grep -q "too new for this prufyx\|KNOWLEDGE CAPABILITY MISMATCH" "${out}/stderr.txt" || refuse
    [ -n "${PREV_PKG}" ] && [ -n "${PREV_DIGEST}" ] || refuse
    "${out}/prufyx" db verify "${PREV_PKG}" --profile cncf-projects "${obootstrap[@]}" \
      --expected-package-digest "${PREV_DIGEST}" --expected-revision "${PREV_REVISION}" --format json > "${out}/prev-receipt.json" || refuse
    jq -e '.status == "VERIFIED"' "${out}/prev-receipt.json" > /dev/null || refuse
    echo "- oldest supported client ${OLDEST_VERSION} (${OLDEST_REF}) refuses the package cleanly (engine capability change, exit 15) and verifies the previous package" >> "${GITHUB_STEP_SUMMARY}"
  fi
else
  if "${out}/prufyx" db verify "${PACKAGE}" --profile cncf-projects \
      "${cbootstrap[@]}" \
      --expected-package-digest "${PACKAGE_DIGEST}" --expected-revision "${REVISION}" --format json \
      > "${out}/receipt.json" 2> "${out}/stderr.txt"; then
    orc=0
  else
    orc=$?
  fi
  cat "${out}/stderr.txt" >&2
  if [ "${orc}" = 0 ]; then
    jq -e '.status == "VERIFIED"' "${out}/receipt.json" > /dev/null || refuse
    echo "- oldest supported client ${OLDEST_VERSION} (${OLDEST_REF}) accepts the package" >> "${GITHUB_STEP_SUMMARY}"
  else
    # Mode state only: the pinned client already cannot read the package that
    # is live (the engine capability moved in an earlier run). Both the
    # candidate and that previous package must be refused with exit 15 and the
    # capability cause. If it still reads the previous package, refusing the
    # candidate would take the feed away from it, and the run fails.
    capability_refusal() { # exit-code stderr-file
      [ "$1" = 15 ] && grep -q "KNOWLEDGE CAPABILITY MISMATCH" "$2" && ! grep -q "upgrade prufyx to >=" "$2"
    }
    [ "${MODE}" = state ] || refuse
    capability_refusal "${orc}" "${out}/stderr.txt" || refuse
    [ -n "${PREV_PKG}" ] && [ -n "${PREV_DIGEST}" ] && [ -n "${PREV_REVISION}" ] || refuse
    if "${out}/prufyx" db verify "${PREV_PKG}" --profile cncf-projects "${obootstrap[@]}" \
        --expected-package-digest "${PREV_DIGEST}" --expected-revision "${PREV_REVISION}" --format json \
        > "${out}/prev-receipt.json" 2> "${out}/prev-stderr.txt"; then
      prc=0
    else
      prc=$?
    fi
    cat "${out}/prev-stderr.txt" >&2
    capability_refusal "${prc}" "${out}/prev-stderr.txt" || refuse
    echo "::warning::the oldest supported client cannot read the live package or this one (engine capability, exit 15); the oldest-client gate proves nothing about this package."
    echo "- WARNING: oldest supported client ${OLDEST_VERSION} (${OLDEST_REF}) refuses both the live previous package and this one (engine capability, exit 15); this gate proved nothing about the new package" >> "${GITHUB_STEP_SUMMARY}"
  fi
fi
