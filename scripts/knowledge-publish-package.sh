#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Makes the knowledge package from the target files and the three signed
# metadata files, and verifies it with the client of this tree. The rehearsal
# (throwaway root) and the check of the signed package both run it. It reads no
# key. It refuses and leaves a non-zero exit on anything it cannot verify.
#
# Environment:
#   MAINT, CLIENT       prufyx-maintainer and prufyx of this tree
#   TARGETS_DIR         the target files
#   METADATA_DIR        exactly N.targets.json, N.snapshot.json, timestamp.json
#   ROOT, ROOT_DIGEST   the root the three files are signed under
#   NUMBER              N: the TUF version and the index revision
#   OLDEST_VERSION      version of the oldest supported client
#   PACKAGE_DIR         new directory: cncf-projects.tar and package.json
#   MAX_PACKAGE_BYTES   size cap of the package
set -euo pipefail
umask 077
export LC_ALL=C
fail() { echo "::error::$*"; exit 1; }

: "${MAINT:?}" "${CLIENT:?}" "${TARGETS_DIR:?}" "${METADATA_DIR:?}" "${ROOT:?}" "${ROOT_DIGEST:?}"
: "${NUMBER:?}" "${OLDEST_VERSION:?}" "${PACKAGE_DIR:?}" "${MAX_PACKAGE_BYTES:?}"
[[ "${NUMBER}" =~ ^[1-9][0-9]{0,9}$ ]] || fail "the number is not a positive integer."

want="$(printf '%s\n' "${NUMBER}.snapshot.json" "${NUMBER}.targets.json" timestamp.json)"
[ "$(ls -A "${METADATA_DIR}")" = "${want}" ] || fail "the metadata directory does not hold exactly the three signed files."
for name in ${want}; do
  [ -f "${METADATA_DIR}/${name}" ] && [ ! -L "${METADATA_DIR}/${name}" ] || fail "${name} is not a regular file."
done

mkdir -m 700 "${PACKAGE_DIR}"
pkg="${PACKAGE_DIR}/cncf-projects.tar"
"${MAINT}" knowledge-publish finalize-package --root "${ROOT}" --root-digest "${ROOT_DIGEST}" \
  --targets-dir "${TARGETS_DIR}" --oldest-client "${OLDEST_VERSION}" \
  --targets "${METADATA_DIR}/${NUMBER}.targets.json" --snapshot "${METADATA_DIR}/${NUMBER}.snapshot.json" \
  --timestamp "${METADATA_DIR}/timestamp.json" --output "${pkg}" > "${PACKAGE_DIR}/finalize.json" \
  || fail "the package cannot be finalized from the signed files."
[ "$(stat -c %s "${pkg}")" -le "${MAX_PACKAGE_BYTES}" ] || fail "the signed package is larger than the package limit."
digest="sha256:$(sha256sum "${pkg}" | cut -d' ' -f1)"

# Self-verify with the client binary.
verified="$("${CLIENT}" db verify "${pkg}" --profile cncf-projects \
  --bootstrap-root "${ROOT}" --bootstrap-root-digest "${ROOT_DIGEST}" \
  --expected-package-digest "${digest}" --expected-revision "${NUMBER}" --format json)" \
  || fail "the signed package does not verify against the root."
jq -e '.status == "VERIFIED"' <<< "${verified}" > /dev/null || fail "the signed package is not VERIFIED."
[ "$(jq -r '.timestamp.version' <<< "${verified}")" = "${NUMBER}" ] || fail "verified TUF version differs from the requested one."
jq -c --arg digest "${digest}" '{packageDigest: $digest, rules: .ruleDigest, expires: .timestamp.expires}' <<< "${verified}" > "${PACKAGE_DIR}/package.json"
