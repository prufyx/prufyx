#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Reads cli/knowledge/oldest-supported-client.txt of this checkout and writes
# the pinned ref and version as step outputs.
#
# Environment: GITHUB_WORKSPACE, GITHUB_OUTPUT.
set -euo pipefail
fail() { echo "::error::$*"; exit 1; }

: "${GITHUB_WORKSPACE:?}" "${GITHUB_OUTPUT:?}"
pinfile="${GITHUB_WORKSPACE}/cli/knowledge/oldest-supported-client.txt"
[ -f "${pinfile}" ] && [ "$(stat -c %s "${pinfile}")" -le 1024 ] || fail "cli/knowledge/oldest-supported-client.txt is missing or too large; nothing was signed or uploaded."
[ "$(grep -c '' "${pinfile}")" = 2 ] || fail "cli/knowledge/oldest-supported-client.txt must hold exactly the lines ref= and version=; nothing was signed or uploaded."
ref="$(sed -n '1p' "${pinfile}")"
ver="$(sed -n '2p' "${pinfile}")"
[[ "${ref}" =~ ^ref=[0-9a-f]{40}$ ]] || fail "the ref line of cli/knowledge/oldest-supported-client.txt is not a 40-hex commit; nothing was signed or uploaded."
[[ "${ver}" =~ ^version=v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+\.[0-9]+)?$ ]] || fail "the version line of cli/knowledge/oldest-supported-client.txt is not vMAJOR.MINOR.PATCH[-pre.N]; nothing was signed or uploaded."
{
  echo "ref=${ref#ref=}"
  echo "version=${ver#version=}"
} >> "${GITHUB_OUTPUT}"
