#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Release check: the move from the local knowledge store of a released program
# to a release candidate.
#
# For every released program and published knowledge revision listed in the
# fixtures file, the released program imports the revision into the default
# store of an empty home directory. The candidate then works on a copy of it:
#   a  scan             c  db status
#   b  db update        d  scan again
# plus every remedy the first scan prints, followed as written, and the
# controls: an older package must never replace a newer one, and every old store,
# damaged or changed, must stay exit 3.
#
# One line per case: PASS, FAIL or NA, then program, revision, step, exit code
# and the first words of the output. NA is only a released program that refuses
# a revision as too new for it (exit 15), so that store cannot exist, or a
# rollback case that proves nothing because the candidate refuses that older
# package even into an empty home (the store must still be unchanged). Any FAIL,
# a setup that does not work, or a program that could take no revision at all
# gives exit 1. Usage and missing inputs give exit 2.
#
# usage: scripts/old-store-move.sh [--packages DIR] [--fixtures FILE] [--out DIR] CANDIDATE
#        scripts/old-store-move.sh [--fixtures FILE] --fetch-packages DIR
#
#   --packages DIR  packages already fetched (cncf-projects-<revision>.tar);
#                   without it they are fetched with gh, which needs a login.
#   --out DIR       keep the full outputs and results.tsv here.
#
# Needs: bash, curl, tar, sha256sum, jq; gh and unzip only to fetch packages.
# The check uses the network (release downloads and the candidate's db update)
# and runs on Linux amd64 or arm64.
#
# Signed metadata of a published revision expires 14 days after signing. An
# expired revision cannot be imported, which fails the check: move the
# revisions in the fixtures file forward for each release.
set -uo pipefail
export LC_ALL=C

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
fixtures="${root}/scripts/old-store-move.fixtures"
trust_root="${root}/cli/internal/knowledgepin/root.json"
repo="prufyx/prufyx"
packages="" out="" fetch_only="" candidate=""

die() { printf 'old-store-move: %s\n' "$*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --packages) packages=${2:?}; shift 2 ;;
    --fixtures) fixtures=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    --fetch-packages) fetch_only=${2:?}; shift 2 ;;
    -h | --help) sed -n '3,/^set -u/p' "$0" | sed '$d'; exit 0 ;;
    -*) die "unknown argument $1" ;;
    *) [ -z "${candidate}" ] || die "one candidate only"; candidate=$1; shift ;;
  esac
done

[ -s "${fixtures}" ] || die "no fixtures file"
umask 077
work=$(mktemp -d) || die "no work directory"
trap 'rm -rf "${work}"' EXIT

digest_of() { sha256sum "$1" | cut -d' ' -f1; }

# Fixture lines: "package REV ARTIFACT_ID SHA256" and "program VERSION ARCH SHA256".
revisions=() versions=()
while read -r kind a b c; do
  case "${kind}" in
    package) revisions+=("${a}") ;;
    program) case " ${versions[*]-} " in *" ${a} "*) ;; *) versions+=("${a}") ;; esac ;;
    start) start=${a} ;;
  esac
done < "${fixtures}"
: "${start:?fixtures file names no start revision}"

fixture() { awk -v k="$1" -v a="$2" -v f="$3" '$1 == k && $2 == a { print $f }' "${fixtures}"; }

fetch_package() { # revision destination-dir
  local id want file="$2/cncf-projects-$1.tar"
  id=$(fixture package "$1" 3) want=$(fixture package "$1" 4)
  [ -f "${file}" ] && [ "$(digest_of "${file}")" = "${want}" ] && return 0
  command -v gh >/dev/null && command -v unzip >/dev/null || return 1
  gh api "repos/${repo}/actions/artifacts/${id}/zip" > "${work}/a.zip" || return 1
  [ "$(unzip -Z1 "${work}/a.zip")" = "cncf-projects.tar" ] || return 1
  unzip -p "${work}/a.zip" cncf-projects.tar > "${file}" || return 1
  [ "$(digest_of "${file}")" = "${want}" ] || { rm -f "${file}"; return 1; }
}

if [ -n "${fetch_only}" ]; then
  mkdir -p "${fetch_only}" || die "cannot create ${fetch_only}"
  for rev in "${revisions[@]}"; do
    fetch_package "${rev}" "${fetch_only}" || die "revision ${rev} cannot be fetched or its digest differs"
    printf 'revision %s sha256:%s\n' "${rev}" "$(digest_of "${fetch_only}/cncf-projects-${rev}.tar")"
  done
  exit 0
fi

[ -n "${candidate}" ] && [ -x "${candidate}" ] || die "give the candidate binary"
candidate=$(CDPATH= cd -- "$(dirname -- "${candidate}")" && pwd -P)/$(basename -- "${candidate}")
[ -s "${trust_root}" ] || die "no pinned trust root in this checkout"
command -v jq >/dev/null || die "jq is needed"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) arch=amd64 ;;
  Linux-aarch64) arch=arm64 ;;
  *) die "Linux amd64 or arm64 only" ;;
esac

if [ -z "${out}" ]; then out="${work}/out"; fi
mkdir -p "${out}/logs" || die "cannot create the output directory"
out=$(CDPATH= cd -- "${out}" && pwd -P)
results="${out}/results.tsv"
printf 'result\tprogram\trevision\tstep\texit\twords\n' > "${results}"
failed=0

# Packages, checked against the fixtures' digests.
if [ -z "${packages}" ]; then packages="${work}/packages"; mkdir -p "${packages}"; fi
for rev in "${revisions[@]}"; do
  want=$(fixture package "${rev}" 4)
  fetch_package "${rev}" "${packages}" || die "revision ${rev} is not available with the recorded digest"
  [ "$(digest_of "${packages}/cncf-projects-${rev}.tar")" = "${want}" ] || die "revision ${rev}: digest differs"
done

# Released programs, checked against the fixtures' digests.
declare -A old
for v in "${versions[@]}"; do
  name="prufyx_${v}_linux_${arch}"
  want=$(awk -v v="${v}" -v a="${arch}" '$1 == "program" && $2 == v && $3 == a { print $4 }' "${fixtures}")
  [ -n "${want}" ] || die "no digest for ${name}"
  curl --proto '=https' --proto-redir '=https' -fsSL --max-time 300 -o "${work}/${name}.tar.gz" \
    "https://github.com/${repo}/releases/download/${v}/${name}.tar.gz" || die "cannot download ${name}"
  [ "$(digest_of "${work}/${name}.tar.gz")" = "${want}" ] || die "${name}: digest differs, nothing was run"
  mkdir -p "${work}/bin/${v}"
  tar -xzf "${work}/${name}.tar.gz" -C "${work}/bin/${v}" || die "cannot unpack ${name}"
  old[${v}]="${work}/bin/${v}/${name}/prufyx"
done

# The input of every scan: one object of an API removed by the target release,
# so a working scan must answer BLOCKED (10).
mkdir -p "${work}/input"
cat > "${work}/input/cronjob.yaml" <<'YAML'
apiVersion: batch/v1beta1
kind: CronJob
metadata:
  name: example
  namespace: default
spec:
  schedule: "0 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: example
              image: example.com/example:1.0
YAML
scan_args=(scan "${work}/input/cronjob.yaml" --from kubernetes=1.24.17 --to kubernetes=1.25.0
  --distribution official_upstream --resource-scope-complete --target-api-apply-required)
want_scan=10

# run HOME PROGRAM ARGS...: an empty environment, so only this home is read.
# Sets rc and text.
n=0
run() {
  local home=$1
  shift
  n=$((n + 1))
  log="${out}/logs/$(printf '%04d' "${n}").txt"
  (cd "${work}/input" && env -i HOME="${home}" PATH=/usr/bin:/bin timeout 300 "$@") > "${log}" 2>&1
  rc=$?
  printf '\n[exit %s] %s\n' "${rc}" "$*" >> "${log}"
  text=$(sed '$d' "${log}")
}
words() {
  printf '%s\n' "${text}" | grep -E 'KNOWLEDGE|INTEGRITY|BLOCKED|UNKNOWN|PASS|IMPORTED|UPDATED|CURRENT|knowledge|database|failed|selected revision|reason:|status' |
    head -n 3 | tr '\t\n' '  ' | cut -c1-300
}
line() { # result program revision step exit words
  [ "$1" != FAIL ] || failed=1
  printf '%s %s rev%s %s exit=%s %s\n' "$1" "$2" "$3" "$4" "$5" "$6"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "$6" >> "${results}"
}
verdict() { if "$@"; then echo PASS; else echo FAIL; fi; }

store_of() { printf '%s/.local/share/prufyx/knowledge/cncf-projects' "$1"; }
fresh() { # source-home -> new copy of it, printed
  local d
  d=$(mktemp -d "${work}/home.XXXXXX") || exit 2
  cp -a "$1/." "${d}/" || exit 2
  printf '%s' "${d}"
}
# snapshot STORE: names, modes and content of every file, without the lock and
# the clock floor, which any command may move.
snapshot() { (cd "$1" 2>/dev/null && find . -type f ! -name .lock ! -name clock-floor.json -printf '%m ' -exec sha256sum {} \; | sort -k3); }
selected() { # home -> the revision number the candidate's db status reports
  env -i HOME="$1" PATH=/usr/bin:/bin "${candidate}" db status --format json 2>/dev/null |
    jq -r '.selectedRevision // empty' 2>/dev/null
}

import_args() { # package store
  printf '%s\n' db import "$1" --db-root "$2" --profile cncf-projects \
    --bootstrap-root "${trust_root}" --bootstrap-root-digest "sha256:$(digest_of "${trust_root}")"
}
# older_import HOME REV: the candidate imports the package one revision older
# than REV over the store. It must be refused and the store must not change.
# The refusal shows rollback protection only when the candidate takes that
# package into an empty home; otherwise the case is NA, not PASS.
older_import() {
  local home=$1 rev=$2 program=$3 label=$4 older before store
  older=$((rev - 1))
  store=$(store_of "${home}")
  if [ ! -f "${packages}/cncf-projects-${older}.tar" ]; then
    line FAIL "${program}" "${label}" "rollback" - "no package of revision ${older} to try"
    return
  fi
  before=$(snapshot "${store}")
  mapfile -t args < <(import_args "${packages}/cncf-projects-${older}.tar" "${store}")
  # An established store takes no bootstrap arguments.
  run "${home}" "${candidate}" "${args[@]:0:7}"
  local got=${rc} said result=FAIL note
  said=$(words)
  note="db import of older revision ${older} refused, store unchanged"
  case "${got}" in
    3 | 12 | 15) [ -n "${before}" ] && [ "${before}" = "$(snapshot "${store}")" ] && result=PASS ;;
  esac
  if [ "${result}" = PASS ] && ! alone "${older}"; then
    result=NA
    note="older revision ${older}: store unchanged, rollback not proven (the candidate refuses this package by itself)"
  fi
  line "${result}" "${program}" "${label}" "rollback: ${note}" "${got}" "${said}"
}
# alone REV: does the candidate take this package into an empty home?
declare -A alone_rc
alone() {
  if [ -z "${alone_rc[$1]-}" ]; then
    local home args
    home=$(mktemp -d "${work}/alone.XXXXXX") || exit 2
    mkdir -p "$(dirname "$(store_of "${home}")")"
    mapfile -t args < <(import_args "${packages}/cncf-projects-$1.tar" "$(store_of "${home}")")
    run "${home}" "${candidate}" "${args[@]}"
    alone_rc[$1]=${rc}
  fi
  [ "${alone_rc[$1]}" = 0 ]
}

# damage HOME KIND: damaged = the largest file cut in half; changed = one byte
# of it altered, same size; selection, trust = one byte of selection.json or of
# trust/current.json altered.
damage() {
  local store file size at byte
  store=$(store_of "$1")
  if [ "$2" = selection ]; then
    file="${store}/selection.json"
  elif [ "$2" = trust ]; then
    file="${store}/trust/current.json"
  else
    file=$(find "${store}" -type f ! -name .lock -printf '%s %p\n' | sort -rn | head -n 1 | cut -d' ' -f2-)
  fi
  [ -f "${file}" ] || return 1
  size=$(stat -c %s "${file}")
  chmod u+w "${file}"
  if [ "$2" = damaged ]; then
    truncate -s $((size / 2)) "${file}"
  else
    at=$((size / 2))
    byte=$(dd if="${file}" bs=1 skip="${at}" count=1 2>/dev/null)
    if [ "${byte}" = 0 ]; then byte=1; else byte=0; fi
    printf '%s' "${byte}" | dd of="${file}" bs=1 seek="${at}" conv=notrunc 2>/dev/null
  fi
}
controls() { # source-home program label
  local kind home store broken
  for kind in damaged changed selection trust; do
    home=$(fresh "$1")
    store=$(store_of "${home}")
    if ! damage "${home}" "${kind}"; then
      line FAIL "$2" "$3" "${kind} store: could not be prepared" - ""
      continue
    fi
    broken=$(snapshot "${store}")
    run "${home}" "${candidate}" "${scan_args[@]}"
    line "$(verdict test "${rc}" = 3)" "$2" "$3" "${kind} store: scan stays 3" "${rc}" "$(words)"
    run "${home}" "${candidate}" db status
    line "$(verdict test "${rc}" = 3)" "$2" "$3" "${kind} store: db status stays 3" "${rc}" "$(words)"
    run "${home}" "${candidate}" db update
    local same="store unchanged"
    [ "${broken}" = "$(snapshot "${store}")" ] || same="store CHANGED"
    line "$(verdict test "${rc}" = 3 -a "${same}" = "store unchanged")" "$2" "$3" "${kind} store: db update stays 3 (${same})" "${rc}" "$(words)"
    run "${home}" "${candidate}" "${scan_args[@]}"
    line "$(verdict test "${rc}" = 3)" "$2" "$3" "${kind} store: scan after db update stays 3" "${rc}" "$(words)"
  done
}

# advice SOURCE-HOME PROGRAM REV OUTPUT: every remedy named in the output of the
# first scan, each on its own copy of the old store.
advice() {
  local source=$1 program=$2 rev=$3 said=$4 home store path found=0 first note
  if grep -qF 'prufyx db update' <<< "${said}"; then
    found=1
    home=$(fresh "${source}")
    run "${home}" "${candidate}" db update
    first=${rc}
    run "${home}" "${candidate}" "${scan_args[@]}"
    line "$(verdict test "${first}" = 0 -a "${rc}" = "${want_scan}")" "${program}" "${rev}" \
      "advice 'prufyx db update', then scan (update exit ${first})" "${rc}" "$(words)"
  fi
  path=$(sed -n 's/.*remove \(\/[^ ]*\) and run `prufyx db update`.*/\1/p' <<< "${said}" | head -n 1)
  if [ -n "${path}" ] || grep -qF 'remove it' <<< "${said}"; then
    found=1
    home=$(fresh "${source}")
    store=$(store_of "${home}")
    note="the path is not printed"
    if [ -n "${path}" ]; then
      note="printed path"
      # The printed path is that of the copy that was scanned.
      if [ "${path}" != "$(store_of "${source_scanned}")" ]; then
        line FAIL "${program}" "${rev}" "advice 'remove <dir>': the printed directory is not the store" - "${path}"
        path=""
      fi
    fi
    rm -rf -- "${store}"
    first=0
    if [ -n "${path}" ]; then
      run "${home}" "${candidate}" db update
      first=${rc}
    fi
    run "${home}" "${candidate}" "${scan_args[@]}"
    line "$(verdict test "${first}" = 0 -a "${rc}" = "${want_scan}")" "${program}" "${rev}" \
      "advice 'remove the store', then scan (${note})" "${rc}" "$(words)"
  fi
  if grep -qF -- '--knowledge=embedded' <<< "${said}"; then
    found=1
    home=$(fresh "${source}")
    run "${home}" "${candidate}" "${scan_args[@]}" --knowledge=embedded
    line "$(verdict test "${rc}" = "${want_scan}")" "${program}" "${rev}" "advice '--knowledge=embedded'" "${rc}" "$(words)"
  fi
  [ "${found}" = 1 ] || line PASS "${program}" "${rev}" "advice: the first scan printed none" - ""
}

for v in "${versions[@]}"; do
  built=0
  for rev in "${revisions[@]}"; do
    [ "${rev}" -ge "${start}" ] || continue
    source_home=$(mktemp -d "${work}/old.XXXXXX") || exit 2
    store=$(store_of "${source_home}")
    mkdir -p "$(dirname "${store}")"
    mapfile -t args < <(import_args "${packages}/cncf-projects-${rev}.tar" "${store}")
    run "${source_home}" "${old[${v}]}" "${args[@]}"
    if [ "${rc}" = 15 ]; then
      line NA "${v}" "${rev}" "old db import: refused as too new, no such store" "${rc}" "$(words)"
      continue
    fi
    if [ "${rc}" != 0 ] || [ ! -f "${store}/selection.json" ]; then
      line FAIL "${v}" "${rev}" "old db import: store not built" "${rc}" "$(words)"
      continue
    fi
    line PASS "${v}" "${rev}" "old db import" "${rc}" "$(words)"
    built=$((built + 1))

    # a: an intact store gives the scan's answer, or exit 3 that names db update
    # (which b, d and the advice lines then have to prove).
    source_scanned=$(fresh "${source_home}")
    run "${source_scanned}" "${candidate}" "${scan_args[@]}"
    said=${text}
    if [ "${rc}" = "${want_scan}" ]; then result=PASS
    elif [ "${rc}" = 3 ] && grep -qF 'prufyx db update' <<< "${said}"; then result=PASS
    else result=FAIL; fi
    line "${result}" "${v}" "${rev}" "a scan" "${rc}" "$(words)"
    advice "${source_home}" "${v}" "${rev}" "${said}"

    home=$(fresh "${source_home}")
    run "${home}" "${candidate}" db update
    line "$(verdict test "${rc}" = 0)" "${v}" "${rev}" "b db update" "${rc}" "$(words)"
    run "${home}" "${candidate}" db status
    now=$(selected "${home}")
    number=$(printf '%s' "${now}" | grep -oE '[0-9]+' | tail -n 1)
    line "$(verdict test "${rc}" = 0 -a "${number:-0}" -ge "${rev}")" "${v}" "${rev}" "c db status (selected ${now:-none})" "${rc}" "$(words)"
    run "${home}" "${candidate}" "${scan_args[@]}"
    line "$(verdict test "${rc}" = "${want_scan}")" "${v}" "${rev}" "d scan" "${rc}" "$(words)"
    if [ -n "${number}" ]; then
      older_import "${home}" "${number}" "${v}" "${rev}-updated"
    else
      line FAIL "${v}" "${rev}" "rollback after update: no selected revision to compare" - ""
    fi
    home=$(fresh "${source_home}")
    older_import "${home}" "${rev}" "${v}" "${rev}"
    controls "${source_home}" "${v}" "${rev}"
  done
  [ "${built}" -gt 0 ] || line FAIL "${v}" "-" "no old store of any revision" - ""
done

# Controls on a store the candidate built itself.
own=$(mktemp -d "${work}/own.XXXXXX") || exit 2
run "${own}" "${candidate}" db update
line "$(verdict test "${rc}" = 0)" candidate "-" "db update into an empty home" "${rc}" "$(words)"
if [ "${rc}" = 0 ]; then
  run "${own}" "${candidate}" "${scan_args[@]}"
  line "$(verdict test "${rc}" = "${want_scan}")" candidate "-" "scan of its own store" "${rc}" "$(words)"
  number=$(selected "${own}" | grep -oE '[0-9]+' | tail -n 1)
  older_import "$(fresh "${own}")" "${number:-0}" candidate "${number:-none}"
  controls "${own}" candidate "${number:-none}"
fi

count() { awk -F'\t' -v r="$1" 'NR > 1 && $1 == r' "${results}" | wc -l; }
printf 'old-store-move: %s PASS, %s FAIL, %s NA\n' "$(count PASS)" "$(count FAIL)" "$(count NA)"
exit "${failed}"
