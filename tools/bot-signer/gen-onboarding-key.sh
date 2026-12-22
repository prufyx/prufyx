#!/bin/bash -p
# SPDX-License-Identifier: AGPL-3.0-only
#
# gen-onboarding-key.sh: generate one Ed25519 onboarding-bot signing key, the
# public entry prufyx-bot-signer reads next to it, and the approval key file
# with the new key pinned.
#
# usage: gen-onboarding-key.sh --dir DIR --name NAME --identity LOGIN
#            --current-keys FILE --current-digest sha256:HEX
#            [--days N] [--replace-keyid sha256:HEX] [--test-no-root]
#
#   --dir DIR           output directory, absolute, without links. It must not
#                       exist; it is created 0700. Every directory above it
#                       must be owned by root and not writable by group or
#                       others
#   --name NAME         file name of the private key
#   --identity LOGIN    bot login; it must already be in "bots" of FILE
#   --current-keys      the approval key file of the main branch
#   --current-digest    the digest pinned for it today; the file must match
#   --days N            key lifetime in days, 5..90 (default 89)
#   --replace-keyid     required at rotation: the one active onboarding-bot key
#                       of FILE, which is removed. Only one may be active
#   --test-no-root      test only: run without euid 0; DIR must then be below a
#                       "gen-key-test.*" directory of the system temp dir.
#                       Refused as root
#
# Run only an installed copy, taken from a checked commit and owned by root,
# mode 0755 (README.md says how). Run it by its path, so that its first line
# (bash -p) applies: no startup file is read and no function is imported from
# the environment. The script refuses to run without -p, as a link, or from a
# file that is not the running user's or is writable by group or others.
#
# Files written to DIR, mode 0600:
#   NAME                          private key, PKCS #8 PEM; never printed, and
#                                 it never leaves this host
#   NAME.pub.json                 local entry, "kinds": ["onboarding"]
#   NAME.web-approval-keys.json   FILE with the new key; no "kinds"
#
# Run once by the owner, as root, on the host that keeps the key. It needs
# bash, openssl, jq and GNU coreutils and uses no network. It edits no
# repository: it prints the key id and the digest of the merged key file.
set -euo pipefail
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
unset OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES

# The gate refuses a bot key that ends more than 90 days ahead, and signs
# nothing with one that has 4 days or less left.
MIN_DAYS=5
MAX_DAYS=90
MAX_KEYS_FILE_BYTES=65536

die() {
  printf 'gen-onboarding-key: %s\n' "$*" >&2
  exit 1
}

# No core dump may hold the key.
ulimit -c 0 || die "cannot turn off core dumps"

dir="" name="" identity="" current="" current_digest="" replace="" days=89
test_no_root=0
declare -A given=()
while [ $# -gt 0 ]; do
  case "$1" in
    --dir | --name | --identity | --current-keys | --current-digest | --days | --replace-keyid)
      [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"
      [ -z "${given[$1]:-}" ] || die "$1 given twice"
      given[$1]=1
      case "$1" in
        --dir) dir="$2" ;;
        --name) name="$2" ;;
        --identity) identity="$2" ;;
        --current-keys) current="$2" ;;
        --current-digest) current_digest="$2" ;;
        --days) days="$2" ;;
        --replace-keyid) replace="$2" ;;
      esac
      shift 2
      ;;
    --test-no-root)
      test_no_root=1
      shift
      ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || [ "$test_no_root" -eq 1 ] || die "must run as root (euid 0)"
[ "$test_no_root" -eq 0 ] || [ "$(id -u)" -ne 0 ] || die "--test-no-root is refused as root"
self="${BASH_SOURCE[0]}"
[[ -o privileged ]] && [ -f "$self" ] && [ ! -L "$self" ] &&
  [ "$(stat -c %u -- "$self")" = "$(id -u)" ] && [ $((8#$(stat -c %a -- "$self") & 8#022)) -eq 0 ] ||
  die "run an installed copy by its path: a plain file of the running user, closed to group and others (README.md)"
[ -n "$dir" ] && [ -n "$name" ] && [ -n "$identity" ] && [ -n "$current" ] && [ -n "$current_digest" ] ||
  die "--dir, --name, --identity, --current-keys and --current-digest are required"
[[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ && $name != *.json ]] || die "bad --name"
[[ $identity =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}$ ]] || die "bad --identity"
[[ $days =~ ^[1-9][0-9]?$ ]] && [ "$days" -ge "$MIN_DAYS" ] && [ "$days" -le "$MAX_DAYS" ] ||
  die "--days is ${MIN_DAYS}..${MAX_DAYS}"

# DIR is absolute, clean and reached through no link.
[[ $dir == /* ]] && [ "$(realpath -m -- "$dir")" = "$dir" ] || die "--dir is not an absolute, clean path without links"
[ ! -e "$dir" ] && [ ! -L "$dir" ] || die "output directory ${dir} already exists"
stop=/
if [ "$test_no_root" -eq 1 ]; then
  tmp_real="$(realpath -e -- "${TMPDIR:-/tmp}")"
  rest="${dir#"$tmp_real"/}"
  [ "$rest" != "$dir" ] && [[ $rest == gen-key-test.*/* ]] || die "--test-no-root needs --dir below ${tmp_real}/gen-key-test.*"
  stop="${tmp_real}/${rest%%/*}"
fi
d="$(dirname -- "$dir")"
while :; do
  [ -d "$d" ] && [ ! -L "$d" ] || die "${d} is not a plain directory"
  [ "$(stat -c %u -- "$d")" = "$(id -u)" ] || die "${d} is not owned by the running user"
  [ $((8#$(stat -c %a -- "$d") & 8#022)) -eq 0 ] || die "${d} is writable by group or others"
  [ "$d" = "$stop" ] || [ "$d" = / ] && break
  d="$(dirname -- "$d")"
done

# The digest the gate pins: sha256 of the bytes without one final newline.
digest_of() {
  local body hex
  # errexit does not reach into $(...): every failure is passed on by hand.
  body="$(
    cat -- "$1" || exit 1
    printf x
  )" || return 1
  body="${body%x}"
  body="${body%$'\n'}"
  hex="$(printf '%s' "$body" | sha256sum | cut -d' ' -f1)" || return 1
  [[ $hex =~ ^[0-9a-f]{64}$ ]] || return 1
  printf 'sha256:%s' "$hex"
}

[ -f "$current" ] && [ ! -L "$current" ] && [ -r "$current" ] || die "--current-keys is not a readable plain file"
[ "$(stat -c %s -- "$current")" -le "$MAX_KEYS_FILE_BYTES" ] || die "--current-keys is too large"
# One read: every later step uses these bytes. The x keeps the final newline.
base="$(
  cat -- "$current" || exit 1
  printf x
)" || die "cannot read --current-keys"
base="${base%x}"
[ "$(digest_of <(printf '%s' "$base"))" = "$current_digest" ] ||
  die "--current-keys does not match --current-digest"
jq -e '.schema == "prufyx.io/web-approval-keys/v1" and .role == "web-approval"
  and (.owners | type) == "array" and (.keys | type) == "array"' <<<"$base" >/dev/null ||
  die "--current-keys is not an approval key file"
jq -e --arg i "$identity" '((.bots // []) | index($i)) != null and (.owners | index($i)) == null' <<<"$base" >/dev/null ||
  die "--identity is not a bot of --current-keys"

# Exactly one onboarding-bot key may be active. An unreadable time stops here.
active="$(jq -r '[.keys[] | select(.tier == "onboarding-bot" and (.notAfter | fromdateiso8601) > now) | .keyId] | join(" ")' <<<"$base")" ||
  die "cannot read the onboarding-bot entries of --current-keys"
[[ $active != *" "* ]] || die "more than one onboarding-bot key is active: ${active}"
if [ -n "$active" ]; then
  [ "$replace" = "$active" ] || die "--replace-keyid must name the one active onboarding-bot key: ${active}"
else
  [ -z "$replace" ] || die "--replace-keyid given, but no onboarding-bot key is active"
fi

not_after="$(date -u -d "+${days} days" +%Y-%m-%dT%H:%M:%SZ)"
keyfile="${dir}/${name}"
pubfile="${dir}/${name}.pub.json"
mergedfile="${dir}/${name}.web-approval-keys.json"

# A failed run leaves nothing: only what this run created is removed.
done_ok=0
made_dir=0
cleanup() {
  if [ "$done_ok" -ne 1 ] && [ "$made_dir" -eq 1 ]; then
    rm -f -- "$keyfile" "$pubfile" "$mergedfile"
    rmdir -- "$dir" 2>/dev/null || true
  fi
}
trap cleanup EXIT
mkdir -m 0700 -- "$dir" || die "cannot create ${dir}"
made_dir=1
[ "$(stat -c '%u %a' -- "$dir")" = "$(id -u) 700" ] || die "${dir} is not ours with mode 0700"
set -C # no redirect below overwrites a file

openssl genpkey -algorithm ED25519 -out "$keyfile" >/dev/null 2>&1 || die "key generation failed"
chmod 0600 -- "$keyfile"
[ -s "$keyfile" ] || die "key generation failed"

# The DER public key of Ed25519 is a fixed 12-byte prefix and the 32 raw bytes.
der_hex="$(openssl pkey -in "$keyfile" -pubout -outform DER 2>/dev/null | od -An -tx1 -v | tr -d ' \n')"
[ "${#der_hex}" -eq 88 ] && [ "${der_hex:0:24}" = "302a300506032b6570032100" ] || die "unexpected public key encoding"
pub_hex="${der_hex:24}"
[[ $pub_hex =~ ^[0-9a-f]{64}$ ]] || die "bad public key"
key_id="sha256:$(openssl pkey -in "$keyfile" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -d' ' -f1)"
[[ $key_id =~ ^sha256:[0-9a-f]{64}$ ]] || die "bad key id"

# The local entry names its kinds; the pinned entry must not (the gate then
# refuses the whole key file).
pinned="$(jq -n --arg k "$key_id" --arg p "$pub_hex" --arg n "$not_after" --arg i "$identity" \
  '{keyId: $k, publicKey: $p, notAfter: $n, tier: "onboarding-bot", identity: $i}')"
jq '. + {kinds: ["onboarding"]}' <<<"$pinned" >"$pubfile" || die "cannot write ${pubfile}"
jq --argjson e "$pinned" --arg old "$replace" '
  if ([.keys[].keyId] | index($e.keyId)) != null then error("key id already present") else . end
  | .keys |= (map(select($old == "" or .keyId != $old)) + [$e])' <<<"$base" >"$mergedfile" ||
  die "cannot write ${mergedfile}"
[ "$(stat -c %s -- "$mergedfile")" -le "$MAX_KEYS_FILE_BYTES" ] || die "the merged key file is too large"
chmod 0600 -- "$pubfile" "$mergedfile"
digest="$(digest_of "$mergedfile")" || die "cannot digest ${mergedfile}"
# Files and directory entries are on disk before success is reported.
sync -- "$keyfile" "$pubfile" "$mergedfile" "$dir" "$(dirname -- "$dir")" || die "sync failed"

done_ok=1
printf 'keyId: %s\n' "$key_id"
printf 'notAfter: %s\n' "$not_after"
printf 'private key: %s (not shown; it stays on this host)\n' "$keyfile"
printf 'merged key file: %s\n' "$mergedfile"
printf 'WEB_APPROVAL_KEYS_DIGEST: %s\n' "$digest"
printf 'Commit the merged file byte for byte as cli/knowledge/trust/web-approval-keys.json,\n'
printf 'owner-signed, and set the pin of the gate and of the helper to the digest above.\n'
