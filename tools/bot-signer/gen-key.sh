#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# gen-key.sh: generate one Ed25519 approval-bot signing key and the public
# entry that registers it in the owner-signed approval key file.
#
# usage: gen-key.sh --dir DIR --name <keyname> --kinds <k1,k2,...>
#                   --identity <login> --current-keys <web-approval-keys.json>
#                   [--days N] [--test-no-root]
#
#   --dir DIR        output directory (required, no default). It must not exist:
#                    it is created 0700 with a plain mkdir, so its parent must
#                    exist, be owned by the running user (root) and not be
#                    writable by group or others (checked; do not run with a
#                    parent an unprivileged user can write to)
#   --days N         key lifetime in days, 1..90 (default 89)
#   --test-no-root   test only: run without euid 0; --dir must then be a
#                    directory below the system temp dir whose name starts with
#                    "gen-key-test."
#
# Files written to DIR (never overwritten):
#   <keyname>                          private key, mode 0600
#   <keyname>.pub.json                 the public key entry
#   <keyname>.web-approval-keys.json   copy of --current-keys with the entry
#                                      added (and the identity added to "bots"
#                                      if absent); public content, the exact
#                                      bytes the printed digest covers
#
# Run once, as root, on the host that keeps the key. The script never edits the
# repository: it prints the new key entry, the private key (once), and the file
# digest the key file will have after the entry is added; the merged key file is
# for the owner to commit and pin.
#
# Assumptions: OpenSSL >= 1.1.1 (genpkey -algorithm ED25519, DER public key),
# jq >= 1.6, GNU coreutils (date -d, stat -c, realpath). No network is used.
set -euo pipefail
umask 077

MAX_DAYS=90
# The gate reads the key file with a 64 KiB limit.
MAX_KEYS_FILE_BYTES=65536
MAX_BOTS=8
# The approval-bot kinds the gate knows (closed list).
KNOWN_KINDS=(rule lineAttestation member repinBaseline gatePaths)

die() {
  printf 'gen-key: %s\n' "$*" >&2
  exit 1
}

usage() {
  sed -n '7,29p' "$0" >&2
  exit 2
}

name=""
kinds=""
identity=""
days=89
dir=""
current=""
test_no_root=0

while [ $# -gt 0 ]; do
  case "$1" in
    --name | --kinds | --identity | --days | --dir | --current-keys)
      [ $# -ge 2 ] || die "$1 needs a value"
      case "$1" in
        --name) name="$2" ;;
        --kinds) kinds="$2" ;;
        --identity) identity="$2" ;;
        --days) days="$2" ;;
        --dir) dir="$2" ;;
        --current-keys) current="$2" ;;
      esac
      shift 2
      ;;
    --test-no-root)
      test_no_root=1
      shift
      ;;
    -h | --help) usage ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ -n "$dir" ] && [ -n "$name" ] && [ -n "$kinds" ] && [ -n "$identity" ] && [ -n "$current" ] || usage

# A path that starts with "-" is never read as an option by jq, stat or mkdir.
case "$dir" in -*) dir="./${dir}" ;; esac
case "$current" in -*) current="./${current}" ;; esac

# Root, or the explicit test mode confined to a temp dir.
if [ "$(id -u)" -ne 0 ]; then
  [ "$test_no_root" -eq 1 ] || die "must run as root (euid 0)"
fi
if [ "$test_no_root" -eq 1 ]; then
  tmp_real="$(realpath -e "${TMPDIR:-/tmp}")"
  dir_real="$(realpath -m -- "$dir")"
  case "$dir_real" in
    "$tmp_real"/gen-key-test.*) ;;
    *) die "--test-no-root needs --dir below ${tmp_real}/gen-key-test.*" ;;
  esac
fi

# Input checks (fail closed, before anything is created).
[[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "bad --name"
[[ $identity =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}$ ]] || die "bad --identity"
[[ $days =~ ^[1-9][0-9]{0,2}$ ]] || die "bad --days"
[ "$days" -le "$MAX_DAYS" ] || die "--days is at most ${MAX_DAYS}"
[ -f "$current" ] && [ -r "$current" ] || die "--current-keys is not a readable file"

IFS=',' read -r -a kind_list <<<"$kinds"
[ "${#kind_list[@]}" -gt 0 ] || die "no kinds"
declare -A seen_kind=()
for k in "${kind_list[@]}"; do
  ok=0
  for known in "${KNOWN_KINDS[@]}"; do
    [ "$k" = "$known" ] && ok=1
  done
  [ "$ok" -eq 1 ] || die "unknown kind: ${k}"
  [ -z "${seen_kind[$k]:-}" ] || die "repeated kind: ${k}"
  seen_kind[$k]=1
done
if [ -n "${seen_kind[gatePaths]:-}" ] && [ "${#kind_list[@]}" -ne 1 ]; then
  die "kind gatePaths may not be combined with another kind"
fi

# The key file must be a key file, the identity must not be an owner, and the
# bots list must stay within the gate's limit: refuse before any key exists.
jq -e --arg ident "$identity" --argjson maxbots "$MAX_BOTS" '
  (.owners | type) == "array" and (.keys | type) == "array"
  and ((.owners | index($ident)) == null)
  and (((.bots // []) + [$ident] | unique | length) <= $maxbots)' "$current" >/dev/null \
  || die "--current-keys is not a key file, or the identity is an owner, or there are too many bots"

keyfile="${dir}/${name}"
pubfile="${dir}/${name}.pub.json"
mergedfile="${dir}/${name}.web-approval-keys.json"
for f in "$keyfile" "$pubfile" "$mergedfile"; do
  if [ -e "$f" ] || [ -L "$f" ]; then
    die "refusing: ${f} exists"
  fi
done

# Output directory: it must not exist; its parent must be ours and closed to
# group and others; it is created 0700 by a plain mkdir (which fails if the
# path exists, also as a symlink) and re-checked.
if [ -e "$dir" ] || [ -L "$dir" ]; then
  die "output directory ${dir} already exists"
fi
parent="$(dirname -- "$dir")"
[ -d "$parent" ] && [ ! -L "$parent" ] || die "parent ${parent} is not a plain directory"
[ "$(stat -c %u -- "$parent")" = "$(id -u)" ] || die "parent ${parent} is not owned by the running user"
parent_mode="$(stat -c %a -- "$parent")"
[ $((8#${parent_mode} & 8#022)) -eq 0 ] || die "parent ${parent} is writable by group or others"
# A failed run leaves no partial key behind; only files and the directory this
# run created are ever removed (the flags are set right after each create).
done_ok=0
made_dir=0
made_key=0
made_pub=0
made_merged=0
cleanup() {
  if [ "$done_ok" -ne 1 ]; then
    [ "$made_key" -eq 1 ] && rm -f -- "$keyfile"
    [ "$made_pub" -eq 1 ] && rm -f -- "$pubfile"
    [ "$made_merged" -eq 1 ] && rm -f -- "$mergedfile"
    [ "$made_dir" -eq 1 ] && rmdir -- "$dir" 2>/dev/null
  fi
  return 0
}
trap cleanup EXIT
mkdir -m 0700 -- "$dir" || die "cannot create ${dir}"
made_dir=1
[ -d "$dir" ] && [ ! -L "$dir" ] || die "${dir} is not a plain directory"
[ "$(stat -c %u -- "$dir")" = "$(id -u)" ] || die "${dir} is not owned by the running user"
[ "$(stat -c %a -- "$dir")" = "700" ] || die "${dir} is not mode 0700"

# Everything that can fail without side effects runs before the key exists.
not_after="$(date -u -d "+${days} days" +%Y-%m-%dT%H:%M:%SZ)"
kinds_json="$(printf '%s\n' "${kind_list[@]}" | jq -R . | jq -sc .)"

# Exclusive create (never overwrites), then fill.
(
  set -C
  : >"$keyfile"
) 2>/dev/null || die "refusing: ${keyfile} exists"
made_key=1
chmod 0600 -- "$keyfile"
openssl genpkey -algorithm ED25519 -out "$keyfile" 2>/dev/null
[ -s "$keyfile" ] || die "key generation failed"

# Raw public key: the DER SubjectPublicKeyInfo of Ed25519 is a fixed 12-byte
# prefix followed by the 32 raw bytes.
der_hex="$(openssl pkey -in "$keyfile" -pubout -outform DER 2>/dev/null | od -An -tx1 -v | tr -d ' \n')"
[ "${#der_hex}" -eq 88 ] && [ "${der_hex:0:24}" = "302a300506032b6570032100" ] || die "unexpected public key encoding"
pub_hex="${der_hex:24}"
[[ $pub_hex =~ ^[0-9a-f]{64}$ ]] || die "bad public key"
# keyId: sha256 of the raw public key, taken from the same hex as publicKey.
hex2bin() {
  local i
  for ((i = 0; i < ${#1}; i += 2)); do
    printf '%b' "\\x${1:i:2}"
  done
}
[ "$(hex2bin "$pub_hex" | wc -c)" -eq 32 ] || die "bad public key length"
key_id="sha256:$(hex2bin "$pub_hex" | sha256sum | cut -d' ' -f1)"
[[ $key_id =~ ^sha256:[0-9a-f]{64}$ ]] || die "bad key id"
[ "$key_id" != "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ] || die "key id is the hash of empty input"

entry="$(jq -n \
  --arg keyId "$key_id" \
  --arg publicKey "$pub_hex" \
  --arg notAfter "$not_after" \
  --argjson kinds "$kinds_json" \
  --arg identity "$identity" \
  '{keyId: $keyId, publicKey: $publicKey, notAfter: $notAfter, tier: "approval-bot", kinds: $kinds, identity: $identity}')"
(
  set -C
  printf '%s\n' "$entry" >"$pubfile"
) || die "cannot write ${pubfile}"
made_pub=1

# Merge into a copy of the current key file; the identity must be a bot login
# of the file (the gate refuses an approval-bot key whose identity is not).
merged="$(jq --argjson entry "$entry" --arg ident "$identity" --argjson maxbots "$MAX_BOTS" '
  if (.keys | type) != "array" or (.owners | type) != "array" then error("not a key file") else . end
  | if (.owners | index($ident)) != null then error("identity is an owner") else . end
  | if (.keys | map(.keyId) | index($entry.keyId)) != null then error("key id already present") else . end
  | .bots = ((.bots // []) | if index($ident) != null then . else . + [$ident] end)
  | if (.bots | length) > $maxbots then error("too many bots") else . end
  | .keys += [$entry]' "$current")" || die "cannot merge the entry into ${current}"
(
  set -C
  printf '%s\n' "$merged" >"$mergedfile"
) || die "cannot write ${mergedfile}"
made_merged=1
merged_size="$(stat -c %s "$mergedfile")"
[ "$merged_size" -le "$MAX_KEYS_FILE_BYTES" ] || die "merged key file is too large"

# The gate pins a key file by sha256 of its bytes with one trailing newline
# removed (provenance.go pinnedDigest).
body="$(
  cat "$mergedfile"
  printf x
)"
body="${body%x}"
body="${body%$'\n'}"
digest="sha256:$(printf '%s' "$body" | sha256sum | cut -d' ' -f1)"

done_ok=1

printf '== 1. Public entry (member of the "keys" array) ==\n%s\n\n' "$entry"
printf '== 2. PRIVATE KEY: shown once. Store it in the password manager now. ==\n'
printf '== It is also in %s (root only). Do not paste it anywhere else. ==\n' "$keyfile"
cat -- "$keyfile"
printf '== end of private key ==\n\n'
printf '== 3. Key file after adding this entry ==\n'
printf 'merged file: %s\n' "$mergedfile"
printf 'WEB_APPROVAL_KEYS_DIGEST: %s\n' "$digest"
printf 'Commit the merged file byte for byte as cli/knowledge/trust/web-approval-keys.json,\n'
printf 'owner-signed, then set the pin to the digest above.\n'
