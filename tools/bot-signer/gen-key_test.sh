#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Test of gen-key.sh. Runs the script only with --test-no-root against a
# temporary directory; no key outside that directory is touched. Needs bash,
# openssl, jq, sha256sum.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="${here}/gen-key.sh"
T="$(mktemp -d -t gen-key-test.XXXXXX)"
trap 'rm -rf -- "$T"' EXIT

fails=0
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  fails=$((fails + 1))
}
pass() { printf 'ok: %s\n' "$*"; }
check() { # check <description> <command...>
  local d="$1"
  shift
  if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi
}

# A current key file in the shape the gate pins (one owner key, one
# onboarding-bot key).
cat >"$T/current.json" <<'EOF'
{
  "schema": "prufyx.io/web-approval-keys/v1",
  "role": "web-approval",
  "owners": [
    "airstand"
  ],
  "keys": [
    {
      "keyId": "sha256:a800a216a7a5ca9564d833eff2f59c71965e0d0772745e6e841f639600ba345e",
      "publicKey": "017df93925df41dfa873b55664ed44b8d563d4e656b9288b7fdfb150425c274c",
      "notAfter": "2027-10-16T00:00:00Z"
    },
    {
      "keyId": "sha256:f25122006c39056826999433c0c100392d1de23462d5b56ee3ba5ad45e874e99",
      "publicKey": "1cdb12becfce116d0db39ab1970fc5c6fcc73448b8633a4b0d53642884ceabd9",
      "notAfter": "2027-01-23T18:48:29Z",
      "tier": "onboarding-bot"
    }
  ],
  "bots": [
    "prufyx-bot"
  ]
}
EOF

# run <dir> <args...>: run the script in test mode; sets rc, out, err.
rc=0
out="$T/stdout"
err="$T/stderr"
run() {
  local dir="$1"
  shift
  rc=0
  "$script" --test-no-root --dir "$dir" --current-keys "$T/current.json" "$@" >"$out" 2>"$err" || rc=$?
}

D="$T/out"

# Refusals that must leave nothing behind.
run "$D/a" --name k --kinds rule --identity prufyx-signer --days 91
check "days > 90 refused" test "$rc" -ne 0
run "$D/a" --name k --kinds rule --identity prufyx-signer --days 0
check "days 0 refused" test "$rc" -ne 0
run "$D/a" --name k --kinds rule --identity prufyx-signer --days abc
check "days not a number refused" test "$rc" -ne 0
run "$D/a" --name k --kinds nope --identity prufyx-signer
check "unknown kind refused" test "$rc" -ne 0
run "$D/a" --name k --kinds rule,rule --identity prufyx-signer
check "repeated kind refused" test "$rc" -ne 0
run "$D/a" --name k --kinds gatePaths,rule --identity prufyx-signer
check "gatePaths with another kind refused" test "$rc" -ne 0
run "$D/a" --name k --kinds rule --identity 'bad login'
check "bad identity refused" test "$rc" -ne 0
run "$D/a" --name k --kinds rule --identity airstand
check "owner identity refused" test "$rc" -ne 0
run "$D/a" --name ../k --kinds rule --identity prufyx-signer
check "path in name refused" test "$rc" -ne 0
run "/var/lib/gen-key-outside"--name k --kinds rule --identity prufyx-signer
check "test mode refuses a dir outside the temp dir" test "$rc" -ne 0
check "no dir created by refusals" test ! -e "$D/a"

# Without test mode and without root the script refuses (skipped as root).
if [ "$(id -u)" -ne 0 ]; then
  rc=0
  "$script" --dir "$D/b" --name k --kinds rule --identity prufyx-signer --current-keys "$T/current.json" >"$out" 2>"$err" || rc=$?
  check "non-root without the test flag refused" test "$rc" -ne 0
  check "non-root refusal created nothing" test ! -e "$D/b"
fi

# Happy path.
run "$D/ok" --name approver --kinds rule,lineAttestation --identity prufyx-signer --days 30
check "happy path exits 0" test "$rc" -eq 0
key="$D/ok/approver"
check "dir mode 0700" test "$(stat -c %a "$D/ok")" = 700
check "key file mode 0600" test "$(stat -c %a "$key")" = 600
check "pub file mode 0600" test "$(stat -c %a "$key.pub.json")" = 600
check "only the expected files exist" test "$(find "$D/ok" -type f | wc -l)" -eq 3
check "key is an Ed25519 key" bash -c 'openssl pkey -in "$1" -noout -text_pub | grep -q ED25519' _ "$key"
check "private key only in the key file" test "$(grep -l 'PRIVATE KEY' -r "$D/ok" | wc -l)" -eq 1
check "private key printed once" test "$(grep -c 'BEGIN PRIVATE KEY' "$out")" -eq 1

pub="$key.pub.json"
check "entry has exactly the gate's fields" jq -e 'keys == ["identity","keyId","kinds","notAfter","publicKey","tier"]' "$pub"
check "tier is approval-bot" jq -e '.tier == "approval-bot"' "$pub"
check "kinds as given" jq -e '.kinds == ["rule","lineAttestation"]' "$pub"
check "identity as given" jq -e '.identity == "prufyx-signer"' "$pub"
check "publicKey is 64 lowercase hex" jq -e '.publicKey | test("^[0-9a-f]{64}$")' "$pub"
check "notAfter format" jq -e '.notAfter | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")' "$pub"
na="$(jq -r .notAfter "$pub")"
na_epoch="$(date -u -d "$na" +%s)"
now_epoch="$(date -u +%s)"
span=$((na_epoch - now_epoch))
check "notAfter is about 30 days out" test "$span" -gt $((30 * 86400 - 120)) -a "$span" -le $((30 * 86400 + 5))

# keyId rule of the gate: "sha256:" + hex sha256 of the raw 32-byte public key
# (ApprovalKeyID); cross-checked with openssl, independent of the script.
pubhex="$(jq -r .publicKey "$pub")"
raw_sha="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | openssl dgst -sha256 -r | cut -d' ' -f1)"
check "keyId = sha256 of the raw public key" test "$(jq -r .keyId "$pub")" = "sha256:${raw_sha}"
raw_hex="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n')"
check "publicKey = raw public key hex" test "$pubhex" = "$raw_hex"

# stdout carries the entry, and a digest that matches the gate's rule: sha256
# of the file with one trailing newline removed (pinnedDigest).
check "stdout carries the entry" grep -q "\"keyId\": \"$(jq -r .keyId "$pub")\"" "$out"
merged="$key.web-approval-keys.json"
check "merged file mode 0600" test "$(stat -c %a "$merged")" = 600
check "merged file holds old and new keys" jq -e '(.keys | length) == 3 and .keys[2].tier == "approval-bot"' "$merged"
check "merged file keeps the old keys unchanged" jq -e --slurpfile c "$T/current.json" '.keys[0:2] == $c[0].keys and .owners == $c[0].owners' "$merged"
check "identity added to bots" jq -e '.bots == ["prufyx-bot","prufyx-signer"]' "$merged"
want="sha256:$(head -c -1 "$merged" | sha256sum | cut -d' ' -f1)"
check "printed digest is the gate's digest of the merged file" grep -qx "WEB_APPROVAL_KEYS_DIGEST: ${want}" "$out"
check "current key file untouched" test "$(jq -c '.keys | length' "$T/current.json")" = 2

# Never overwrites an existing key.
before="$(sha256sum "$key" | cut -d' ' -f1)"
run "$D/ok" --name approver --kinds rule --identity prufyx-signer
check "existing key refused" test "$rc" -ne 0
check "existing key unchanged" test "$(sha256sum "$key" | cut -d' ' -f1)" = "$before"
check "refusal prints no private key" test "$(grep -c 'PRIVATE KEY' "$out")" -eq 0
run "$D/ok" --name approver.pub.json --kinds rule --identity prufyx-signer
check "name colliding with an existing output refused" test "$rc" -ne 0

# A directory with the wrong mode is refused, nothing is created in it.
mkdir -m 0755 "$D/loose"
run "$D/loose" --name k --kinds rule --identity prufyx-signer
check "dir with mode 0755 refused" test "$rc" -ne 0
check "nothing created in the loose dir" test "$(find "$D/loose" -type f | wc -l)" -eq 0

# gatePaths alone is accepted.
run "$D/gp" --name gp --kinds gatePaths --identity prufyx-signer
check "gatePaths alone accepted" test "$rc" -eq 0

# A missing key file refuses before anything is created.
rc=0
"$script" --test-no-root --dir "$D/nokeys" --name k --kinds rule --identity prufyx-signer --current-keys "$T/missing.json" >"$out" 2>"$err" || rc=$?
check "missing --current-keys refused" test "$rc" -ne 0
check "missing --current-keys created nothing" test ! -e "$D/nokeys"

# --dir is required: there is no default.
rc=0
"$script" --test-no-root --name k --kinds rule --identity prufyx-signer --current-keys "$T/current.json" >"$out" 2>"$err" || rc=$?
check "missing --dir refused" test "$rc" -ne 0
check "usage names --dir as required" grep -q -- '--dir DIR .*required' "$err"
check "no host path in the script" test "$(grep -c '/opt/' "$script")" -eq 0

if [ "$fails" -ne 0 ]; then
  printf '%d check(s) failed\n' "$fails" >&2
  exit 1
fi
printf 'all checks passed\n'
