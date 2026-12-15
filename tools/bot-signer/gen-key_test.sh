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
mkdir -m 0700 "$D"

# refused <description> <stderr text>: the last run exited non-zero and said so.
refused() {
  check "$1 refused (exit)" test "$rc" -ne 0
  check "$1 refused (message)" grep -q -- "$2" "$err"
}

# Refusals that must leave nothing behind.
run "$D/a" --name k --kinds rule --identity prufyx-signer --days 91
refused "days > 90" "--days is at most"
run "$D/a" --name k --kinds rule --identity prufyx-signer --days 0
refused "days 0" "bad --days"
run "$D/a" --name k --kinds rule --identity prufyx-signer --days abc
refused "days not a number" "bad --days"
run "$D/a" --name k --kinds nope --identity prufyx-signer
refused "unknown kind" "unknown kind: nope"
run "$D/a" --name k --kinds pathPolicy --identity prufyx-signer
refused "pathPolicy kind" "unknown kind: pathPolicy"
run "$D/a" --name k --kinds rule,batch --identity prufyx-signer
refused "batch kind" "unknown kind: batch"
run "$D/a" --name k --kinds rule,rule --identity prufyx-signer
refused "repeated kind" "repeated kind: rule"
run "$D/a" --name k --kinds gatePaths,rule --identity prufyx-signer
refused "gatePaths with another kind" "may not be combined"
run "$D/a" --name k --kinds rule --identity 'bad login'
refused "bad identity" "bad --identity"
run "$D/a" --name k --kinds rule --identity airstand
refused "owner identity" "the identity is an owner"
run "$D/a" --name ../k --kinds rule --identity prufyx-signer
refused "path in name" "bad --name"
run "/var/lib/gen-key-outside" --name k --kinds rule --identity prufyx-signer
refused "dir outside the temp dir (test mode confinement)" "--test-no-root needs --dir below"
run "${TMPDIR:-/tmp}/other-dir-$$" --name k --kinds rule --identity prufyx-signer
refused "dir in the temp dir but not gen-key-test.*" "--test-no-root needs --dir below"
check "no dir created by refusals" test ! -e "$D/a"
check "no dir created outside" test ! -e "/var/lib/gen-key-outside"
check "no dir created in the temp dir" test ! -e "${TMPDIR:-/tmp}/other-dir-$$"

# Without test mode and without root the script refuses (skipped as root).
if [ "$(id -u)" -ne 0 ]; then
  rc=0
  "$script" --dir "$D/b" --name k --kinds rule --identity prufyx-signer --current-keys "$T/current.json" >"$out" 2>"$err" || rc=$?
  refused "non-root without the test flag" "must run as root"
  check "non-root refusal created nothing" test ! -e "$D/b"
fi

# More than 8 bots: the gate refuses such a file, so the script refuses first.
jq '.bots = ["b1","b2","b3","b4","b5","b6","b7","b8"]' "$T/current.json" >"$T/full-bots.json"
rc=0
"$script" --test-no-root --dir "$D/many" --name k --kinds rule --identity prufyx-signer --current-keys "$T/full-bots.json" >"$out" 2>"$err" || rc=$?
refused "ninth bot" "too many bots"
check "ninth bot created nothing" test ! -e "$D/many"
# An existing bot identity is fine at 8 bots.
rc=0
"$script" --test-no-root --dir "$D/eight" --name k --kinds rule --identity b3 --current-keys "$T/full-bots.json" >"$out" 2>"$err" || rc=$?
check "existing bot identity at 8 bots accepted" test "$rc" -eq 0

# A parent writable by others is refused.
mkdir "$D/open"
chmod 0777 "$D/open"
run "$D/open/x" --name k --kinds rule --identity prufyx-signer
refused "world-writable parent" "writable by group or others"
check "world-writable parent: nothing created" test ! -e "$D/open/x"
# A missing parent is refused (no mkdir -p).
run "$D/nope/x" --name k --kinds rule --identity prufyx-signer
refused "missing parent" "is not a plain directory"
check "missing parent: nothing created" test ! -e "$D/nope"

# A failure after the key exists removes everything the run created: a
# sha256sum that fails on its second call (the digest step) stands in.
mkdir "$T/shim"
real_sha="$(command -v sha256sum)"
cat >"$T/shim/sha256sum" <<EOF
#!/usr/bin/env bash
n=\$(cat "$T/shim/count" 2>/dev/null || echo 0)
echo \$((n + 1)) >"$T/shim/count"
if [ "\$n" -ge 1 ]; then exit 1; fi
exec "$real_sha" "\$@"
EOF
chmod +x "$T/shim/sha256sum"
rc=0
PATH="$T/shim:$PATH" "$script" --test-no-root --dir "$D/trap" --name k --kinds rule --identity prufyx-signer --current-keys "$T/current.json" >"$out" 2>"$err" || rc=$?
check "late failure exits non-zero" test "$rc" -ne 0
check "late failure ran past the key and the merge" test "$(cat "$T/shim/count")" -ge 2
check "late failure left no file behind" test "$(find "$D/trap" -type f | wc -l)" -eq 0
check "late failure left no directory behind" test ! -e "$D/trap"
check "late failure printed no private key" test "$(grep -c 'PRIVATE KEY' "$out")" -eq 0

# A path argument starting with "-" is a path, not an option.
mkdir "$T/dashes"
cp "$T/current.json" "$T/dashes/-keys.json"
rc=0
(cd "$T/dashes" && "$script" --test-no-root --dir "$D/dash" --name k --kinds rule --identity prufyx-signer --current-keys -keys.json) >"$out" 2>"$err" || rc=$?
check "current-keys path starting with a dash accepted as a path" test "$rc" -eq 0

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
refused "existing key" "refusing: .*approver exists"
check "existing key unchanged" test "$(sha256sum "$key" | cut -d' ' -f1)" = "$before"
check "refusal prints no private key" test "$(grep -c 'PRIVATE KEY' "$out")" -eq 0
run "$D/ok" --name approver.pub.json --kinds rule --identity prufyx-signer
refused "name colliding with an existing output" "refusing: .*exists"

# An existing directory is refused (the dir must be created by the run), even
# an empty one, even a symlink; nothing is created in it.
mkdir -m 0700 "$D/empty"
run "$D/empty" --name k --kinds rule --identity prufyx-signer
refused "existing empty dir" "already exists"
check "nothing created in the existing dir" test "$(find "$D/empty" -type f | wc -l)" -eq 0
mkdir "$T/elsewhere"
ln -s "$T/elsewhere" "$D/link"
run "$D/link" --name k --kinds rule --identity prufyx-signer
refused "symlink as dir" "already exists"
check "nothing created through the symlink" test "$(find "$T/elsewhere" -type f | wc -l)" -eq 0

# gatePaths alone is accepted; the default lifetime is 89 days.
run "$D/gp" --name gp --kinds gatePaths --identity prufyx-signer
check "gatePaths alone accepted" test "$rc" -eq 0
gp_span=$(($(date -u -d "$(jq -r .notAfter "$D/gp/gp.pub.json")" +%s) - $(date -u +%s)))
check "default lifetime is 89 days" test "$gp_span" -gt $((89 * 86400 - 120)) -a "$gp_span" -le $((89 * 86400 + 5))
run "$D/d90" --name k90 --kinds rule --identity prufyx-signer --days 90
check "90 days accepted" test "$rc" -eq 0

# A missing key file refuses before anything is created.
rc=0
"$script" --test-no-root --dir "$D/nokeys" --name k --kinds rule --identity prufyx-signer --current-keys "$T/missing.json" >"$out" 2>"$err" || rc=$?
refused "missing --current-keys" "not a readable file"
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
