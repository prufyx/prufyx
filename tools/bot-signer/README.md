# bot-signer

Tools for the approval-bot signing key.

## Signing helper: `prufyx-bot-signer`

A small command that runs as root. It reads one request, checks it against
fixed rules, signs one approval record and prints the approval file the
knowledge gate expects to be committed. It uses no network and no GitHub
access, and it never prints, logs or returns key material: every error is a
fixed text that carries no input and no file content.

Source: `cli/cmd/prufyx-bot-signer`, logic in
`cli/internal/maintainer/botsigner`.

```
prufyx-bot-signer --approval-key-dir DIR --gatepaths-key-dir DIR \
                  --pause-kinds-file FILE --audit-log FILE --request FILE|-
```

All five flags are required and take absolute, clean paths. There is no
default and no built-in path. `--request -` reads the request from standard
input.

### Keys

Each key directory is owned by root, mode 0700, and not a link. It holds one
private key (PKCS #8 PEM, mode 0600, owned by root) and its public entry
`<name>.pub.json` (owned by root, not writable by group or others). The public
entry is the one the key generation script writes next to the key; the helper checks that it belongs to the
key, is of tier `approval-bot`, is not expired and lists the requested kind.
The approval identity is the identity of that entry.

| Key directory | Signs only |
|---|---|
| `--approval-key-dir` | `rule`, `lineAttestation`, `member`, `repinBaseline` |
| `--gatepaths-key-dir` | `gatePaths` |

Every other kind (`pathPolicy`, `batch`, onboarding, automation) is refused,
whatever a key file says. Only the directory a request needs is read.

### Request

One JSON object, at most 4096 bytes, no unknown or repeated members:

| Field | Meaning |
|---|---|
| `kind` | one of the kinds above |
| `subject` | the record subject; only `member` needs it (`registryDigest`, `servedAPIs`, `distributions`) |
| `head` | the exact commit, 40 lowercase hex digits |
| `pr` | pull request number |
| `pack`, `ruleId`, `scope` | the record's pack, rule or record id and scope, as the gate defines them |
| `baseDigest`, `candidateDigest` | `sha256:` digests of the base and proposed entries, or `absent` for the base |

The decision time is the helper's own clock; a request cannot set it. The
gate's age limit for bot approvals applies to it.

### What the signature covers

The gate's own signed bytes: the approval domain string followed by the
record's compact JSON (base and candidate digests, candidate id, decision time,
identity, pack, rule id, scope, subject). The record has no field for a commit
id, so the head is bound as follows:

- for `rule`, `lineAttestation` and `member` the candidate id is
  `pr-<number>-<head>`, so a different head gives a different signature;
- for `repinBaseline` and `gatePaths` the gate fixes the candidate id, and the
  head is bound only through the candidate digest (the bytes at that head).

### Pause

`--pause-kinds-file` holds the pause list as the gate reads its variable:
comma-separated kinds, empty for none. The file must exist, be owned by root
and not be writable by group or others. A kind in the list is refused. An
unreadable file, or a list with an empty or unknown token, pauses every kind.

### Audit log

`--audit-log` is opened append-only, never through a link, created with mode
0600 if missing, and must be a plain file owned by root with mode 0600. One
JSON line is appended per signature: time, kind, head, digest of the request
file, key id. No key bytes. If the line cannot be written, nothing is printed.

### Exit codes

0 signed, 1 refused (reason on standard error), 2 usage. Standard output holds
the approval file and nothing else.
