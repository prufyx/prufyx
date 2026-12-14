# bot-signer

Tools for the approval-bot signing key.

## Signing helper: `prufyx-bot-signer`

A small command that runs as root. It reads one request from standard input,
checks it against fixed rules, signs one approval record and prints the
approval file the knowledge gate expects to be committed. It uses no network
and no GitHub access, and it never prints, logs or returns key material: every
error is a fixed text that carries no input and no file content. At start it
sets the core file limit to 0 and clears the dumpable flag.

Source: `cli/cmd/prufyx-bot-signer`, logic in
`cli/internal/maintainer/botsigner`.

```
prufyx-bot-signer --approval-key-dir DIR --gatepaths-key-dir DIR \
                  --pause-kinds-file FILE --audit-log FILE --request -
```

All five flags are required. The four paths are absolute and clean; there is
no default and no built-in path. `--request` takes exactly `-`: the request
comes from standard input, never from a file the caller names, so a root
process cannot be pointed at an arbitrary path.

### How to run it

Only through a root wrapper script or a sudoers rule with a fixed argument
list (the five flags above with fixed paths, nothing the caller can change).
The wrapper must not pass through the caller's environment or any extra
argument. The key directories, the pause file and the audit log must live under
root-only directories: the helper checks that every directory above each of
them, up to `/`, is a real directory (no link) owned by root and not writable
by group or others, and refuses otherwise.

### Keys

Each key directory is owned by root, mode 0700, and not a link. It holds one
private key (PKCS #8 PEM, mode 0600, owned by root) and its public entry
`<name>.pub.json` (owned by root, not writable by group or others). The public
entry is the one the key generation script writes next to the key; the helper
checks that it belongs to the key, is of tier `approval-bot`, is not expired
and lists the requested kind. The approval identity is the identity of that
entry. A key is read into a buffer sized from the file and wiped after use.

| Key directory | Signs only |
|---|---|
| `--approval-key-dir` | `rule`, `lineAttestation`, `member`, `repinBaseline` |
| `--gatepaths-key-dir` | `gatePaths` |

Every other kind (`pathPolicy`, `batch`, onboarding, automation) is refused,
whatever a key file says. Only the directory a request needs is read.

### Request

One JSON object on standard input, at most 4096 bytes. Member names are exact
(a name that differs only in letter case is refused), unknown and repeated
members are refused:

| Field | Meaning |
|---|---|
| `kind` | one of the kinds above, spelled exactly |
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
id. What that means today:

- `rule`, `lineAttestation`, `member`: the helper sets the candidate id to
  `pr-<number>-<head>`, so the signature differs per head. The gate does not
  compare the candidate id with the head of its run, so here the head is an
  audit fact (it is in the audit line), not a gate check. The gate binds only
  the digests.
- `repinBaseline`: the gate fixes the candidate id to the entry's approval id.
  There is no pull request and no head binding at all; only the digests bind.
- `gatePaths`: the candidate id is `pr-<number>`. The statement the digest
  covers lists the touched gate files and their digests at the head, but it
  does not bind the base.

The gate-side fix is a separate, owner-signed gate change and is not part of
this helper: candidate id `pr-<number>-<head>` for every kind, compared with
the head of the gate run, and the base digest inside the gatePaths statement.

### Ledger entry

Every bot approval must arrive with its ledger entry. Callers must build it
with the gate's `BotLedgerEntryOf(env).File()` from the approval this helper
printed, never by hand. A flag that writes the ledger entry follows in the
tagged follow-up once the gate change is on the base branch.

### Pause

`--pause-kinds-file` holds the pause list as the gate reads its variable:
comma-separated kinds on one line. The file must exist, be owned by root and
not be writable by group or others; a missing or unreadable file refuses every
request. A kind in the list is refused. A list with an empty or unknown token
pauses every kind. An empty file (or one holding only a line break) pauses
nothing, as an unset variable does; so the control is the file's content, and
removing the file stops signing, not resumes it.

### Audit log

`--audit-log` is opened append-only, never through a link, created with mode
0600 if missing, and must be a plain file owned by root with mode 0600. One
JSON line is appended per signature: time, kind, head, pr, pack, ruleId,
subject, baseDigest, candidateDigest, digest of the request, key id. No key
bytes. If the line cannot be written, nothing is printed.

### Exit codes

0 signed, 1 refused (reason on standard error), 2 usage. Standard output holds
the approval file and nothing else.
