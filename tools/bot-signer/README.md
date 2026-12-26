# bot-signer

Tools for the approval-bot signing key.

## Signing helper: `prufyx-bot-signer`

A small command that runs as root. It reads one request from standard input,
checks it against fixed rules, signs one approval record and prints the
approval file the knowledge gate expects to be committed. For the approval
kinds it uses no network and no GitHub access. The kind `onboarding` does: it
fetches from the public repository, and its gate child is given a read-only
GitHub token. The command never prints, logs or returns key material: every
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

Every other kind (`pathPolicy`, `batch`, `automation`) is refused, whatever a
key file says, and `onboarding` is refused on this command line: that kind has
its own command, its own key directory and its own log (see "The kind
`onboarding`"). Only the directory a request needs is read.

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

## The kind `onboarding`

`prufyx-bot-signer onboarding ...` signs the approval of one batch of new
projects. It runs the gate's own admission program as a child under an
unprivileged uid, reads that program's one readiness frame, checks every member
of it against the request and the root configuration, and signs in its own
process; the child never holds the key. The build must be unmodified, built
from a commit that is an ancestor of the fetched main branch, and every file
listed in `PinnedGateBlobs` (six gate files, every non-test source file of the
package, of the strict JSON reader and of the command) must be identical at
that commit and at main. A helper built before a fix in any of them signs
nothing.

Build with `CGO_ENABLED=0` in a clean clone. The command sets no_new_privs on
every thread, which the runtime can only do without the C runtime; a build that
links it refuses to start. Never a build that is stamped modified.

```
prufyx-bot-signer onboarding \
  --onboarding-key-dir DIR --approval-key-dir DIR --gatepaths-key-dir DIR \
  --pause-kinds-file FILE --audit-log FILE --lock-file FILE --spool-root DIR \
  --keys-pin-file FILE --token-file FILE --identity LOGIN --uid N --gid N --request -
```

All thirteen flags are required, each once. The nine paths are absolute, clean
and all different; `--uid` and `--gid` are the numeric ids of the dropped
account, never 0. The request (members, 2 MiB cap, exit codes) is the interface
the caller is written against; at most 2 MiB plus one byte is read.

### Request members

One JSON object with exactly these members; a missing, unknown or repeated
member, or a name that differs only in letter case, is refused:

| Member | Meaning |
|---|---|
| `kind` | `onboarding` |
| `pr` | pull request number |
| `branch` | `factory/onboarding/<batch id>` |
| `base`, `head` | the commits of main and of the branch, 40 lowercase hex digits |
| `draft` | the draft of the batch in canonical standard base64 (no line breaks), at most 1 MiB decoded |
| `export` | object with exactly `planDigest`, `manifestDigest`, `draftDigest`, `factsDigest`, `bundleDigest` (`sha256:` digests) and `exportLineHash`, `publicLineHash` (40 lowercase hex digits) |
| `daily` | array, at most 300, of objects with exactly `sha` (40 hex), `parent` (40 hex or null) and `author` (login or null) |

### Exit codes and lines

On exit 0 standard output holds the batch file and nothing else. On any other
code the caller drops whatever standard output holds: a signal or a failed write
during the output ends as 13 after some or all bytes were written. That can be
after the audit line, and the batch id is then used. The same holds for the call
limit and for a signal that arrives after the audit line and before the output:
standard output is empty, but the batch id and one slot of the counters are
used, so the caller needs a new batch id. Every other outcome leaves standard
output empty. Each outcome but 0 is exactly one line on standard error:

| Code | Line |
|---|---|
| 0 | none: signed |
| 10 | `refused: busy` |
| 11 | `refused: stale observation` |
| 12 | `refused: request`, `branch pattern`, `batch id`, `batch id reused`, `candidate id`, `draft digest`, `projects`, `ref moved`, `keys pin`, `key`, `paused`, `build revision`, `local cap` |
| 13 | `failed: fetch`, `child`, `frame`, `timeout`, `audit`, `internal` |
| 14 | `refused: admission` |

A bad command line, a failed setup, a panic and a failed write of the output
are 13 `failed: internal`; no stack text is printed. The limits are 180 s for
the fetch, 330 s for the child from the pause observation and 600 s for the
whole call. The caller treats its own timeout at 660 s as exit 13. At the call
limit the command starts no more gate child and opens no key for signing, kills
the processes of the dropped account if it holds the lock, and waits at most
30 s for its work to end. Work that does not end keeps the lock until the
process exits. SIGTERM, SIGINT, SIGHUP and SIGQUIT are handled the same way and
end as 13 `failed: internal`. A child that has sent no byte of its frame by its limit,
with more than 5 minutes passed since the pause observation, is 11.

Before the fetch, under the lock, the command kills every process of the dropped
account; one that survives is 13 `failed: internal` and nothing is fetched. Each
such sweep first runs the command's own image as that account, which calls
`kill(-1, SIGKILL)`: the kernel then signals all of the account's processes in
one pass, also one that keeps forking. That step refuses uid 0. Two looks at
`/proc` that find none must follow. A step that does not run to its end fails
the sweep.

### Keys

The onboarding key has its own directory (root, 0700). Its public entry
`<name>.pub.json` is of tier `onboarding-bot`, names the configured identity,
and lists `"kinds": ["onboarding"]`. The entry pinned in the approval key file
of the repository is a different thing: it is of the same tier and carries no
`kinds` member. Copying the local entry into the pinned key file makes the
whole key file unreadable for the gate. Exactly one onboarding key may be
active, with more than 4 days left. The three key directories (onboarding,
approval, gate paths) are different.

`gen-onboarding-key.sh` makes the key, the local entry and the key file with
the new key pinned. The owner runs it as root, once at the key ceremony and
again at each rotation.

Run it only as a root-owned copy of the file from a commit you have checked,
never from a checkout. `SHA` is that commit, on the main branch, and `CLONE` a
clone that holds it:

```
sudo install -d -o root -g root -m 0700 /root/prufyx-keygen
git --no-replace-objects -C CLONE cat-file blob SHA:tools/bot-signer/gen-onboarding-key.sh \
  | sudo tee /root/prufyx-keygen/gen-onboarding-key.sh >/dev/null
sudo chown root:root /root/prufyx-keygen/gen-onboarding-key.sh
sudo chmod 0755 /root/prufyx-keygen/gen-onboarding-key.sh
sudo sha256sum /root/prufyx-keygen/gen-onboarding-key.sh
```

Compare that hash with the hash of the file you reviewed. Then run the copy by
its path, so that its first line (`#!/bin/bash -p`) applies; do not put `bash`
in front of it:

```
sudo /root/prufyx-keygen/gen-onboarding-key.sh \
  --dir /var/lib/prufyx-bot-signer/keys/onboarding \
  --name NAME --identity BOT_LOGIN --current-keys FILE --current-digest DIGEST
```

`FILE` is the approval key file of the main branch and `DIGEST` the value pinned
for it today. The output directory must not exist; its parents must exist, be
root-owned and be closed to group and others. The script never prints the
private key. The lifetime is 89 days unless `--days` says otherwise (5 to 90).
The helper signs nothing with a key that has 4 days or less left, so `--days 5`
gives about one usable day. While an onboarding-bot key is active the script
stops unless `--replace-keyid` names it; that key is then removed from the new
key file.

At rotation move the old key directory to a place only root can open before you
run the script. Once the new key file is on main, delete the old private key.
From the moment the pin changes until the new key file is on main, the gate
refuses approvals.

The private key never leaves the host that made it: do not copy it anywhere,
not as a backup either. A lost key is not restored, it is replaced: make a new
key, pin it, and withdraw the old one (`--replace-keyid` removes it from the key
file). If the old directory is still there, move it away first.

### Lock

`--lock-file` is an existing root-owned file with mode 0600. The command takes a
non-blocking lock on it before the request is judged and holds it until the
output is written; a held lock is exit 10. The approval command line takes no
lock: the lock is not shared with it.

### Audit log

`--audit-log` is its own file, never the log of the approval kinds, created at
install and never by the helper: a missing log is `failed: audit`. One JSON
object per line, strictly read: a line that does not decode, with a missing or
null member, an unknown kind or result, `signed` with no project, or a time in
the future fails the call. The signed line holds the time, batch id, pull
request, base and head commits, draft digest, request digest, output digest,
project count, key id, build revision and executable digest. After the line is
written the path must still be the file that was read and appended to.

The owner archives the log by hand and keeps every line of the last 7 days and
every batch id ever used: the counters (14 batches and 210 projects in 7 days)
and the refusal of a reused id are read from it.

### Root install

Nothing here is done by a change of the code; the owner does it.

The host needs git at `/usr/bin/git`, `/proc`, `/dev/ptmx`, and Linux 6.3 or
newer: the command starts programs from memory files made with `memfd_create`
and `MFD_EXEC`, so `vm.memfd_noexec` must not be 2. `fs.suid_dumpable` must not
be 1 (check with `sysctl fs.suid_dumpable`): with 1, starting a child under the
unprivileged account can make the root process dumpable again.

git and the gate child run as the unprivileged account below the spool root, so
that account must be able to pass through every directory above it, up to `/`
(the search bit for others). With the paths of the sudoers line below,
`/var/lib/prufyx-bot-signer` is root-owned with mode 0711 and `keys` and `state`
inside it stay 0700.

1. Build with `CGO_ENABLED=0` from a clean clone of a commit that is on main.
   Before the install, check the built file: `sha256sum` on the build host and
   on the signer host must print the same digest, and `go version -m FILE` must
   show that commit as `vcs.revision` and `vcs.modified=false`. Then install the
   file as `/usr/local/sbin/prufyx-bot-signer`, root, mode 0755, and compare the
   digest of the installed file once more.
2. Create the root-only directories, mode 0700, each under root-owned parents
   that group and others cannot write: the approval and gate paths key
   directories, and the directory of the pause file and the logs. Do not create
   the onboarding key directory: `gen-onboarding-key.sh` makes it, under the
   existing `keys` directory, and refuses one that exists. Create the spool
   root, root-owned, mode 0711, that nobody else can write.
3. Create the files, root, mode 0600: the pause file (empty means nothing is
   paused), the audit log (empty), the lock file (empty), the token file (the
   read-only token, one line). Create the pin file, root, mode 0644: the digest
   `sha256:` and 64 hex digits of the approval key file without its final
   newline, one line. This is a root-owned value; it is not read from the
   repository.
4. Create the unprivileged account used only for this: a numeric uid and gid,
   no login, no supplementary group, no other use.
5. Add a sudoers rule that allows the caller's account to run exactly this
   command with exactly this argument list and no other argument. The rule file
   has two lines. The first resets the environment for this command and does not
   leave that to the host's default:
   `Defaults!/usr/local/sbin/prufyx-bot-signer env_reset, !setenv`
   Check the file with `visudo -c -f FILE` before it takes effect. The second
   line is the rule:
   `caller ALL=(root) NOPASSWD: /usr/local/sbin/prufyx-bot-signer onboarding --onboarding-key-dir /var/lib/prufyx-bot-signer/keys/onboarding --approval-key-dir /var/lib/prufyx-bot-signer/keys/approval --gatepaths-key-dir /var/lib/prufyx-bot-signer/keys/gatepaths --pause-kinds-file /var/lib/prufyx-bot-signer/state/pause --audit-log /var/lib/prufyx-bot-signer/state/onboarding-audit.log --lock-file /var/lib/prufyx-bot-signer/state/onboarding.lock --spool-root /var/lib/prufyx-bot-signer/spool --keys-pin-file /var/lib/prufyx-bot-signer/state/keys-pin --token-file /var/lib/prufyx-bot-signer/state/token --identity BOT_LOGIN --uid UID --gid GID --request -`
6. After every change of the signer's source or of the pinned gate files,
   rebuild and install again: the old build is refused by its own check.

The pause file holds the pause list as for the other kinds; the kind pauses
when it lists `onboarding`.
