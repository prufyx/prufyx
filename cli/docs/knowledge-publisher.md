# Offline CNCF knowledge publisher preparation

`prufyx-maintainer knowledge-publish` prepares and finalizes one externally
signed CNCF knowledge package. It is an offline maintainer tool. It
does not generate or load private keys, call a signer, fetch metadata, publish
bytes, choose a trust authority, or change the CLI's `OPERATOR_PROVISIONED` and
`CANDIDATE_ONLY` report labels.

The input is the canonical `operator_provided` index and project targets
exported by `export-knowledge --profile cncf-projects`, with the exact
capability compiled into this source tree. Pass their directory through
`--targets-dir`. Single-target export, publication, packaging, release-plan
generation and timestamp refresh are retired. Explicit `cncf` and legacy
`--target` inputs reject; they are never reinterpreted as projects. Readers
still accept existing single-target packages/stores under their original
signature, capability, expiry and size rules. The layouts never share a store.

The index and project targets form a complete replacement snapshot. Supply the
signed public root and its independently verified SHA-256 separately; neither
export nor packaging establishes review or publication authority.

TUF signing is sequential. Snapshot metadata hashes the finalized targets
metadata, including its signatures; timestamp metadata hashes the finalized
snapshot. A signer therefore cannot sign all three payloads in parallel.

Use a private working directory and absolute paths:

```sh
umask 077
mkdir -m 700 /absolute/publisher

prufyx-maintainer knowledge-publish prepare-targets \
  --root /absolute/root.json --root-digest sha256:<root> \
  --targets-dir /absolute/publisher/targets \
  --oldest-client vX.Y.Z \
  --version 1 --expires 2026-12-01T00:00:00Z \
  --output /absolute/publisher/targets-step
```

`--oldest-client` takes the same value as the release step: the `version=` line
of `cli/knowledge/oldest-supported-client.txt`. The published package lists
community projects, and a directory that lists one the oldest supported client
does not know is refused without it, so every command below that reads
`--targets-dir` is given the same value.

The new step directory contains mode-`0600` files:

- `targets.payload.json`: exact OLPC-canonical JSON bytes to sign;
- `targets.request.json`: payload/root/target digests, authorized key IDs,
  threshold, role version, and expiry;
- `targets.unsigned.json`: the exact unsigned TUF metadata envelope.

Give the payload and request to the external targets-role signer. It returns
one canonical signature envelope:

```json
{"schema":"prufyx.io/external-tuf-signatures/v1","role":"targets","payloadDigest":"sha256:<payload>","signatures":[{"keyid":"<64-lowercase-hex>","sig":"<lowercase-hex-ed25519-signature>"}]}
```

Signature entries are sorted by key ID and contain enough authorized distinct
keys to satisfy the public root's threshold. The signature is over the payload
file's exact bytes. Finalize the role:

```sh
prufyx-maintainer knowledge-publish finalize-role \
  --root /absolute/root.json --root-digest sha256:<root> --role targets \
  --unsigned /absolute/publisher/targets-step/targets.unsigned.json \
  --signatures /absolute/targets-signatures.json \
  --output /absolute/publisher/1.targets.json
```

Role finalization rejects the wrong TUF role type, extra fields, unexpected
targets or metadata entries, and signatures that do not meet the supplied
root's authorization threshold. It validates the exact closed role shape for
this repository. Cross-role byte identities and expiry at the current clock are
checked again before a package can be emitted.

Prepare and externally finalize snapshot next:

```sh
prufyx-maintainer knowledge-publish prepare-snapshot \
  --root /absolute/root.json --root-digest sha256:<root> \
  --targets-dir /absolute/publisher/targets \
  --oldest-client vX.Y.Z \
  --targets /absolute/publisher/1.targets.json \
  --version 1 --expires 2026-11-15T00:00:00Z \
  --output /absolute/publisher/snapshot-step

prufyx-maintainer knowledge-publish finalize-role \
  --root /absolute/root.json --root-digest sha256:<root> --role snapshot \
  --unsigned /absolute/publisher/snapshot-step/snapshot.unsigned.json \
  --signatures /absolute/snapshot-signatures.json \
  --output /absolute/publisher/1.snapshot.json
```

Then prepare and externally finalize timestamp:

```sh
prufyx-maintainer knowledge-publish prepare-timestamp \
  --root /absolute/root.json --root-digest sha256:<root> \
  --targets-dir /absolute/publisher/targets \
  --oldest-client vX.Y.Z \
  --targets /absolute/publisher/1.targets.json \
  --snapshot /absolute/publisher/1.snapshot.json \
  --version 1 --expires 2026-10-01T00:00:00Z \
  --output /absolute/publisher/timestamp-step

prufyx-maintainer knowledge-publish finalize-role \
  --root /absolute/root.json --root-digest sha256:<root> --role timestamp \
  --unsigned /absolute/publisher/timestamp-step/timestamp.unsigned.json \
  --signatures /absolute/timestamp-signatures.json \
  --output /absolute/publisher/timestamp.json
```

Close the package only after every role is finalized:

```sh
prufyx-maintainer knowledge-publish finalize-package \
  --root /absolute/root.json --root-digest sha256:<root> \
  --targets-dir /absolute/publisher/targets \
  --oldest-client vX.Y.Z \
  --targets /absolute/publisher/1.targets.json \
  --snapshot /absolute/publisher/1.snapshot.json \
  --timestamp /absolute/publisher/timestamp.json \
  --output /absolute/publisher/cncf-projects-1.tar \
  > /absolute/publisher/finalization-receipt.json
```

New release plans are no longer produced. `--package-url` and
`--release-plan-output` are rejected. Existing `cncf` release plans remain
client-readable; their parser and trust requirements are unchanged.

Finalization reconstructs the fixed content-addressed repository, packages it
canonically, and invokes the same `knowledge.VerifyConstraintsProjects` path used by
`prufyx db verify`. Verification uses the actual UTC clock and must authenticate
the root, role thresholds, metadata chain, target digest, complete external
envelope, revision, capability, and evidence admission before the new package
file is created. The JSON receipt records those exact identities and states
that no network or private key was used.

The output parent and every step parent must already be owned by the current
user with mode `0700`. Outputs are new mode-`0600` files or a new mode-`0700`
step directory; overwrite is rejected. If a create, write, close, or sync step
fails, the publisher leaves the incomplete new file or directory in place for
explicit operator inspection or cleanup and returns a generic failure. Retry
with a different new path. A successful finalization does not publish the
package. Hosting, root bootstrap, key custody, expiry policy, source review,
and release authority remain separate gates.

## One-command release

`knowledge-publish release` builds a complete signed release from the knowledge
embedded in this source tree in one offline, deterministic step. It exports the
embedded CNCF knowledge at the given revision, prepares the targets, snapshot
and timestamp roles, signs each with its encrypted role key, finalizes and
verifies the package through the consumer verifier, and writes the files into a
new `0700` directory.

```sh
prufyx-maintainer knowledge-publish release \
  --revision 81 --version 1 --first-release \
  --root /absolute/root.json --root-digest sha256:<root> \
  --targets-key /absolute/targets.key.pem \
  --snapshot-key /absolute/snapshot.key.pem \
  --timestamp-key /absolute/timestamp.key.pem \
  --passphrase-file /absolute/passphrase \
  --output-dir /absolute/release-81
```

The default profile is `cncf-projects`. Exactly one of `--first-release`
or `--previous-index ABS` is required; omitting the profile never initializes
an index implicitly. Existing live-package and CI guards still apply.
The directory holds root and signed metadata, `cncf-projects-<revision>.tar`,
and the index/project targets under `knowledge/`. No single bundle or release
plan is written. Clients use `prufyx db update --profile cncf-projects` or
the corresponding offline import path.

- Key paths come from flags. The command never creates or stores keys. Role keys
  are the encrypted files made by `knowledge-sign init`; the passphrase is read
  from `--passphrase-file`, which must be a regular file readable only by its
  owner. Keep the root key offline: it is not used here.
- Expiry is split per role. Targets and snapshot expire at `--expires`, which
  defaults to and may not exceed `min(earliest evidence expiry, now + 21 days)`;
  the timestamp expires at `min(targets expiry, now + 14 days)` (`--timestamp-expires`
  can only make it earlier). Metadata never outlives the reviewed knowledge, and
  the longer-lived targets and snapshot let a timestamp-only refresh keep a
  package fresh (see "Timestamp refresh"). A release whose knowledge has already
  expired is refused. Without the optional flags the defaults read the clock;
  with `--expires` and `--timestamp-expires` fixed, the same inputs give
  byte-identical files (Ed25519 signing is deterministic).
- `--version` must be larger than the previous release: clients may keep a rollback
  floor and refuse an older version.
- It does not choose a trust root and does not change what `scan` uses by
  default; a client still needs the independently verified root and digest.

### Release guards (CI mode)

CI mode is on only with the `--ci` flag. The `GITHUB_ACTIONS` and `CI`
environment variables never change what any command does, so a command run on a
CI runner without `--ci` behaves like a local run. The daily publish workflow
passes `--ci`, and a contract test on that workflow asserts it. All of these
checks run before any key file is read; a refusal writes nothing.

- `--expires` is required in CI mode. Also required: `--expect-content-digest`
  and `--expect-index-digest` (from the reviewed packet) and
  `--previous-package ABS` with `--expect-previous-package-digest`, unless
  `--no-live-package` says that no package is live at all. `--first-release`
  does not waive the previous package: it only chooses the index layout.
- The content digest is the sha256 of the sorted lines `<target path> <sha256 hex>\n`
  over the index and every project target; the index digest identifies the
  index. Both are keyless: `knowledge-publish content-digest --revision N
  --oldest-client vX.Y.Z (--previous-index ABS | --first-release)` prints them
  (with the same `--oldest-client` as `release`, because the community projects
  that client does not know are left out of both). The JSON of `release`
  carries `contentDigest`, `indexDigest`, `evidenceExpiresAt`, `packageDigest`, `timestampVersion`,
  `previousPackageDigest`, `expires` and `timestampExpires`. After signing, the
  verified target digest must still equal the expected index digest.
- `content-digest` and `release` also report `evidenceExpiresAt`, the canonical
  UTC RFC3339 expiry of the evidence bundle behind the targets, so a planner can
  take min(now+21d, `evidenceExpiresAt`). It is read from the exported targets'
  admission, never guessed: if it is absent or not canonical UTC the command
  refuses (exit non-zero, no digests printed) instead of emitting an empty value.
- The previous package must verify against the pinned root and have the
  expected digest; `--version` must exceed its timestamp version and
  `--revision` its revision. More than 14 days without a publish makes it
  unverifiable and the release is refused (see the recovery runbook).
- With `--ci`, `GITHUB_RUN_ATTEMPT` other than `1` is refused (an approved run
  is never replayed) and an absent value is refused too. Without `--ci` the
  variable is not read.

### Timestamp refresh

`knowledge-publish refresh-timestamp --live-package ABS --root ABS --root-digest
sha256:... --timestamp-key ABS --passphrase-file ABS --output-dir ABS
--expect-live-package-digest D [--profile cncf-projects] [--expires UTC]`
signs a new timestamp over the live, unchanged snapshot and targets. Only the
timestamp key is loaded; there is no option for another key. The default is
`cncf-projects`; explicit `cncf` is rejected before key access.

- The live package must verify against the pinned root, else nothing is signed.
  `--expect-live-package-digest` is mandatory; without it, or when it differs,
  the refresh is refused before any key is read. A guard refusal prints its
  reason (role names, versions, RFC3339 times only; never a path or key
  material); other failures print the generic rejection.
- The new timestamp version is the live timestamp version plus one: a client
  keeps the old timestamp when the version does not increase.
- The output holds `timestamp.json` and the repackaged package. Every package
  member except `metadata/timestamp.json` is asserted byte-identical to the
  live one (same member set, same targets.json and snapshot.json bytes), and
  the refreshed package is verified again.
- The publisher enforces the cap because clients do not cap the timestamp:
  `min(snapshot expiry, targets expiry, evidence expiry, now + 14 days)`.
  `--expires` can only lower it. The refresh is refused when targets, snapshot
  or evidence are expired or have less than a day left (a content release is
  needed), and when the new expiry is not at least a day later than the live
  timestamp expiry.

### State checks for plan, sign and deploy

- `knowledge-publish live-state --package ABS --root ABS --root-digest D
  [--profile ...] [--expect-revision N --expect-targets-digest D
  --expect-snapshot-digest D]` verifies a package against the pinned root and
  prints its state (revision, per-role version, digest and expiry, package and
  index digest, `minNextVersion`). With the `--expect-*` flags it exits 2 when
  the state moved. State unchanged means the same revision and byte-identical
  targets.json and snapshot.json; a timestamp refresh keeps that true.
- The signing version is `minNextVersion` of the live package, computed at sign
  time: the packet carries only a minimum.
- `knowledge-publish deploy-guard --live-package ABS --candidate-package ABS
  --root ABS --root-digest D --predecessor-digest D` replaces the run-number
  rule of the deploy job: the candidate must have been built over exactly the
  live package, have a higher timestamp version, and either a higher revision
  or the same revision with identical targets and snapshot. It also caps the
  candidate timestamp, which clients do not do: the timestamp must be unexpired
  at the guard's clock (UTC now, no flag) and expire no later than the earliest
  of the candidate snapshot, targets and evidence expiry and now plus the 14 day
  timestamp lifetime, the same cap `refresh-timestamp` applies. An equal expiry
  passes, one second later refuses; an unparseable time refuses. The command
  keeps its flags; only its behaviour is stricter.
- Workflow wiring (plan, sign, refresh and deploy jobs) is separate and not part
  of this change.

## Per-project layout (`cncf-projects`)

The CNCF knowledge is published as an index plus one target per project (see
[cncf-knowledge-per-project.md](cncf-knowledge-per-project.md)), so no single
target grows with the entire catalogue. Every target retains its 1 MiB cap,
and all package and count limits remain. The publisher uses the existing role
keys and one targets role listing the index and every project. No root,
authorized signer, threshold or signature algorithm changes.

```sh
# 1. The per-project targets of this source tree, or of the next revision.
prufyx-maintainer export-knowledge --profile cncf-projects --revision 82 --oldest-client vX.Y.Z \
  [--previous-index /absolute/committed-index.json] --output /absolute/publisher/targets

# 2. The same prepare / sign / finalize steps, with --targets-dir instead of --target.
prufyx-maintainer knowledge-publish prepare-targets --root ... --root-digest ... \
  --targets-dir /absolute/publisher/targets --oldest-client vX.Y.Z --version 1 --expires ... --output ...
prufyx-maintainer knowledge-publish finalize-package --root ... --root-digest ... \
  --targets-dir /absolute/publisher/targets --oldest-client vX.Y.Z --targets ... --snapshot ... --timestamp ... \
  --output /absolute/publisher/cncf-projects-82.tar

# 3. Package an already signed directory from the content-addressed members.
prufyx-maintainer package-knowledge --profile cncf-projects --input ... --output ...
```

`--targets-dir` is the tree written by `export-knowledge --profile cncf-projects`
or `knowledge-targets build`: `knowledge/cncf/index.v1.json` and one
`*.v1.json` per project under `knowledge/cncf/projects` and, when present,
`knowledge/community/projects`. The publisher checks that the project targets
are exactly the ones the index lists, each admitted against its index entry,
before anything is signed; `finalize-package` and `finalize-rotated-package`
verify the finished package with the per-project consumer verifier
(`prufyx db verify --profile cncf-projects`). The package members are
`targets/knowledge/cncf/<sha256>.index.v1.json` and
`targets/knowledge/{cncf,community}/projects/<sha256>.<project>.v1.json`; the
packer applies the consumer's member names and bounds (at most 1024 project
targets, 8 MiB package, 7 MiB of members) and checks every member against the
digest in its name. `finalize-package --package-url/--release-plan-output` is
refused for this layout (see below).

`knowledge-publish release --profile cncf-projects` does all of this in one
step. It builds the targets with the **previous index** so that a project whose
target bytes did not change keeps its previous revision (a changed project, or a
new one, gets the new revision; a revision that does not advance the previous
index is refused). Exactly one of the following is required, so a forgotten
index cannot bump every project and move every rollback floor:

- `--previous-index /absolute/index.json`: the index of the last release. The
  `knowledge-publish.yml` workflow takes it from the package of the last
  successful publish run (see the recovery runbook); nothing is committed. The
  release writes the next index to `knowledge/cncf/index.v1.json` inside its
  output directory. The workflow refuses `first_release=true` when a
  successful run on `main` exists.
  Review duty: a hand-edited index (for example lowering a project's revision)
  could regress a project below client rollback floors. `release` checks only
  that the previous index parses under the compiled engine capability and that
  the new revision is greater than the index revision; it does not verify that
  the file is the one last published, nor that no project revision was lowered.
- `--first-release`: start a fresh index layout instead of reading
  `--previous-index`. Use it when no index was ever published, or when the
  engine capability changed (an index of an older capability no longer parses
  and every target changes anyway). It says nothing about a live package; the
  new revision must still be larger than every revision published before.
- `--no-live-package`: no package is live at all, the very first publication.
  It cannot be combined with `--previous-package` or
  `--expect-previous-package-digest`, and the per-project layout needs
  `--first-release` with it. It is the only way `--ci` signs without a
  previous package. With a previous package the new TUF version and revision
  must exceed the live ones.

The four daily modes pass these layout and predecessor flags (on top of the
`--ci` set above):

| Mode | Index layout | Predecessor |
|---|---|---|
| first (nothing live) | `--first-release` | `--no-live-package` |
| regular | `--previous-index ABS` (committed index) | `--previous-package ABS --expect-previous-package-digest D` |
| capability change | `--first-release` | `--previous-package ABS --expect-previous-package-digest D` |
| recovery (lost artifact) | `--previous-index ABS` (from the recovered package) | `--previous-package ABS --expect-previous-package-digest D` (the recovered package) |

Any other combination is refused before a key is read.

The output directory holds `root.json`, `<version>.targets.json`,
`<version>.snapshot.json`, `timestamp.json`, `cncf-projects-<revision>.tar` and
the targets under `knowledge/`. `--package-url` is rejected. No release plan is
written: the release-plan format (`prufyx db update --release-plan`) describes
the single-target layout only and stays `cncf`-only, so clients of the
per-project layout update with `prufyx db update --profile cncf-projects` from
the package. A pack that holds distribution records cannot be published in this
layout (no project target carries them); the release is refused with a message
that says so.

## Root-transition preparation

A root transition is a separate, offline producer step. It does not publish a
package, activate trust, replace an initialized store, or create a release plan.
The trusted root and the self-signed successor template are supplied at every
preparation and finalization boundary with independently checked digests. The
template is only a proposed next policy until the old and successor root
thresholds sign the same canonical successor payload.

```sh
prufyx-maintainer knowledge-publish prepare-root-transition \
  --trusted-root /absolute/current-root.json --trusted-root-digest sha256:<current> \
  --successor-template /absolute/proposed-root.json --successor-template-digest sha256:<template> \
  --output /absolute/publisher/root-transition-step
```

Use `knowledge-sign sign-root-transition` once per root-key contribution, with
both root files, the prepared unsigned metadata and request, its payload digest,
and `--authority trusted|successor`. Then finalize with repeated `--signatures`
paths. A key present in both root policies supplies one unique signature that may
satisfy each threshold once. Duplicate key IDs, a contribution for another
payload, a template/request mismatch, or either unsatisfied threshold is
rejected. The JSON receipt proves only the returned successor-root bytes and
threshold identities; it is not a trust bootstrap, custody proof, or publication.

```sh
prufyx-maintainer knowledge-publish finalize-root-transition \
  --trusted-root /absolute/current-root.json --trusted-root-digest sha256:<current> \
  --successor-template /absolute/proposed-root.json --successor-template-digest sha256:<template> \
  --unsigned /absolute/publisher/root-transition-step/root.unsigned.json \
  --request /absolute/publisher/root-transition-step/root.request.json \
  --signatures /absolute/publisher/root-old-signature.json \
  --signatures /absolute/publisher/root-successor-signature.json \
  --output /absolute/publisher/2.root.json \
  > /absolute/publisher/root-transition-receipt.json
```

## Rotated package finalization

After each successor root has been finalized through the root-transition workflow,
create a **manual** package anchored to the independently pinned initial root. Give
the ordered, finalized successor roots from `N+1` through the final authority; the
initial root is supplied for bootstrap verification and is never packaged as a
metadata member.

```sh
prufyx-maintainer knowledge-publish finalize-rotated-package \
  --initial-root /absolute/1.root.json --initial-root-digest sha256:<root-1> \
  --successor-root /absolute/2.root.json \
  --targets-dir /absolute/publisher/targets \
  --oldest-client vX.Y.Z \
  --targets /absolute/publisher/1.targets.json \
  --snapshot /absolute/publisher/1.snapshot.json \
  --timestamp /absolute/publisher/timestamp.json \
  --output /absolute/publisher/cncf-projects-rotated.tar \
  > /absolute/publisher/rotated-finalization-receipt.json
```

The route accepts one through eight contiguous successor roots. It verifies every
root transition from the supplied initial root, authenticates all final-authority
metadata at the actual UTC clock, and emits a receipt whose `rootDigest` and
`verification.initialRootDigest` both bind that exact initial root. The package
contains only successor-root metadata and is therefore intentionally
starting-root-specific: an already advanced store must use its normal update
path instead.

This command creates no release plan, feed, trust bootstrap, or custody proof.
It preserves a complete valid empty replacement target for an intentional
withdrawal; malformed or incomplete target metadata is rejected.

## Signing packet generator

`prufyx-maintainer knowledge-packet` builds the packet an approver reads before
a knowledge release is signed. It is not yet wired into any workflow, signs
nothing, holds no key or token and uses no network. It reads a local git
repository with full history and one input file.

```
prufyx-maintainer knowledge-packet --repo . --base <last published source commit> \
  --head <candidate commit> --previous-revision <n> --input prs.json \
  --out-json packet.json --out-md summary.md
```

The input file (`prufyx.io/knowledge-packet-input/v1`) is what a wrapper read
from the code host: for each merged pull request its number, head commit,
author, branch, comments (author, RFC 3339 time, body), commit statuses and
check runs. Unknown fields, a wrong schema, a bad time or sha, a repeated or
out-of-range pull request, an unreadable rules file or README coverage block,
or a base that is not an ancestor of the head are errors: nothing is written.

For every first-parent merge in the range the packet records the merge commit,
the merged head (second parent), the changed files and a class:

- `DATA`: author `prufyx-bot` or `airstand` and every file under the knowledge
  data trees, the CNCF and project rule data, `changelog.d/` or `README.md`.
- `TRUST-PATH`: touches `.github/workflows/` or `cli/internal/knowledgepin/`.
- `NON-DATA`: everything else, including a pull request with no input. Always
  flagged at the top of the summary, as is any direct (non-merge) commit.

Only for `DATA` entries the gate and data-review markers are checked, with the
same strict shapes the merge queue accepts and only from comments or statuses
of `airstand` newer than the head commit: the gate line
`QA batch gate on the exact head: GATE <sha8> WRONGPASS=0 MISMATCH=0 ERR=0 ... head=<sha40>`
(or a `qa-gate` success status), and a comment whose first line is
`DATA REVIEW: GO <sha40>`. Anything else is `UNVERIFIED`, with the reason and
the quoted first line seen; it is never omitted.

`packet.json` (`prufyx.io/knowledge-packet/v1`) has `sourceCommit`,
`previousRevision` (`revision`, `sourceCommit`), `entries[]`, `directCommits[]`,
`deltas` (rule and attestation counts with added, removed and changed
identities; data-file changes; project slugs added and removed; README coverage
rows with before, after and a `decrease` flag), `summary`, `entriesDigest` (sha256, not the plan or release `contentDigest` that binds the signature; the sha256 of the compact
JSON of `entries`) and `packetDigest` (sha256 of the compact JSON of the packet
without `packetDigest`). The same inputs give byte-identical outputs.

## Hosted knowledge publish workflow

`.github/workflows/knowledge-publish.yml` signs and publishes the knowledge
database that `prufyx db update` fetches. The workflow runs on
every push to `main` that touches `cli/knowledge/**`, weekly, and on manual
dispatch from `main`. It is off until the repository variable
`KNOWLEDGE_RELEASE_ENABLED` is exactly `true`, and it never runs pull request
code.

The signing keys meet only the signer, and neither they nor the Pages deploy
token share a job with anything else that holds a secret. After the
`pin_guard` job:

- `build` holds no key. It checks the pinned root, finds and verifies the
  previous state, runs the pin guard again, and writes the target files and the
  index with revision N from the checked-out `main` commit
  (`export-knowledge`). It then rehearses the whole publication with a root and
  keys made for the run and thrown away (`knowledge-sign rehearsal-keys`):
  the signer itself, the package, `prufyx db verify` and the
  oldest-supported-client gate. It decides whether there is anything to publish
  and uploads the target files. Nothing is signed that did not pass here. A
  push or dispatch run is skipped when the content is unchanged and the last
  publish is under 7 days old; the dispatch input `force_sign` turns the skip
  off. The weekly scheduled run is never skipped: it always re-signs, so the
  timestamp expiry moves every week (a skip near 7 days would leave the next run
  on the 14-day expiry).
- `sign` runs in the environment `knowledge-release`, which holds the three
  online role keys and their passphrase (`KNOWLEDGE_TARGETS_KEY`,
  `KNOWLEDGE_SNAPSHOT_KEY`, `KNOWLEDGE_TIMESTAMP_KEY`,
  `KNOWLEDGE_KEY_PASSPHRASE`). It builds `cmd/prufyx-signer` with an exact Go
  version and runs it over the target files. The signer makes the targets,
  snapshot and timestamp metadata itself, checks the files against the index
  and the keys against the pinned root, and reads no other metadata. All roles
  expire at the earliest of 14 days from now and the earliest
  reviewed-evidence expiry; the weekly run leaves one missed run of margin.
  The job uploads the three signed files.
- `check` holds no key. It resolves the pinned tag again, makes the package
  with `knowledge-publish finalize-package`, verifies it with
  `prufyx db verify` against the pinned root, runs the
  oldest-supported-client gate on it, and uploads it as the artifact
  `knowledge-<revision>-<sha256>` (kept 90 days).
- `deploy` runs in the environment `github-pages` and holds no keys. It
  downloads the artifact, checks its SHA-256 against the check job's output,
  verifies it again against the pinned root, refuses to run if a later run has
  already succeeded, and deploys `knowledge/cncf-projects.tar`,
  `knowledge/root.json` and `knowledge/status.json` with `actions/deploy-pages`.
  The last two files are informational and never trusted by clients.

N is the run number of the workflow: the TUF version of all three roles and
the index revision. A project whose target bytes did not change keeps its
earlier revision. The signer refuses an index revision other than N, a project
revision above N, a run attempt other than 1 and a number below the floor in
its source (renaming the workflow file restarts the run number; the floor is
only ever raised). `build` refuses a number that is not above the previous
revision and TUF version.

The previous revision, TUF version and index are read from the last successful
run of this workflow on `main` (GitHub API, not the Pages CDN, which caches
for about ten minutes). Its artifact is verified against the pinned root and
the digest in its name, and one index member is extracted with a size cap.
With no previous run the workflow fails; the very first publish needs
`first_release=true`, which itself fails when any successful run exists.

The pinned root is `cli/internal/knowledgepin/root.json`. The workflow stops
unless that file, the compiled-in pin and the repository variable
`KNOWLEDGE_ROOT_DIGEST` agree. Release tag builds make the same check when the
variable is set (nothing is checked when it is not).

### Publish self-check

`.github/workflows/knowledge-publish-verify.yml` runs daily (and on dispatch)
and needs no human and no secret: job permissions are `contents: read` and
`issues: write`, the latter only for one tracking issue, and `actions: read` to
list the publish runs. It runs only on `main`
and only when `KNOWLEDGE_RELEASE_ENABLED` is `true`. It calls
`scripts/publish-verify.sh`, which fetches the public feed
(`https://prufyx.github.io/prufyx/knowledge/cncf-projects.tar`), verifies it
with `prufyx db verify` against the pinned root (the same trust as
`prufyx db update`) and prints one line. It fails, listing every reason, when:

- the feed is unreachable or does not verify (including an expired timestamp);
- the feed is older than 8 days (signing time is the verified timestamp expiry
  minus 14 days; when the evidence expiry capped the expiry instead, the
  `Last-Modified` of the deploy is used);
- the timestamp expires in less than 5 days;
- the last successful `Knowledge publish` run on `main` is older than 8 days;
- the feed is older than the newest merge touching `cli/knowledge` on `main`
  (the first-parent merge commit in the full-history checkout, not the branch
  commit the GitHub API lists),
  unless that merge is under 2 hours old or a later successful run (for
  example one that skipped an unchanged bundle) has accounted for it.

On failure the workflow opens the issue "Knowledge publish self-check failed"
(or comments on the open one) and the job fails; when the check passes again it
closes the issue. To check by hand, dispatch the workflow. To fix a failure,
see the recovery runbook below.

### Engine capability change

The engine capability digest (engine contract, fact registry, policy, landscape)
is compared for equality: a client reads a package if the package was built
for the capability the client compiles. The one exception is the base
capability: the publisher writes `baseCapabilityDigest` into the index of every
package (and refuses to build when it cannot compute it), and a client whose own
base capability is equal reads the package although its engine capability
differs. `v0.1.0-beta.1`, `v0.1.0-beta.2` and `v0.1.0-beta.3` do this; `v0.1.0-beta.0` does not
and refuses with exit `15`. The base capability binds hand-kept names of the
engine contract, the policy and the admission rules, not their behaviour, and
not the fact registry or the landscape: a changed meaning under an unchanged
name does not move it, so it cannot stop a client that would read the new
meaning the old way. A new fact or project does not stop these clients. A
project they do not know is unknown for them. Adding a project to
`cli/internal/customresources/table.json`, registering a fact or changing the
engine moves the engine capability; so does regenerating
`cli/internal/cncfcheck/data/**`. The push trigger watches these paths so that
such a merge publishes at once.

Two ways shut older clients out when a change would otherwise be read the old
way (the guard tests in `cli/internal/cncfcheck` name them, and the known rows
of `cli/internal/customresources/table.json` are add-only for the same reason).
A minimum client version is set with `PublicationMinClientVersion` and
`PublicationMinClientReason` in `cli/internal/cncfcheck/minclient.go`, both or
neither: a client below it refuses the package before it reads anything else,
exit `15`, "the package requires prufyx X or newer". A new base capability makes
a released client refuse the package too. If the engine capability differs as
well, it reports the capability mismatch, exit `15`. If the engine capability is
equal, `v0.1.0-beta.1`, `v0.1.0-beta.2` and `v0.1.0-beta.3` cannot tell the two
apart and report the index as unreadable, exit `15`, "too new for this prufyx:
upgrade prufyx". A build that has the new base capability reads the live package
as a capability mismatch, which the publish run goes on from (step 1 below). So
after a change of the base capability alone, with the engine capability equal,
the oldest supported client (`v0.1.0-beta.3`) cannot report a capability
mismatch: the feed stops for it at the next run in state mode, until the pin
moves to a release that can.

A package published before the change, without the base capability, no longer
parses under the new build. The workflow therefore handles it in three steps (steps 2 and 3 hold no secret or
token; step 1 holds only the read-only workflow token it always had):

1. "Find and verify the previous state" verifies the previous package with the
   client of this tree, as always. If that client exits `15` with
   `KNOWLEDGE CAPABILITY MISMATCH`, the step records the commit of the run that
   produced the package (never an input), and nothing else counts as a reason to
   continue: any other failure stops the run.
2. "Check out the commit that produced the previous package" and "Verify the
   previous package with the client that produced it" build that commit's
   client (`GOTOOLCHAIN=local`, no network) and run the same `db verify` against
   the pinned root of this tree and the digest in the artifact name. Only if it
   exits `0` with `VERIFIED` does the run continue, in mode `capability`.
3. The targets are built without the previous index (a fresh index layout), at
   revision and TUF version N, which must be above the previous ones. Every
   project is released again at that revision, so the revision floors and TUF
   versions of existing clients keep advancing. The cron and the skip rule are
   unchanged; mode `capability` never skips.

The oldest-supported-client gate then allows the pinned client to read the
package (a client with an equal base capability does), or to refuse it, but only
with exit `15` and the too-new text, and only if the same
binary verifies the previous package. In this mode the gate proves the signature,
role and metadata path of the pinned client; the content of the new package is
covered by the self-verification of the package. The pin must therefore be
a client that contains this mechanism (it maps a capability mismatch to exit `15`;
older builds report an integrity failure, exit `3`, and the gate refuses), and in
the refusing branch its capability must equal the previous package's. After a
capability-change release, move the pin (`cli/knowledge/oldest-supported-client.txt`)
to a client of the new capability (only after that client is released, see "Pin the oldest supported client") before the next capability change; otherwise the
gate blocks that publish. If the pinned client has the same capability as the
candidate, it verifies the package and the gate passes as usual. Clients that
contain this mechanism report `KNOWLEDGE_CAPABILITY_MISMATCH` (exit `15`) until they
are upgraded; plan capability changes accordingly and land them before a client
release is cut, so the release matches the live feed. The recovery inputs
(`previous_revision`, `previous_tuf_version`, `previous_index`) still verify with
the client of this tree and so cannot cross a capability change; a lost artifact
across a change needs a reviewed manual release.

### Pin the oldest supported client

One order, for every client release that moves the pin:

1. Tag the release. `release.yml` builds it, attests `SHA256SUMS` and every
   archive, and publishes the release.
2. Open a separate pin PR that moves `cli/knowledge/oldest-supported-client.txt`
   to `ref=<40-hex commit of the tag>` and `version=<tag>`. The release cut PR
   never moves the pin: the feed would advertise a client capability that no
   binary has yet.
3. Its merge triggers this workflow. A published release without a merged pin PR
   is safe: the feed keeps the last package and the new client reads it.

The `pin_guard` job runs before every other job on every push, dispatch and
scheduled run (the token is read-only: `contents`, `actions`, `attestations`;
no environment, no secret). It exits `21` and nothing is signed, uploaded or
deployed unless all of these hold:

- the pinned version is a published, non-draft release of this repository and
  the release is immutable (an unknown immutability state is refused);
- the tag, resolved again now, points to the pinned 40-hex ref, and that ref is
  an ancestor of `main`. The tag is resolved again, read-only, in the `build`
  job before anything is signed, in the `check` job before the package is
  uploaded and in the `deploy` job before it goes live (exit `21`), so a tag
  moved after the guard job or during an approval wait stops the run;
- `SHA256SUMS` carries a provenance attestation of `release.yml` for
  `refs/tags/<tag>` at that commit (`gh attestation verify --signer-workflow
  --source-ref --source-digest`, hosted runners only), and it lists every other
  release asset with the digest of the downloaded file and nothing else;
- the version is not lower than the pin of the last successful run of this
  workflow on `main` that deployed a package (runs whose jobs were all skipped do
  not count; floor `v0.1.0-beta.0`). Moving the pin back is the dispatch input
  `allow_pin_downgrade` (off by default). It is honoured only by the `build`
  job; the `pin_guard` job never honours it. The guard needs `gh`, so it does
  not run beside the keys: the `sign` job and its environment
  `knowledge-release` come after it. That environment has no required reviewer
  today, so no approval waits: signing and deployment follow the override on
  their own, and only cancelling the run stops them. The `pin_guard` job summary
  prints "OWNER OVERRIDE", and the release checks still apply. A rollback that
  fails only this rule exits `22`.

The first-beta pin (`v0.1.0-beta.0`, the file as shipped) predates this
procedure and is not checked against a release; an unchanged pin behaves as
before. Because the guard runs every time, a release deleted after the pin
merged fails the next run (including the weekly one) and the last package
stays live. An old client that meets a package it cannot read exits `15`,
leaves its store untouched and prints the release page to upgrade from. "Untouched"
means the selection, trust state and packages; `clock-floor.json`, the time floor
of the last check, still advances on a refused update and is the one file
excluded from the byte-identical test.

### Oldest-supported-client gate

The `build` job builds the oldest client that is still supported and runs
`db verify` with it on the rehearsal package, before anything is signed; the
`check` job does the same on the signed package before it is uploaded. The
client is pinned in `cli/knowledge/oldest-supported-client.txt`:

```
ref=<40-hex commit>
version=v0.1.0-beta.3
```

The same version is the `minClientVersion` of every package the publisher
builds: the workflow hands it to `--oldest-client`, and the index of a
publication names it whatever else the package holds (`release`, `prepare-targets`,
`content-digest` and `export-knowledge` all build publications; the builders that
carry no client policy leave the field as they always did). A client below the pin reads the field first, changes nothing
and exits `15` with "upgrade prufyx to >= <pin>"; that is how a program that is
no longer supported ends. The pin guard above accepts only a pin that names a
published, immutable, attested release, so the sentence never points at a
release that does not exist. The publisher refuses an empty or malformed
oldest client, and one below `cncfcheck.PublicationClientFloor`
(`v0.1.0-beta.3`), the first release that reads the present form of the data.

The steps "Read the oldest supported client pin", "Check out the oldest
supported client" (a pinned `actions/checkout` of `ref` into `oldest/`, no
persisted credentials), and "Verify with the oldest supported client"
(`scripts/knowledge-publish-oldest-gate.sh`) are in both jobs, which hold no
key. The client is built with `version` injected, so its version checks are
real, and it verifies against its own compiled-in root with the package digest
and revision of the candidate; the rehearsal package is verified against the
throwaway root instead. If it refuses the package, or cannot be built, the job
fails with "the oldest supported client (...) refuses this package", nothing
later runs, and the feed keeps the last package. An unverifiable gate counts as
a failed gate.

**Pinned client already behind the live feed.** In mode `state` only, a
refusal of the candidate also passes when the same pinned binary refuses the
verified previous package too, and both refusals are exit `15` with
`KNOWLEDGE CAPABILITY MISMATCH` and without a minimum-client message
("upgrade prufyx to >="). The live package is already unreadable for that
client, so refusing the candidate would protect nobody and would let the feed
expire. In this case the gate proves nothing about the candidate with the pinned
client: neither its content nor its signature and metadata path. Only the
self-verification with the client of this tree covers the package, and the run
summary carries a `WARNING` line. Every other outcome (any other exit code or
message on either package, a previous package the client accepts, mode `first`
or `recovery`) fails the run. Move the pin to a released client of the current
capability to restore the full proof.

**Feed evolution constraint.** `minClientVersion` protects only the index and
project-target content: a client below it reads the field first and reports the
package as too new instead of failing. The TUF role shape (the roles and their
signed fields), the tar member layout and the rule that no tar member may stay
unused must stay fixed for as long as any client at or above the pin cannot read
a change to them, because those checks run before the version is known and a
client that fails them treats the package as an integrity failure. A client
below the pin is no longer a supported client: every package names the pin, so
it reads the field and gets the clean refusal instead (exit `15`), for a change
to the index. A change to the targets is not always covered: `v0.1.0-beta.1` and
`v0.1.0-beta.2` check the targets before the index, so a package that lists a
community project they do not know (see Community project targets below) is an
integrity failure for them (exit `3`), not the upgrade refusal; they change
nothing and keep their knowledge. The oldest-client gate above enforces the
constraint for the clients that stay: a package it refuses is not published.

**Provider facts.** The provider fields of a distribution record (lifecycle,
channels, deprecations) are readable only from the first release that has them
(`cncfcheck.ProviderFactsMinClientVersion`, a build-time constant). A package
carrying them must name that version as `minClientVersion`, so an older client
exits `15` (too new for this client) and never treats the package as an
integrity failure. Until a target can carry distribution records the publisher
refuses any pack whose `distributions` section is not empty, and the
knowledge gate admits no provider fact while the oldest supported client pin is
below that release (see [knowledge-gate.md](knowledge-gate.md#provider-facts)).

**What a refused client misses.** A minimum client version applies to the whole
package, not only to the records that need it. A client below it refuses every
such package (`db update`, `db import` and `db verify` exit `15` and change
nothing), including later renewals and withdrawals. It keeps using the knowledge
it already has, so an older answer, possibly a wrong `PASS`, can stand until the
rule behind it expires (up to 90 days from that rule's review) or the client is
upgraded. A rule under a [pinned lease](knowledge-gate.md#pinned-leases), which
clients read from `v0.1.0-beta.2`, has no such 90-day end. Only an upgrade lets
the client receive updates again. A development build (a build from source
without a release version) accepts any minimum client version, so it does not
show what a released client does.

**Listed changelog entries.** A `changelog.listed_entries` attestation (the
family behind the L figures) is published only for clients from
`cncfcheck.ListedFamilyFloor` on, a build-time constant that is above every
release that predates the family; the oldest supported client pin is at or above
it since `v0.1.0-beta.3`, and the package then names the pin (the publication
floor), which is not below it. A client that does not know the family would fail the package as an integrity
failure (exit `3`), so:

- a publication cannot name a client below `v0.1.0-beta.3`, so no listed
  attestation is left out today. The mechanism: while the oldest supported
  client pin is below the floor, or unknown, the
  publisher leaves every listed attestation out of the package before anything
  is signed, through one function shared with `export-knowledge`
  (`--oldest-client` on both), and writes the number left out to the publish
  receipt (`listedAttestationsExcluded`). This does not stop a knowledge release:
  the records stay in the repository knowledge. The count is an operator figure,
  not a customer disclosure;
- a package that carries the family names the floor as its `minClientVersion`,
  so a client older than the floor exits `15` before it reads any project
  target;
- the publisher refuses a package that carries the family without that floor,
  with a lower one, or while the pin is below it, and the oldest-client gate
  never accepts exit `15` for a package that names a minimum client (its message names the minimum, "upgrade
  prufyx to >= ..."): once the pin is at or above the floor the pinned client must exit `0`.

The pinned-client behaviour is proved in CI, not by hand: the test job
builds the client at the commit in `cli/knowledge/oldest-supported-client.txt`
(`git archive` of that ref, `PRUFYX_PINNED_CLIENT_SRC`) and runs
`TestOldestClientRefusesListedFamilyTooNew`, which needs that client to exit
`0` with `VERIFIED` on a package that carries the family and names the pin as
its minimum, and on a package it built itself. The same test builds the
releases below the pin (`v0.1.0-beta.1`, `v0.1.0-beta.2`) from their own
commits, read from the history the job checks out in full with its tags
(`git archive`; a missing commit fails the test, it never skips), and needs
each of them to exit `15` ("upgrade prufyx to >= <pin>") on the same package
and `0` on a package its own release code signed. The step runs with `-v`, so a
skipped test shows in the log. The floor is also checked against the real release
tags of the checkout (`TestListedFamilyFloorAgainstTheRealTags`): a tag that
predates the family must be below the floor, a tag that holds it at or above;
on CI an unreadable tag list fails the job.

There is one named exception to the tag rule: a tag named exactly
`v0.1.0-beta.1` may hold the family although it is below the floor. No other
name is excused, and the floor, the publisher refusals and the gates are
unchanged. A client of that release is refused as too new (exit `15`) by every
package that carries the family, so once the pin reaches the floor and such
packages are published, it can no longer update its knowledge from them.

L counts and the README coverage block are repository knowledge: they are
computed from the repository, and a knowledge package delivers the records only
to clients from the floor release on. A release that holds the family also has
the records of its own commit built in.

**Community project targets.** A client older than `cncfcheck.CommunityTargetFloor`
refuses the whole package, as an integrity failure, when `targets.json` holds a
community project target outside its own compiled table. From the floor on, a
client accepts such a target by the shape of its path (in `targets.json` and in
the index), once it reads the package at all: its engine capability is equal, or
the index carries a base capability equal to its own. A new project changes the
engine capability, so the base capability decides then. The client keeps the signed bytes, never
evaluates or answers for that project, and reports how many projects it does not
know. Length, hash, signatures, path shape, limits and duplicates are checked for
every target; the rule digest, records flag, evidence expiry and ownership of an
unknown project are not compared. A CNCF slug under the community prefix, or the reverse, is still
refused. A publication cannot name a client below `v0.1.0-beta.3`, so no
community project is left out today. The mechanism: until the oldest supported
client is at the floor, the publisher leaves out the target and the index entry of every community project that client does not
know (`--oldest-client`, shared with `export-knowledge`) and writes the number and
the slugs to the publish receipt (`communityProjectsExcluded`,
`communityProjectsLeftOut`, which also count a project that moved from the
community table into the landscape, see below); the data stays in the
repository knowledge. A left-out project is missing for newer clients too. What a
release knows comes from a reviewed list in the source (`communityKnownByClient`),
not from a guess: each row is checked against the custom-resource table of the
release tag, and the row of the pinned client against its pinned source tree
(`TestOldestClientRefusesListedFamilyTooNewCommunityRow`). An oldest client that
is not a version, or a release below the floor without a row, is refused before
anything is signed, so the pin cannot move without its row. With the pin at
`v0.1.0-beta.3`, the floor itself, nothing is left out: a package may list a
community project that `v0.1.0-beta.1` or `v0.1.0-beta.2` does not know, and
those releases, which are no longer supported, answer it with an integrity
failure (exit `3`) because they check the targets before the minimum client;
every other package gives them the upgrade refusal (exit `15`). A targets
directory that was not written by the publisher is held to the same rule: every
command that reads `--targets-dir` (`prepare-targets`, `prepare-snapshot`,
`prepare-timestamp`, `finalize-package`, `finalize-rotated-package`) takes
`--oldest-client` and refuses a directory that lists a community project the
oldest supported client does not know. The flag is only read when the directory
lists a community project; given, it is also held against the projects listed
under the CNCF path. A project that moved from the community table to the
landscape must not stay there: a client below the floor refuses a CNCF path
entry for a slug it knows as a community project, so the publisher leaves such
a project out and counts it like a community project the client does not know,
and a directory that lists one is refused. Without a community project in the
pack and without a valid `--oldest-client`, a moved project is not checked. A pull request shows
which projects the package would leave out for the pin
(`TestCommunityProjectsLeftOutForThePin`, a report that never fails on a count).

Until the first beta tag exists, `ref` is a commit of `main`. After the
`v0.1.0-beta.0` cut, a PR sets `ref` to that tag.

**Bump the pin** only after the old version is out of support: a PR that sets
`ref` and `version` to the new oldest supported release. Changing
`cli/knowledge/**` runs the publish workflow, which then proves the new pin
accepts the package.

**Recovery when the ref cannot be built** (for example the toolchain moved on
or the commit is unreachable): the gate fails every run and nothing is
published. Open a PR that fixes the pin file (a buildable ref of the same
supported version, or the next supported release when the old one is out of
support), then start a new run with `workflow_dispatch`. Do not remove the
gate step to unblock a publish.

### Repository setup (owner)

1. Enable GitHub Pages with source "GitHub Actions". Limit the environment
   `github-pages` to deployment branch `main`, so no other branch can deploy
   to the feed host.
2. Create the environment `knowledge-release` with deployment branch `main`
   only and no required reviewer (a reviewer would stop the unattended
   weekly run). It has no required reviewer today, so no run waits for an
   approval. Store the four signing secrets in that environment, and make
   sure no repository-level secret has the same names.
   Upload each key file from the file itself, `gh secret set NAME --env
   knowledge-release < file.key.pem`, not by pasting into the web form: a key
   whose final newline is lost is rejected at signing time with a generic
   `operation rejected` error.
3. Set the variable `KNOWLEDGE_ROOT_DIGEST` (`sha256:<hex>` of the pinned
   `root.json`), then `KNOWLEDGE_RELEASE_ENABLED=true`.
4. Keep no OIDC federation (cloud or other) configured for this repository
   without binding `environment` and `job_workflow_ref`, because the deploy
   job holds an OIDC token.

The root signing key is never used by CI and stays offline. The root has its
own passphrase, which CI never sees.

The workflow passes the pinned version 1 root (`cli/internal/knowledgepin/root.json`)
to the publisher as `--root` and to `db verify` as `--bootstrap-root`. The
publisher refuses keys that are not in the root it is given, so rotating the
online keys through a root transition also needs a workflow change that
supplies the successor root to the signing step.

### What protects the online keys

There is no required environment reviewer. Anyone who can land a commit on
`main` runs the publish workflow with the online keys, and editing the
workflow in that commit could exfiltrate them. A holder of the three online
keys can sign arbitrary knowledge, and clients check shape and evidence expiry,
not truth. The controls that stand in the way:

- Branch protection on `main` (pull request required). Code Owner review is
  not enforced, because every pull request is authored by the only code owner
  and GitHub forbids self-approval; `CODEOWNERS` still lists `.github/` and
  `cli/internal/knowledgepin/` as documentation of intent. A second reviewer
  identity is the upgrade path.
- The knowledge gate, an independent review of the exact head, and the
  maintainer's merge decision.
- The environment `knowledge-release` accepts deployments from `main` only.
- The `sign` job runs only the signer, built from the checked-out `main`
  commit, never pull request code. It takes no workflow input and nothing from
  another job but the target files and the skip condition; every action is
  pinned by commit SHA; the Go version is exact (its download has no digest of
  ours); modules are held by `go.sum`; no Go build cache is restored and the job
  token is not kept in the checkout.
- What a bad `build` can still do: have wrong content signed (a client that
  does not update keeps answering from what it took, up to the dates inside the
  content) or refuse to build (the feed ends after 14 days and the self-check
  reports it). It cannot take the keys, change the root or its roles, or move a
  version or revision beyond N.

### Recovery runbook

Never use "Re-run failed jobs" or "Re-run all jobs" on this workflow. A rerun
reuses an old run's state; start a new run with `workflow_dispatch` instead.
The deploy job refuses an old run once a later run has succeeded.

- **Online keys compromised or suspected.** Run a root transition with the
  offline root key that removes the three online keys and adds new ones (see
  "Root-transition preparation" above). Create new online keys, store them as secrets of
  a fresh environment, and point the workflow at it. Then republish with a
  revision higher than any malicious one: the workflow always advances the
  revision, so one dispatch after the new keys are in place is enough. Clients
  refuse anything older than what they have seen, so a rollback is always a
  republish with a higher number, never a lower one. If the root key itself is
  compromised, create a new root and pin, which needs a new binary.
- **Previous artifact lost or expired** (artifacts are kept 90 days). Verify
  the live feed yourself with `prufyx db verify` against the pinned root, then
  dispatch with `previous_revision`, `previous_tuf_version` and
  `previous_index` (the HTTPS URL of the live `cncf-projects.tar`). The
  workflow downloads that package, verifies it against the pinned root and the
  stated revision, checks the TUF version, and continues from it. Recovery
  cannot use a package whose timestamp has expired.
- **Dead end: more than 14 days without a successful publish.** The previous
  package's timestamp has expired, so `prufyx db verify` cannot verify it. The
  artifact path and the recovery inputs both fail, and `first_release` is
  refused because successful runs exist. The way out is an explicit owner
  decision, taken through the coordinator (for example a new root and pin).
  A follow-up adds a verify option for expired timestamps, for recovery only.
  Until then the weekly run and its failure notification are the guard.
- **A publish failed.** The feed keeps serving the previous package until its
  timestamp expires, which is at most 14 days. Fix the cause and dispatch a
  new run (with `force_sign` when the last package is under 7 days old and the
  content is unchanged); the new run has a higher number, so nothing is lost.
- **Online keys rotated routinely.** Use a root transition as above; no
  binary change is needed.
