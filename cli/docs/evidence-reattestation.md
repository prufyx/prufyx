# Batch evidence re-attestation

`prufyx-maintainer evidence reattest prepare|sign|verify` renews the review
lease on a batch of rules in one signed statement, when a fresh `evidence
repin` run has mechanically confirmed that every one of their cited
upstream spans is unchanged. A human maintainer signs a human-mode batch at
a terminal; an automation key signs an automated-mode batch unattended (see
[Modes and signer roles](#modes-and-signer-roles)). It renews exactly two
fields per rule, `evidence.reviewedAt` and `evidence.validUntil`; it never
re-derives, edits, or authors a compatibility claim, and it never decides
that a rule's evidence is unchanged on its own — that decision is always
computed from a retained `evidence repin` worklist, never declared by a
caller, and never trusted from the statement itself: `verify` reruns the
whole computation from scratch and requires an exact byte match.

A pack's line attestations and upgrade-path policies (its `lineAttestations`
and `pathPolicies` sections) renew the same way; see
[Line attestations and path policies](#line-attestations-and-path-policies).

This tool is separate from, and does not replace, individual rule review
(`review-record`). A rule whose citations show any real drift (a moved,
changed, or gone span, or a corpus-integrity mismatch) is never eligible for
batch renewal; it goes to individual review.

## Modes and signer roles

`prepare` has two modes, and every statement records the role of the key
that must sign it (`signerRole`):

| | Human mode (`--mode human`, the default) | Automated mode (`--mode automated`) |
|---|---|---|
| Signer role | `human` | `automation` |
| Who signs | a maintainer, at a terminal | an unattended job (for example CI) |
| What it renews | reviewed rules whose citations are all mechanically unchanged (E1–E7) | the same, restricted to citations compared on their own release line (`baseline: release_line`); a rule with a latest-release citation is left to a human statement |
| Sample | `ceil(10%)` of the batch must be individually reviewed before signing | none |
| Schedule | one wave slot for the whole batch (`--wave 1..7`) | each rule scheduled into its own week (see [Automated mode](#automated-mode)) |
| Consecutive-cycle cap | 2 | 2, shared with human renewals |
| Mechanical rules | never renewed | never renewed |

The binding is enforced in both directions and at every step: `sign`
refuses a statement prepared for the other role, and refuses a key whose
role in the trust root is not the one it signs as; a signature verifies a
statement only when its key holds the statement's role
(`VerifySignature`, which `verify` and the chain derivation both use); and
`verify` recomputes the statement in the mode its role names and checks the
role's policy independently (V8). An automation key can therefore only ever
produce a statement that renews what the automated policy computes as
eligible, and a human statement always carries the wave and the reviewed
sample the human path requires.

## Pipeline

Every path argument must be absolute (the commands reject relative paths),
so the examples below use `"$PWD/..."`.

- `$REPIN_RULES_PATH` is the rule pack path exactly as `evidence repin`
  recorded it in the worklist (`scope.rulePacks` and each citation's
  `rulePack`): the `--rules` value repin was given, or by default the
  absolute path of the shipped pack in the checkout repin ran from.
  Citations are matched to the pack by that exact string, so
  `--rules-worklist-path` is needed whenever it differs from the
  `--rules`/`--prior-pack` path being read; it may be omitted when the two
  are identical.
- `$ROOT_DIGEST` is the trust root's pinned digest (see
  [Signing](#signing) for how it is computed and why it must not be
  derived from the file at hand).

```sh
# 0. One statement chain directory per pack, kept in version control.
#    Each statement gets the next zero-padded sequence number as its stem,
#    so a new entry never overwrites an earlier one.
mkdir -p "$PWD/chain/cncf"
SEQ=$(printf '%04d' $(( $(find "$PWD/chain/cncf" -name '*.statement.json' | wc -l) + 1 )))

# 1. (existing; unchanged)
prufyx-maintainer evidence repin --state "$PWD/fresh-state" --output "$PWD/worklist.json"

# 2. Build the statement and the candidate next pack.
prufyx-maintainer evidence reattest prepare \
  --worklist "$PWD/worklist.json" --pack cncf --rules "$PWD/current-rules.json" \
  --rules-worklist-path "$REPIN_RULES_PATH" \
  --statement-chain-dir "$PWD/chain/cncf" \
  --trust-root "$PWD/evidence-reattest-trust-root.json" --trust-root-digest "$ROOT_DIGEST" \
  --review-record-dir "$PWD/reviews" \
  --next-revision <rev> --wave <1..7> --output-dir "$PWD/out/$SEQ"
#   → out/$SEQ/statement.json  (canonical JSON, sorted keys)
#   → out/$SEQ/rules.next.json (candidate next pack: only reviewedAt/validUntil changed)
#   → out/$SEQ/summary.txt     (what a human reads before signing)

#    (Automated mode: --mode automated instead of --wave; see below.)

# 3. A human, at a terminal, reads out/$SEQ/summary.txt, individually
#    reviews every rule it lists as sampled, writes each review record to
#    reviews/<ruleId>.json with `review-record new` (see "Reviewing the
#    sample" below), reruns step 2 into a fresh output directory, and then
#    signs. Records already recorded in the chain may stay in reviews/;
#    they are skipped (a rule sampled again needs its old file deleted
#    first, see below).
prufyx-maintainer evidence reattest sign \
  --statement "$PWD/out/$SEQ/statement.json" \
  --trust-root "$PWD/evidence-reattest-trust-root.json" --trust-root-digest "$ROOT_DIGEST" \
  --key "$PWD/evidence-reattest.key.pem" \
  --output "$PWD/out/$SEQ/statement.sig.json"

# 4. Append the signed statement to the pack's chain, and apply the next
#    pack, in the same change.
cp "$PWD/out/$SEQ/statement.json"     "$PWD/chain/cncf/$SEQ.statement.json"
cp "$PWD/out/$SEQ/statement.sig.json" "$PWD/chain/cncf/$SEQ.statement.sig.json"
cp "$PWD/out/$SEQ/rules.next.json"    "$PWD/current-rules.json"

# 5. Deterministic, CI-usable gate; non-zero exit on any violation. CI runs
#    it on the change, with the base branch's chain directory and rule pack
#    checked out separately (see "The base branch's chain" below).
prufyx-maintainer evidence reattest verify \
  --statement "$PWD/chain/cncf/$SEQ.statement.json" --prior-pack "$BASE/current-rules.json" \
  --next-pack "$PWD/current-rules.json" --worklist "$PWD/worklist.json" --pack cncf \
  --rules-worklist-path "$REPIN_RULES_PATH" \
  --statement-chain-dir "$PWD/chain/cncf" --base-statement-chain-dir "$BASE/chain/cncf" \
  --review-record-dir "$PWD/reviews" \
  --envelope "$PWD/chain/cncf/$SEQ.statement.sig.json" \
  --trust-root "$PWD/evidence-reattest-trust-root.json" --trust-root-digest "$ROOT_DIGEST"
```

### The gate: what it trusts

The publish gate is `verify` with `--envelope`, `--trust-root` and
`--trust-root-digest`, run on the change with the statement already
appended. It accepts a statement that renews a rule or records an
individual review only when the change's chain is the base branch's chain
plus exactly that statement: a renewal merged without its signed chain
entry is refused (V5), and so is any change to a rule's `reviewedAt` or
`validUntil` that a chain entry does not record (V6). `--structural-only`
is the only way to run `verify` on a statement that is not appended yet; it
never exits zero.

The worklist is input the signing job supplied; the statement binds its
digest but nothing authenticates its content. For an automated statement the
gate therefore must not rely on it alone. The CI verify job runs
`evidence repin` itself, independently of the signing job, and passes the
result as `--rerun-worklist`:

```sh
prufyx-maintainer evidence repin --state "$PWD/verify-state" --output "$PWD/rerun-worklist.json"
prufyx-maintainer evidence reattest verify ... --rerun-worklist "$PWD/rerun-worklist.json"
```

`verify` then requires, for every citation of every rule the statement
renews, exactly one citation in that worklist for the same pack path, rule
and source with the same class, pinned commit, compared commit and, for the
release-line or tag-line baseline, the same baseline, line, pinned tag and
compared tag, backed by a resolved line record of the same basis in that
worklist (V9). Any missing or differing
citation fails the gate. The command refuses to pass an automated statement
that renews rules when `--rerun-worklist` is not given. Because both runs
read the live upstream, run the verify job soon after the signing job; a
legitimate difference between the two runs (for example a release published
in between) fails closed and the statement is simply prepared again.

`$BASE` is a separate, read-only checkout of the base branch the change is
proposed against, for example:

```sh
BASE=$(mktemp -d)/base
git worktree add --detach "$BASE" "origin/main"
mkdir -p "$BASE/chain/cncf"   # stays empty when the base branch has no chain yet
# ... run verify ...
git worktree remove "$BASE"
```

or, without a worktree, by exporting just the two inputs `verify` needs
from the base branch:

```sh
BASE=$(mktemp -d)
mkdir -p "$BASE/chain/cncf"
git show origin/main:current-rules.json > "$BASE/current-rules.json"
for f in $(git ls-tree --name-only origin/main chain/cncf/); do
  git show "origin/main:$f" > "$BASE/$f"
done
```

Either way, when the base branch has no chain directory yet,
`$BASE/chain/cncf` is an empty directory. The retained worklist and the
review records are read from the change itself.

`--trust-root`/`--trust-root-digest` may be omitted from `prepare` only
while the pack's chain directory is still empty; as soon as it holds a
statement, both commands need the pin to verify it. `--review-record-dir`
is optional, but without it every sampled rule is reported as `MISSING
REVIEW RECORD` and `sign` and `verify` refuse the statement.

`--attested-at` defaults to the current time and may never be later than
it: `prepare` rejects a future `--attested-at`, `sign` refuses to sign a
statement whose `attestedAt` is later than the signer's clock, and
`prepare` and `verify` reject a chain holding an entry attested later than
their own clock.

In automated mode, steps 2 and 3 become:

```sh
prufyx-maintainer evidence reattest prepare --mode automated \
  --worklist "$PWD/worklist.json" --pack cncf --rules "$PWD/current-rules.json" \
  --rules-worklist-path "$REPIN_RULES_PATH" \
  --statement-chain-dir "$PWD/chain/cncf" \
  --trust-root "$PWD/evidence-reattest-trust-root.json" --trust-root-digest "$ROOT_DIGEST" \
  --review-record-dir "$PWD/reviews" \
  --next-revision <rev> --output-dir "$PWD/out/$SEQ"

prufyx-maintainer evidence reattest sign --role automation \
  --statement "$PWD/out/$SEQ/statement.json" \
  --trust-root "$PWD/evidence-reattest-trust-root.json" --trust-root-digest "$ROOT_DIGEST" \
  --key-env REATTEST_AUTOMATION_KEY --passphrase-env REATTEST_AUTOMATION_PASSPHRASE \
  --output "$PWD/out/$SEQ/statement.sig.json"
```

Step 4 is unchanged: an automated statement is appended to the same chain.
Step 5 takes the same arguments plus `--rerun-worklist`, a worklist the
verifying job produced itself (see [The gate](#the-gate-what-it-trusts)).

`prepare` and `verify` never wire a statement into the runtime pack loader
or the embedded rule pack. Publishing a re-attested pack (running
`corpus-attestation` and `export-knowledge` on the changed rule pack) is a
separate step, exactly as it is for any other rule pack change; this tool
does not perform it.

## Eligibility: computed, never declared

`prepare` recomputes, for every rule in the pack, whether it qualifies for
batch renewal (conditions E1–E7 below), directly from the worklist's
citations — never from any rolled-up verdict the worklist itself might
also carry. A rule that fails any one of them is listed in `notExtended`
with the worst reason found, and is left for individual review. `sign` and
`verify` never trust a caller's claim about eligibility either: `verify`
reruns `prepare`'s exact computation from the same worklist and pack and
requires the result to reproduce the supplied statement, and the supplied
next pack, byte-for-byte.

| # | Condition | What it means |
|---|---|---|
| E1 | The rule's citations, matched one-for-one against `evidence.sources[].id`, each classify `NO_NEW_RELEASE`, `FILE_IDENTICAL`, or `SPAN_IDENTICAL`, are not stale, were not resolved through the GitHub tags fallback, and each cite the exact commit their source pins; a citation compared against a release line (`baseline: release_line`, see [evidence-repin.md](evidence-repin.md)) must additionally have a consistent pinned tag, line and compared tag and be backed by a fresh, resolved line record in the worklist naming that exact tag and commit; a citation compared on a line derived from git tags (`baseline: tag_line`) is checked the same way against a line record with `basis: "git_tags"`, and a line record of one basis never backs the other | A source with no citation, an extra citation with no source, a duplicate citation, or one bad citation excludes the whole rule, never just that citation. A citation classified `NO_RELEASE_BASELINE` (its repository has no releases and no tags, see [evidence-repin.md](evidence-repin.md)) is one of those bad citations: the rule is listed in `notExtended` with reason `NO_RELEASE_BASELINE` and goes to individual review or expires |
| E2 | The worklist's scope has no `--project`/`--limit` filter, every citation of this pack carries a class, and the rule has no citation that classifies `PENDING` | A partial worklist, or one with an unclassified citation, disqualifies the entire batch. A `PENDING` citation excludes only the rules that cite it (`CITATION_PENDING`); every other rule keeps its own verdict. The statement lists every pending citation of the pack (`pendingCitations`) and names the pending repositories on each excluded rule, and `verify` re-derives both from the worklist (V11), so a pending citation cannot be dropped silently. When a rule has a pending citation and another citation that fails for its own reason (for example `CONTENT_CHANGED`), the rule is reported with that reason and its pending repositories; `CITATION_PENDING` is the reason only when everything else passes. Against an independently produced worklist, `verify` requires only that no renewed rule cites a citation pending there: that worklist's other pending citations do not have to match the statement's. `NO_RELEASE_BASELINE` is not `PENDING`: it is a settled finding about one repository. This is computed by counting the citations themselves, never read from a self-reported summary field a caller could hand-edit |
| E3 | (folded into E1) No citation's repository was resolved through the GitHub tags fallback | A tag-fallback baseline is weaker evidence and goes to individual review |
| E4 | The worklist is within 72 hours of the attestation instant, and every cited repository's own resolution is too (and, for a release-line citation, so is its line record) | A stale worklist is never treated as current |
| E5 | The rule carries no `range` | Ranged rules are excluded from batch renewal entirely |
| E6 | The rule's consecutive batch-renewal count, derived from the pack's verified statement chain (see [The statement chain](#the-statement-chain-v5)), does not exceed 2 | A rule renewed by batch twice since its last recorded individual review must go through an individual review next |
| E7 | The rule's evidence state is `active`, and no citation anywhere in the rule's project classified `CORPUS_DIGEST_MISMATCH` | A withdrawn rule, or a project with an unresolved corpus-integrity finding, is excluded project-wide |

#### E1-moved: a citation whose bytes only moved

In a **human** statement, a `SPAN_MOVED` citation that carries a `movedTo`
record (see [evidence-repin.md](evidence-repin.md#span_moved-and-movedto)) is as
good as an unchanged one for E1, so a rule whose citations are all unchanged or
moved is eligible. Everything E1 asks of the other classes still applies, and
more:

- the baseline is a release line (`release_line` or `tag_line`), never the
  latest release or an owner choice; `verify` takes the line head from the
  worklist's line record and the independent worklist (V13), never from the
  statement, and `movedTo.commit` must be that commit;
- the path is unchanged and the new range is as long as the old one;
- every guard of `movedTo` is **recomputed** from the bytes of the two files:
  the old file (the digest the prior pack records) and the new file (the digest
  the worklist records), supplied with `--moved-blobs-dir`. The files are
  content addressed: `prepare` and `verify` hash every file they read and use
  the hash, never the name. Without the files, or when any guard does not
  recompute, the rule is not eligible (`MOVED_UNVERIFIED`), and `verify`
  refuses the statement;
- **automated mode refuses it** (`MOVED_NOT_AUTOMATABLE`), a pinning batch
  refuses it (`MOVED_NOT_PINNABLE`), and a statement signed by an automation
  key never parses with a moved row;
- the rule is always in the review sample (forced in; the seeded sample fills
  the usual 10% from the other rules), and the renewal counts as one batch
  cycle against E6, as any renewal does.

The statement row of a moved citation (`citations[].moved`) carries the path,
the old and new range, and the old and new whole-file digests, and a statement
with a moved row carries its own fixed text (`MovedStatementText`) instead of
the usual one. `rules.next.json` differs from the prior pack in exactly the
moved source's `revision`, `url`, `contentDigest`, `startLine` and `endLine`
(`url` and `revision` are derived from the compared commit and the path, in
the shape of the old `url`) plus the rule's `reviewedAt` and `validUntil`.
Nothing else in the rule changes, and the other sources are untouched. Not in
scope: `CONTENT_CHANGED`, `PATH_GONE`, `NO_RELEASE_BASELINE` and `PENDING`
stay with a human reviewer, and a rule that cites any of them is not eligible,
moved citation or not.

A rule that passes E1–E7 is renewed only if the renewal moves its
`validUntil` later and its lease is close to its end:

- the batch's slot date must be strictly later than the rule's current
  `validUntil`; otherwise the rule is listed in `notExtended` as
  `NOT_LATER_THAN_CURRENT`. A renewal never moves a rule's `validUntil`
  earlier or leaves it unchanged.
- the rule's current `validUntil` must be no more than 21 days (three
  weekly waves) after `attestedAt`; otherwise it is listed as
  `NOT_YET_DUE`. A rule renewed recently is therefore not picked again
  while most of its lease is left, which would spend its two-cycle
  budget (E6) within days.

The remaining rules are then capped by the stagger rule (V7 below):
`prepare` orders them by how soon they expire relative to the slot date
(earliest current `validUntil` first), then by rule ID, and renews as many
as fit in the slot week. The rest are listed in `notExtended` with the
reason `STAGGER_DEFERRED`; they are left for a later wave, not for
individual review.

Among the rules renewed after that cap, `prepare` samples `ceil(10%)` of
them, seeded by `sha256(worklistDigest ‖ ruleId)`, and lists them in
`sampledForFullReview`. Each one needs a full individual review before
`sign` — or `verify` — will accept the statement: a review record for it
must be supplied in `--review-record-dir`, and it must be a new individual
review (see [The statement chain](#the-statement-chain-v5)), written by
`review-record new` (see below). The sample is fixed once the worklist bytes
and the renewed rules are, but it is not an audit the signer cannot steer:
the seed covers the worklist's exact bytes (whitespace and key order
included, which no check of the citations looks at), and `--wave`,
`--attested-at` and a new individual review all change which rules are
renewed. Each of these can move the sample before signing. The signature,
not the sample, is what vouches for the batch.

### Owner baseline choice

A repository whose latest release the shared rule refuses to choose (see
[evidence-repin.md](evidence-repin.md)) keeps its rules from being renewed.
The owner may choose its baseline in `cli/knowledge/repin-baselines.json`;
`evidence repin --baselines` then compares such a repository's otherwise
pending citations with the chosen tag (`baseline: owner_choice`, only while the
tag resolves to the recorded commit).

A rule is renewed on an owner baseline by a **human** statement, and only
if `prepare --baselines FILE` finds the exact entry in the owner's file (same
repository, tag, commit and entry digest) and the worklist's repository
resolution carries the same verified choice. Otherwise the rule is listed with
`OWNER_BASELINE_UNVERIFIED`. An automated statement never renews a rule or a
line attestation on it (`OWNER_BASELINE_NOT_AUTOMATABLE`). The statement's
citation carries `baseline: "owner_choice"`, `comparedTag`, `comparedCommit`
and `baselineEntryDigest`.

`verify` re-derives it: V3 reruns `prepare` with the same file (`--baselines`),
V9 requires the independent worklist (the CI job's own `evidence repin`, run
with the same file from the base) to agree on baseline, tag, commit and entry
digest, and V12 checks the entry against the file. A statement that renews on
an owner baseline is rejected without `--baselines` and `--rerun-worklist`. The
gate reads the file from the **base**, so the entry must be admitted and merged
before a statement relies on it; adding the entry and the statement in one
change fails V9/V12.

#### An automated statement renews a path-policy record on an owner baseline

One exception to "an automated statement never renews on it": an automated
statement may renew a **path-policy record** (not a rule, a line attestation
or a served-API list) whose citation is compared with an owner-chosen
baseline. It exists for a record whose only source is a repository with no
rankable latest release. Every one of these must hold, in `prepare` and again
in `verify` and the gate; none of them is a flag that can be relaxed:

- The owner's entry names the record: the entry carries the optional member
  `automatedRecords` (sorted, unique record ids, at most 16). An entry without
  it admits no automated use, and its canonical form and digest are what they
  were before the member existed. The entry is admitted by an owner approval
  like any other entry and merged before the statement.
- The entry is the one for the repository the record's own source URL cites
  (the statement's repository is bound to the prior pack, not only to "some
  entry with that digest"), and its `decidedAt` is not after `attestedAt`.
- The citation is `FILE_IDENTICAL`: the whole cited file at the chosen tag is
  byte-equal to the file at the pinned commit. `SPAN_IDENTICAL`, `SPAN_MOVED`
  and `NO_NEW_RELEASE` are not accepted on this route.
- The chosen tag's commit is ahead of the pinned commit (or the same commit),
  decided by sha with the compare API in `evidence repin`. A tag behind the
  pin, diverged from it, or whose ancestry cannot be read leaves the citation
  pending. A result on an owner choice is never resumed from a stored state.
- The record is not mechanical, not withdrawn, and the statement is
  automated (a human statement still cannot renew a record, V8).
- One entry backs one renewal of a record: a later statement on the same
  entry digest is refused (`OWNER_BASELINE_ENTRY_ALREADY_USED`, V5 in the
  chain check, counted over automated statements only). The next cycle needs a new, strictly later owner entry.
- The lease is the earlier of the record's stagger slot and the entry's
  `decidedAt` plus 90 days. If that end is not later than `attestedAt` plus
  the 42-day minimum automated lease, the record is listed with
  `OWNER_BASELINE_TOO_OLD` and is not renewed, so a capped lease is never
  shorter than the minimum (`verify` refuses such an entry in V12).
- The two-cycle cap (`consecutiveBatchCycles`, at most 2) is unchanged.
- The gate additionally requires `repin-baselines.json` to be byte-equal in
  the base and the head whenever the statement has an owner-baseline row, so
  an entry cannot be removed or swapped in the same change as the statement.
  A source that cannot answer the compare request (the mirror is not known to
  serve it) leaves the owner-choice citation pending, so the run fails closed;
  the first such renewal is expected to need the public GitHub source.
- V9 reads the owner baseline from the independent worklist's
  `repos[].ownerBaseline`. A mirror-based run serves no compare request, so an
  `owner_choice` citation through the mirror is not served and fails closed.

What it shows: at the time of the run the cited file is byte-identical to the
file at the tag the owner chose, and that tag is a descendant of the pinned
commit. It does not show that nothing newer changes the rule: the lease is
capped for that reason, and a changed file expires the record.

### Reviewing the sample: `review-record new`

For each sampled rule, the reviewer opens the rule in the pack and every
source it cites at the compared commit the statement lists for it
(`rules[].citations[].comparedCommit`, also in `summary.txt`), and checks
that the rule still holds. If it does, `review-record new` writes the
rule's sample review record:

```sh
prufyx-maintainer review-record new \
  --statement "$PWD/out/$SEQ/statement.json" --pack cncf \
  --rules "$PWD/current-rules.json" --rules-worklist-path "$REPIN_RULES_PATH" \
  --worklist "$PWD/worklist.json" \
  --rule <ruleId> --reviewer "<your name or handle>" \
  --decided-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --output "$PWD/reviews/<ruleId>.json"
# review-record new: rule=<ruleId> recordDigest=sha256:...
```

| Flag | Meaning |
| --- | --- |
| `--statement` | the `statement.json` the first `prepare` wrote (absolute path) |
| `--pack` | `cncf` or `community` |
| `--rules` | the rule pack the statement was prepared from (absolute path) |
| `--rules-worklist-path` | the pack path as the worklist records it, when it differs from `--rules` (as for `prepare`) |
| `--worklist` | the worklist the statement was prepared from (absolute path) |
| `--rule` | the sampled rule's ID |
| `--reviewer` | the reviewer's public name or handle: 1–128 printable characters, no surrounding spaces, no `/` or `\` |
| `--decided-at` | the decision time, exact UTC RFC 3339 in whole seconds (`...Z`); not before the statement's `attestedAt` and not in the future |
| `--output` | the new record file; it must be named `<ruleId>.json` and must not exist yet (an existing file is never overwritten). It is written to a temporary file `.review-record-*.tmp` in the same directory and then hard-linked into place, so a failed write leaves nothing behind. The directory must be on a file system that supports hard links (as APFS, ext4 and other local POSIX file systems do; FAT, exFAT and some network mounts do not); otherwise the command fails and names the cause |
| `--individual` | write an individual review instead of a sample review (see [Individual reviews](#individual-reviews-review-record-new---individual)) |

The command asks nothing interactively and makes no network access. It
refuses, with exit code 2 and a reason on standard error, unless:

- the statement is a canonical human statement for that pack, prepared from
  exactly these pack bytes and revision, this worklist (by digest) and this
  binary's engine capability;
- the statement's sample is the seeded sample of its renewed rules, and the
  rule is in it. A record for a rule the statement renews but did not
  sample is refused (unless `--individual` is given);
- the rule is a rule of the pack: a line attestation or path-policy record
  takes no review record (see
  [Line attestations and path policies](#line-attestations-and-path-policies));
- the statement lists the rule under its own project, with the rule's
  digest and sources digest from the pack, and with exactly the citations
  the worklist gives it.

Nothing in the record is taken from a flag except the rule ID, the
reviewer's name and the decision time. Its bindings are computed from the
checked statement:

| Binding | Value |
| --- | --- |
| `priorPackDigest` | the statement's `pack.prior.packDigest` (SHA-256 of the prior pack bytes) |
| `worklistDigest` | the statement's `worklist.digest`, which also seeds the sample |
| `engineCapabilityDigest` | the statement's `pack.engineCapabilityDigest` |
| `ruleDigest`, `ruleEvidenceDigest`, `sourcesDigest` | the rule, its evidence block and its sources exactly as they are in the prior pack |
| `citationsDigest` | the rule's citations as the worklist gives them and the statement lists them: source, class, pinned and compared commit and tag, baseline |

The record also names the pack, the prior revision, the project and the
rule (`subject`), and carries fixed limitations: the reviewer and the
decision time are declared, not authenticated, and the record binds no
contribution packet, source corpus, reviewed vectors or exported target,
because a renewal changes no rule content and none of those is an input
of a renewal. The output is canonical JSON and one newline; the same
inputs always give the same bytes.

`prepare` and `verify` check a sample review record again, from their own
inputs: the rule must be renewed by the statement being prepared or
verified, and sampled by it (for an individual review, see below, renewed
is enough), the decision must not be earlier than the worklist's
`generatedAt` nor later than `attestedAt`, and the subject and every
binding must equal what that statement and the prior pack give. So a
record edited by hand, copied to another rule, or made for another
worklist (for example before a fresh repin) rejects the statement. When a
statement is prepared again from a new worklist, delete the sampled
rules' records that the chain has not recorded yet and write them again
after reviewing the newly compared commits.

Only a record written by `review-record new` (either scope) satisfies a
sampled rule. A declared `review-record` record
(`prufyx.io/declared-knowledge-review-record/v1`) supplied for a sampled
rule still counts as that rule's individual review, but `prepare` leaves
the sample entry empty and says so in `summary.txt` (`MISSING REVIEW RECORD
(a declared review record does not satisfy the sample ...)`), and `sign`
and `verify` refuse the statement until it is replaced.

If `review-record new` is killed in the middle of writing, a
`.review-record-*.tmp` file can be left in the directory. `prepare` and
`verify` then refuse the directory and name that file; delete it and run
`review-record new` again.

**A rule sampled again.** There is one record file per rule, and records
the chain has already counted stay in the directory. When a rule whose
record an earlier statement counted is sampled again, `prepare` skips the
old file and lists the rule as `MISSING REVIEW RECORD`, and
`review-record new` refuses to overwrite it. Delete the old
`<ruleId>.json` first, then write the new record. The change then modifies
that file, which the knowledge gate allows for a rule the appended
statement renews; it refuses removing a record file.

### Individual reviews: `review-record new --individual`

A rule renewed by batch twice in a row is held back with
`CONSECUTIVE_BATCH_CYCLE_CAP` until a statement records an individual
review of it. `review-record new --individual` writes that review, for a
rule the prepared statement renews or holds back only by that cap; the
rule need not be sampled. The record has the same subject and the same
bindings as a sample review, with its citations computed from the worklist
and the prior pack (a capped rule has no entry in the statement's
`rules`), and its scope is
`ONE_INDIVIDUALLY_REVIEWED_RULE_OF_ONE_PREPARED_STATEMENT`. It satisfies a
sampled rule too. `prepare` and `verify` accept it only for a rule the
statement renews, so a record for a rule left out for another reason (for
example `STAGGER_DEFERRED`) rejects the statement; delete it and write it
again in the statement that renews the rule.

An individual review changes which rules are renewed, and so the sample.
Write the records in this order:

1. `prepare`;
2. `review-record new --individual` for each capped rule you reviewed;
3. `prepare` again (into a fresh output directory);
4. `review-record new` for each rule this statement samples;
5. `prepare` again, then `sign`.

## Automated mode

`prepare --mode automated` computes eligibility exactly as above (E1–E7,
including the mechanical-rule exclusion, `NOT_YET_DUE` and
`NOT_LATER_THAN_CURRENT`), with these differences:

- **Release-line baselines only.** The owner's approval of automated
  renewal covers a citation whose cited commit is byte-identical on its own
  release line. Every citation of a rule renewed in automated mode must
  therefore carry `baseline: release_line`, with a consistent pinned tag,
  line and compared tag backed by a resolved, fresh line record (E1). A
  rule with a citation compared with the repository's latest release is
  listed as `LATEST_BASELINE_NOT_AUTOMATABLE`, and one with a citation on a
  line derived from git tags (`baseline: tag_line`) as
  `TAG_LINE_BASELINE_NOT_AUTOMATABLE`; both are left to a human
  statement, whose path is unchanged. `verify` enforces the same rule on
  the statement (V8). A v1 worklist, which predates baseline records, is
  rejected.
- **No sample.** `sampledForFullReview` is always empty, and must be: a
  human statement that renews rules without a reviewed sample, or an
  automated statement carrying a sample, is rejected.
- **The consecutive-cycle cap still applies**, and it counts human and
  automated renewals together: a rule renewed twice since its last
  recorded individual review, by either kind of statement, is not renewed
  again (`CONSECUTIVE_BATCH_CYCLE_CAP`). With no individual review, its
  lease then runs out and it evaluates as `UNKNOWN`.
- **Review records are never counted.** A review record is a maintainer's
  declaration; in a human statement the signing maintainer vouches for it,
  but nobody signs an automated statement. An automated statement therefore
  counts no record at all: supplying records can never reset a rule's cycle
  count in automated mode, and an automated statement never lists
  `individualReviews`. A rule whose `reviewedAt` in the prior pack is later
  than the chain head's `attestedAt` was changed by something the chain does
  not record (an individual review, or a renewal merged without its chain
  entry); it is excluded as `REVIEWED_OUTSIDE_STATEMENT_CHAIN` and left to a
  human statement, which records the review and resets the count. V6 accepts
  only the statement's own rules, never a review record, as accounting for a
  changed date in an automated statement's pack.
- **Per-rule schedule instead of waves.** There is no `--wave`. The
  candidate dates are the weekly Monday 12:00 UTC instants that are more
  than 42 days (twice the renewal window) and at most 90 days after
  `attestedAt` — six or seven of them, each in its own ISO week. Due rules
  are placed one at a time, soonest-expiring first, then by rule ID. Each
  rule starts at its own preferred date — `sha256` of a fixed domain string
  and the rule ID, modulo the number of candidate dates — and takes the
  first date, moving later and wrapping around to the earliest, whose ISO
  week stays within the V7 cap, counting every rule's `validUntil` as it
  will be in the next pack. A rule no date accepts is `STAGGER_DEFERRED`
  and is picked up by a later run. Each renewed rule's own date is recorded
  as `rules[].validUntil`; the statement's `validUntil` is the latest
  candidate date. The schedule depends only on the pack's rules, the
  eligible set and `attestedAt` — not on pack order — so `verify`
  recomputes it identically. Because every candidate date is more than 42
  days out and a rule is due only within 21 days of its lease end, an
  automated renewal always moves `validUntil` later, and a renewed rule is
  not due again for at least 21 days.

Automated runs are meant to be frequent (for example daily): each run renews
whatever has become due since the last one, spread over the coming weeks.

`--max-rules N` (1 to 500, automated mode only; anything else is a usage
error) caps one statement at N renewed rules. The rules are taken in the
placement order above (soonest-expiring first, then by rule ID); every due
rule beyond N is listed in `notExtended` as `STAGGER_DEFERRED` and is picked
up by a later statement, so none is dropped silently. The output is
byte-identical for the same inputs, and `verify` recomputes a capped
statement and still requires an exact match. With the cap set, `prepare`
refuses to write an empty statement (exit 2).

`notExtended` reasons are either the worst citation class found (E1), or
one of: `WORKLIST_SCOPE_INCOMPLETE` and `CITATION_PENDING` (E2), `TAG_FALLBACK_BASELINE` (E3),
`STALE_BASELINE` (E4, or a stale citation), `RELEASE_LINE_BASELINE_UNVERIFIED` (E1, a release-line or tag-line citation whose pinned tag, line, compared tag or line record of the matching basis is missing or inconsistent), `RANGED_RULE_EXCLUDED` (E5),
`CONSECUTIVE_BATCH_CYCLE_CAP` (E6), `EVIDENCE_NOT_ACTIVE` and
`CORPUS_DIGEST_MISMATCH_IN_PROJECT` (E7), `SOURCE_WITHOUT_CITATION`,
`CITATION_WITHOUT_SOURCE`, `DUPLICATE_CITATION_FOR_SOURCE`,
`CITATION_COMMIT_DOES_NOT_MATCH_PINNED_SOURCE` (E1),
`NOT_LATER_THAN_CURRENT` and `NOT_YET_DUE` (renewal timing, see above),
`STAGGER_DEFERRED` (V7 cap), `MECHANICAL_RULE_EXCLUDED`, and, in automated
mode only, `LATEST_BASELINE_NOT_AUTOMATABLE`, `TAG_LINE_BASELINE_NOT_AUTOMATABLE` and `REVIEWED_OUTSIDE_STATEMENT_CHAIN`.

## Automated renewal in CI

`.github/workflows/evidence-renewal.yml` runs `prepare --mode automated`,
`sign --role automation` and `verify` unattended and opens one pull request
with the signed statement. It triggers weekly (Monday 05:00 UTC) and on
`workflow_dispatch`; it has no `pull_request` or `pull_request_target`
trigger, so a change cannot run it or reach its secrets. It never merges:
the knowledge gate re-derives every citation independently and decides.

| Job | Holds | Does |
|---|---|---|
| `prepare` | read-only token, no secrets | builds the CLI from the triggering commit of `main`, re-pins the release lines over HTTP, computes how many rules this run may renew, prepares the statement for the first pack (`cncf`, then `community`) that has an eligible rule, runs the structural checks, uploads the worklist and the unsigned statement and reports their sha256 |
| `sign` | environment `renewal`: the secrets `REATTEST_AUTOMATION_KEY` and `REATTEST_AUTOMATION_KEY_PASSPHRASE` | checks the downloaded files against that sha256, builds the CLI from the same commit, writes the key under the runner temp directory (mode 0600), signs, removes the key even on failure, runs `verify` |
| `pr` | environment `renewal-pr` (the bot token), no repository code; first checks that the token belongs to `KNOWLEDGE_BOT_LOGIN`, and refuses otherwise | exits if a pull request on `factory/renewal/automated-*` is open or if `main` moved since `prepare`; otherwise creates the branch and one commit through the API (authored by the bot account; it is not claimed to be signed or auto-merge eligible) holding the pack, one chain entry and its worklist, and opens the pull request, which is merged through the normal merge train after the Knowledge gate (no auto-merge) |

The run renews at most N rules, N = min(45, the gate's daily loosening limit
minus the loosenings `gate daily-count` counts for the last 24 hours). A
statement that would renew nothing is never written: the run ends cleanly.

Dry run: `workflow_dispatch` takes `dry_run`, default `true`. A dry run
re-pins, prepares and runs the structural checks, then stops: `sign` and `pr`
are skipped and no secret is read. (No signing test root exists in the
repository, so the dry run cannot verify a signature; `verify --structural-only`
never exits zero by design and the workflow treats its explicit success
message as the pass.) A scheduled run is a real run; it signs only when the
`renewal` environment holds the key, and otherwise skips `sign` without error.
A dispatch with `dry_run: false` and no key fails.

Setup (owner): the `renewal` environment restricted to `main` with the two
secrets in it, a `renewal-pr` environment restricted to `main` holding
the `KNOWLEDGE_BOT_TOKEN` secret, the repository variable
`REATTEST_TRUST_ROOT_DIGEST` set to a root that lists the automation key, and
the repository variable `KNOWLEDGE_BOT_LOGIN`. The token is a fine-grained
personal access token of that machine account, limited to this repository
with Contents and Pull requests read and write. The `pr` job fails before any
write unless `gh api user` with the token returns exactly `KNOWLEDGE_BOT_LOGIN`.
Revocation: restore the previous root digest variable and delete the secrets.

Limits: the re-pin uses the workflow token (about 1000 requests an hour); a
run that hits the limit fails and the next run retries. `sign` verifies against
the worklist `prepare` produced; the gate's own re-pin remains the independent
check.

## Pinned leases

A rule whose claim is a fixed from-to transition cited at immutable commits does
not need a lease that ends on time. Its evidence is a span at a pinned commit
with a content digest, so what a calendar date would force a reviewer to look
at again is the cited release line, not the span. Such a rule can carry
`evidence.lease: "pinned"`. An absent lease, or `"time"`, is the lease described
everywhere else in this page.

A pinned rule is never reported `RULE_EVIDENCE_STALE` for time, and its evaluated
freshness is `pinned` instead of `current`. Its `validUntil` stays present and
is fixed: exactly its `reviewedAt` plus ten years, so a reader that only knows
validity windows sees a long lease and never a missing one. Nothing reads that
date as an expiry: `knowledge_age` reports pinned rules in their own bucket (a
count and the earliest `reviewedAt`), never as an end date ten years out.

**Eligibility is computed, never declared.** A rule can be pinned only if all of
these hold, recomputed by `prepare`, `verify` and the gate:

- the evidence is active and its basis is reviewed (not mechanical);
- the subject has an exact `from` and `to`, with no range and no tag alias;
- the operator is `forbid_predicate_value` or `require_intermediate_version`
  (`require_component_version` and `forbid_target_version` assert the absence of
  something in a release, which a later re-tag can change, so they keep the time
  lease);
- every source is pinned to a 40-hex commit with a `sha256:` content digest and a
  line span, at an allowed source host;
- every citation was compared on its release line (`release_line`, or `tag_line`
  derived from git tags) with a pinned tag and a line, the comparison
  `evidence repin` records. A citation compared with the latest release has no
  derivable line, so the rule is not eligible.

**Pinning is a human statement row.** `evidence reattest prepare --pin` is a
human-mode option: it selects only the rules that meet the predicate, caps the
batch with `--max-rules` (soonest-expiring first, then by rule ID; the rest stay
listed as `STAGGER_DEFERRED`) and refuses an empty batch. Every row of the signed
statement says `lease: "pinned"`, sets `reviewedAt` to `attestedAt`, `validUntil`
to exactly ten years later and adds the lease; no other byte of the rule
changes. The statement carries its own fixed text, which names the pin and the
drift check below. The usual human-mode rules apply unchanged: the seeded ten
percent sample must be reviewed before signing, and a rule that is not yet due
(its current lease ends more than three weeks after `attestedAt`) is left out.
Automated mode refuses `--pin`, a statement signed by an automation key never
parses with a pinned row, and a statement pins all of its rows or none.

`verify` recomputes the whole statement and next pack from scratch, so the row's
`lease`, the window and the lease in the pack are checked byte for byte, and the
signature covers the row. A pack whose lease changes without a row that pins it is
refused (V6), and a rule that already holds a pinned lease is never renewed by
any statement.

**Caps.** Pinning counts as one batch cycle and never resets the consecutive-cycle
count: a rule that has used its two cycles cannot be pinned and goes to
individual review first. Pinned rules are exempt from the ISO-week stagger cap
(V7) and from nothing else: the stagger spreads end dates and a pinned rule has
none. They still count against the per-change and daily loosening limits of the
[knowledge gate](knowledge-gate.md#pinned-leases), so a large migration is cut
into statements of at most 50 rules on separate days.

### `evidence repin --pinned-only`

A pinned lease replaces the calendar with a mechanical check. `evidence repin
--pinned-only` runs the existing release-line comparison over the citations of
pinned rules only, and exits `4` when any of them drifted or could not be
checked: a class other than `NO_NEW_RELEASE`, `FILE_IDENTICAL` or
`SPAN_IDENTICAL`, a citation still pending, a baseline that is not a release
line, a stale resolution, or a resolution from the tags list only. It prints one
`pinned drift:` line per finding and writes the worklist as usual. It takes no
`--limit` and no `--project`, and it needs `--baseline release-line`, so a
partial run can never read as a pass. With no pinned rule it checks nothing and
exits `0`.

The check never changes a rule. A pinned rule that drifted is fixed by
withdrawing it or by an individual re-review, through the normal reviewed path.
Evaluation never fetches anything: a client only reads the `lease` field.

## Line attestations and path policies

A pack that carries [line attestations](line-attestations.md) or
[upgrade-path policies](upgrade-paths.md) is renewed like any other pack.
Each reviewed attestation and each reviewed path-policy record is a renewable
item next to the rules:

- **Name.** An item is named by a record ID: `line-attestation.` or
  `path-policy.` followed by 24 hex digits derived from the record's scope
  (component, and for an attestation its fact family and line). The ID is
  stable across renewals. `evidence repin` lists each record's citations
  under that ID, with the project `line-attestations` or `path-policies`
  (see [evidence-repin.md](evidence-repin.md)). The statement lists a renewed
  record in `rules` under its record ID, and `notExtended` lists a record
  that is not renewed in the same way. `summary.txt` lists every record in
  the pack with its ID, scope, basis, `validUntil`, record digest, and
  whether this batch renews it.
- **Automated mode only.** Records are renewed only by an automated
  statement. A human batch lists every record in `notExtended` as
  `RECORD_REVIEW_UNSUPPORTED`, because a human batch is sampled for full
  review and no review of a record can be recorded yet (see below); V8
  refuses a human statement that renews a record. Automated mode renews a
  record only when every one of its citations is compared on its own
  release line, or (a path-policy record only) on an owner-chosen baseline
  whose entry names the record, see
  [An automated statement renews a path-policy record on an owner baseline](#an-automated-statement-renews-a-path-policy-record-on-an-owner-baseline).
  A record citing a repository without releases and without such an entry
  (such as a documentation site) is not renewed at all and expires.
- **Rules that apply.** E1–E7, `NOT_LATER_THAN_CURRENT`, `NOT_YET_DUE`, the
  stagger cap, the two-cycle cap and the statement chain apply to records
  exactly as to rules, and records count toward the pack size the stagger
  cap is computed from. For E7 a record has no project of its own: it is
  left out (`CORPUS_DIGEST_MISMATCH_IN_REPOSITORY`) when any citation of
  the pack in a repository it cites classified `CORPUS_DIGEST_MISMATCH`.
  A line attestation has no `evidence.state`; while it is in the pack it is
  in force.
- **What changes.** Only `evidence.reviewedAt` and `evidence.validUntil` of
  a renewed record, replaced in place inside the record. Every other byte of
  both sections, including member order inside each record, is carried as it
  is (the next pack is re-indented as a whole, exactly as for rules).
- **No review records.** A review record whose subject is a record is
  refused by `prepare` and `verify` (V5), and so is a chain entry that
  records an individual review of one. Nothing therefore resets a record's
  two-cycle count: after two automated renewals in a row a record is
  `CONSECUTIVE_BATCH_CYCLE_CAP` and must be published again with a new
  review before it can be renewed.
- **Mechanical records.** An attestation or policy derived by an extractor
  is never renewed here: it is listed in `notExtended` with
  `MECHANICAL_RECORD_EXCLUDED`, and it is renewed only by re-deriving it.
  Re-deriving it moves its `reviewedAt` outside any statement; that does not
  count as a change outside the statement chain.
- **Loading.** The sections are found by their exact member names, parsed
  strictly, and every line attestation must still list exactly the pack's
  rules for its scope, each covering the whole line, on the prior pack and
  on the next pack. Two records with the same ID, a rule whose ID has the
  shape of a record ID, and a pack entry whose project is
  `line-attestations` or `path-policies` each reject the pack.

Per-project knowledge targets (`knowledge-targets build`) carry both
sections, each record in its own project's target (see
[cncf-knowledge-per-project.md](cncf-knowledge-per-project.md#records-in-project-targets)).

## What `verify` checks (V1–V13)

`verify` is deterministic and side-effect-free. It takes the statement, the
prior and next rule pack bytes, the retained worklist, the pack's statement
chain directory as it is in the change and as it is on the base branch,
and the review record directory, and fails closed with a non-zero exit on
the first violation it finds:

- **V1/V3** — `verify` reruns `prepare` with exactly the inputs the
  statement claims (mode from its `signerRole`, worklist, prior pack, wave, attestedAt, next revision,
  engine capability digest, review records) over the chain state it derived
  itself, and requires the result to reproduce both the supplied statement
  and the supplied next pack byte-for-byte. This is what makes V1 ("only
  `reviewedAt`/`validUntil` may change, nothing else, in no other rule, and
  no entry may be added, removed, or reordered") and V3 ("eligibility is
  never a caller claim") hold at once: any difference anywhere in either
  document breaks the byte match.
- **V13** — a statement with a moved row (E1-moved above) is accepted only
  with `--rerun-worklist` (a worklist the verifying job produced itself) that
  records the same `movedTo` for every moved citation, with the rule in the
  sample, and with the rule's next record equal to its prior record with only
  the moved source's location fields and the evidence dates substituted. The
  per-citation guards themselves are recomputed by V1/V3 from the files
  supplied with `--moved-blobs-dir`; without them the statement does not
  reproduce. The knowledge gate reads them from
  `<reattestation dir>/<pack>/moved-blobs/` (append-only, named by hex digest)
  and treats a changed source as the renewal class only when a moved row of the
  verified statement lists exactly that change (rule, source id, old and new
  range, both digests, commit and url); any other change of a source stays a
  loosening that needs an owner approval.
- **V2** — the lease (`validUntil − attestedAt`) is positive and never
  exceeds the 90-day cap. For a human statement, its `validUntil` equals
  the wave's slot date computed from `attestedAt`, and every renewed rule's
  next `reviewedAt`/`validUntil` equal the statement's (enforced by V1).
  For an automated statement, its `validUntil` is the latest automated
  candidate date for `attestedAt`, and every renewed rule's own
  `validUntil` is one of those candidate dates, each within the 90-day cap.
- **V4** — the statement's declared prior/next pack digests, revisions, and
  rule-set digests are rebound to the actual supplied pack bytes.
- **V5** — the statement chain; see [The statement chain](#the-statement-chain-v5).
- **V6** — a CI gate over the pack diff, independent of V1/V3: every rule
  whose `reviewedAt`/`validUntil` changed between the prior and next pack
  must be covered either by this statement or by a new individual review
  record (`--review-record-dir`), and every rule present in one pack must
  be present in the other. Coverage only counts when the statement is a
  chain entry (or in `--structural-only` mode), and a rule the statement
  covers must carry exactly the `reviewedAt` and `validUntil` the statement
  gives it. It does not re-verify a review record against its packet,
  corpus, vectors and target, which stays `review-record`'s job.
- **Mechanical rules** — a rule whose `evidence.basis` is `mechanical` is
  derived from source rather than reviewed, so there is no review for a
  reattestation to extend. `prepare` never renews one: it lists the rule under
  `notExtended` with `MECHANICAL_RULE_EXCLUDED`, whatever its citations say, and
  leaves its bytes untouched. `verify` rejects (under V6) any change to a
  mechanical rule's `reviewedAt`/`validUntil`, even one covered by an
  individual review record, and any change to a rule's `evidence.basis`. A pack
  whose rule carries a malformed basis (an unknown value, or a mechanical rule
  without its extractor) is rejected on load.
- **V7** — the stagger cap. The cap is `floor(15% × the number of rules in
  the pack)`, and never less than 1. For every ISO week this statement
  renews at least one rule into, the number of next-pack rules whose
  `validUntil` falls in that week must not exceed the cap. Weeks this
  statement renews nothing into are not checked: a cluster that already
  exists elsewhere in the pack does not fail an unrelated batch, and a
  batch that moves rules out of a crowded week is allowed. `prepare` caps
  its own batch the same way (see `STAGGER_DEFERRED` above), so it never
  emits a statement V7 rejects.

- **V8** — the role policy, from the statement and the prior pack alone,
  independent of V1/V3: every renewed rule exists in the prior pack, is a
  reviewed (not mechanical), active rule with no `range`, and is listed
  with exactly one citation per evidence source, each pinned to the
  source's own revision and classified `NO_NEW_RELEASE`, `FILE_IDENTICAL`
  or `SPAN_IDENTICAL` against the latest release, its release line or the
  owner-chosen baseline of its repository (an automated statement: its own
  release line only, except a path-policy record on an owner baseline, which
  must be `FILE_IDENTICAL` and named by the entry's `automatedRecords`); its
  `consecutiveBatchCycles` is between 1 and 2; a human statement has a
  wave, no per-rule `validUntil`, and a sample whenever it renews anything;
  an automated statement has no wave, no sample, and a `validUntil` on
  every rule.

- **V9** — only with `--rerun-worklist`: every citation of every renewed
  rule matches an independently produced worklist (see
  [The gate](#the-gate-what-it-trusts)). A citation compared with an
  owner-chosen baseline must show the same baseline, tag, commit and entry
  digest in the independent worklist (see
  [Owner baseline choice](#owner-baseline-choice)). V9 also compares the
  signing job's retained worklist with the independent one, field by field and
  in both directions, on every field that selects or qualifies a baseline:
  `resolution` (a `tag_fallback` or stale citation is never renewable), `stale`,
  the baseline mode, the baseline, its line, the pinned tag, the compared tag
  and the owner entry digest. A worklist that dropped `resolution:
  tag_fallback` from a latest-baseline citation no longer passes.

- **V10** — the record sections, independent of V1/V3: the prior and next
  packs carry the same sections with the same records in the same order, and
  each record is identical apart from `evidence.reviewedAt` and
  `evidence.validUntil`. V6 and V7 cover records as they cover rules, and
  V8 applies to a renewed record as to a renewed rule. The next pack's
  records are also parsed strictly and re-checked against its rules on load
  (see [Line attestations and path policies](#line-attestations-and-path-policies)).

- **V12** — owner baselines: every citation compared with an owner-chosen
  baseline names an entry of the owner's baseline file (`--baselines`, read
  from the base) with exactly that digest, tag and commit; the statement is
  rejected without the file, and without an independent worklist. A baseline
  digest on a citation that is not an owner-choice citation is rejected, and
  V8 refuses an automated statement that uses one, except for a path-policy
  record named by the entry (`automatedRecords`), whose entry must be for the
  repository its source URL cites and which no earlier statement of the chain
  renewed on the same entry.

`verify` also requires a valid signature under a pinned trust root whenever
the statement renews at least one rule or records an individual review
(`--envelope` together with
`--trust-root` and `--trust-root-digest`). `--trust-root` and
`--trust-root-digest` always come as a pair; `--envelope` without them, or
one of them without the other, is a usage error (exit 2). Pass
`--structural-only` to run only the checks above, deliberately without
checking the statement's own signature; that mode always exits non-zero
(exit 1), however the structural checks came out, so it can never be
mistaken for a passing publish gate. It exists for early checks — for
example, right after `prepare`, before anyone has signed anything, and it
is the only mode in which the statement need not be appended to the chain
yet. It still
needs `--trust-root`/`--trust-root-digest` when the pack's chain is not
empty, because the chain's own signatures are always verified; it rejects
`--envelope`.

Exit codes: `0` — every check passed and, when anything was renewed, the
signature verified; `1` — an invariant or the signature failed, a
signature was required but not supplied, or `--structural-only` was used;
`2` — a usage error (including a missing `--base-statement-chain-dir`) or
an unreadable or malformed input file (including a bad chain or review
record directory).

## The statement chain (V5)

Each pack has a statement chain directory: a signed, append-only log of
every statement produced for that pack. It holds only regular files named
`<stem>.statement.json` and `<stem>.statement.sig.json`, one pair per
statement, exactly as `prepare` and `sign` wrote them. Any other file, a
statement without its signature (or the reverse), a symlink, or a
subdirectory rejects the command. The stem is free-form; nothing depends on
it or on the order of file names.

Both `prepare` and `verify` derive the chain the same way (one shared
function), and treat it as authoritative:

- Every entry must parse, belong to the same pack (`--pack`), and carry a
  valid signature under the same pinned trust root the command is given
  (`--trust-root` and `--trust-root-digest`). An unsigned or badly signed
  entry rejects the whole chain; it is never skipped.
- Entries are ordered by their `previousAttestationDigest` links, from
  exactly one genesis entry (`previousAttestationDigest: null`) to exactly
  one head. A fork (two entries naming the same previous), a gap (an entry
  whose previous is missing), a second genesis entry, or a duplicate entry
  rejects the chain.
- `verify` also requires the chain directory in the change
  (`--statement-chain-dir`) to equal the base branch's chain directory
  (`--base-statement-chain-dir`) entry for entry, byte for byte, plus at
  most one added entry, which must be the statement under verification;
  when the statement renews a rule or records an individual review, that
  entry is required, so the chain must equal the base chain plus exactly
  this statement.
  Removing, replacing, re-signing, or adding any other entry rejects the
  statement (V5), and so does an emptied chain directory over a non-empty
  base, or a statement the base chain already records. See
  [The base branch's chain](#the-base-branchs-chain).
- The statement being prepared or verified must name the head as its
  `previousAttestationDigest` (`null` only when the chain is empty), and
  its `attestedAt` must be later than the head's. A statement that is
  already the chain's head (verified after it was appended) is checked
  against the chain before it; one recorded anywhere else in the chain is
  rejected.
- Every rule's `consecutiveBatchCycles` is derived from the chain, never
  from a caller-supplied value, and every entry's own recorded counts must
  match that derivation: a rule's count is the number of statements in the
  chain that renewed it since the most recent statement that recorded an
  individual review for it, plus one for the statement at hand. A count
  below 1 anywhere is rejected, and a count above 2 means the rule is not
  renewed (`CONSECUTIVE_BATCH_CYCLE_CAP`). A rule that was simply not
  renewed in some cycle keeps its count: only a recorded individual review
  resets it.
- **What counts as an individual review.** A review record in
  `--review-record-dir` — one file per rule, named `<ruleId>.json` (the
  rule ID is the file name with exactly the `.json` extension removed, so
  dotted rule IDs work; a file with any other name rejects the command) —
  whose digest (the SHA-256 of its exact bytes) the chain has not already
  recorded for that rule. Such a record must be either a sample review
  record written by `review-record new`
  (`prufyx.io/reattestation-sample-review-record/v1`, see
  [Reviewing the sample](#reviewing-the-sample-review-record-new), which
  is also checked against the statement) or a structurally valid declared
  `review-record` record (`prufyx.io/declared-knowledge-review-record/v1`,
  with that format's fixed decision, authority and scope), whose
  `subject.ruleId` and `subject.project` are the rule's own, whose
  `bindings.ruleDigest` is the digest of the rule exactly as it is in the
  prior pack (the same canonical scheme `review-record` uses), and whose
  `decision.decidedAt` is later than the rule's last individual review
  recorded in the chain and not later than `attestedAt`. A record for a
  rule not in the pack, or one failing any of these checks, rejects the
  statement (V5); it is never silently ignored. So a record copied under
  another rule's name, an already counted record with a byte changed, or
  a record made against an earlier version of the rule never counts as a
  new review, whether or not the statement renews anything. `prepare`
  lists every new review in the statement's `individualReviews`, so once
  the statement is signed and appended, the review is part of the signed
  log; a later statement that supplies the same record again skips it
  and does not reset the rule a second time. A sampled rule's review is
  recorded the same way. A chain entry that lists an individual review
  for a rule in neither its `rules` nor its `notExtended` is rejected. As
  everywhere else in this tool, a declared review record is not checked
  against its packet, corpus, vectors and target here (see
  [Known scope limits](#known-scope-limits)); its digest is bound into the
  signed statement, and the signer vouches for it.
- **Editing the pack between cycles does not reset anything.** The chain
  head is found by linkage, not by matching pack digests, so an unrelated
  rule change merged between cycles leaves every count intact.
- **A truncated chain is detected.** Every batch renewal sets the renewed
  rules' `reviewedAt` to the statement's `attestedAt`, and every renewal is
  a chain entry. So when the prior pack holds a rule whose `reviewedAt` is
  later than the head's `attestedAt`, either a statement is missing from
  the chain or the rule was reviewed individually since. `prepare` and
  `verify` both reject a human statement (V5) unless a new review record is
  supplied for that rule. An automated statement instead excludes the rule
  (`REVIEWED_OUTSIDE_STATEMENT_CHAIN`) and counts no record.
  A mechanical rule (or record) is exempt from this check: it is never
  renewed by a statement, only by re-derivation, which moves its `reviewedAt`
  outside any statement. An automated statement lists such a rule as
  `MECHANICAL_RULE_EXCLUDED` (before this exemption it was listed as
  `REVIEWED_OUTSIDE_STATEMENT_CHAIN`); an in-flight automated statement
  prepared earlier no longer reproduces under `verify` (V3) and must be
  prepared again. A rule excluded as `REVIEWED_OUTSIDE_STATEMENT_CHAIN` that
  also cites a pending citation still names its pending repositories.
- **Dates cannot drift away from the chain.** A prior-pack rule whose
  `reviewedAt` equals some chain entry's `attestedAt` must be one that
  entry renewed, still carrying the `validUntil` that entry set, or one
  that entry recorded an individual review for, unless a new review
  record is supplied for it.

`--previous-statement` has been removed from both commands: the chain
directory alone determines the previous statement.

### The base branch's chain

The chain directory only protects anything if it can never be rewritten
by the change being verified. `verify` therefore needs
`--base-statement-chain-dir`: the same pack's chain directory exactly as
it is on the base branch the change is proposed against, checked out by
CI from the base branch itself (see the `git worktree add` and `git show`
examples under [Pipeline](#pipeline)), never taken from the change. It
must be an absolute path; pass an empty directory when the base branch has
no chain for the pack yet. Supplying the change's own chain directory
here defeats the check.

The chain directories must also be protected on the base branch: changes
to them must go through the same review and required `verify` status
check as rule pack changes (for example with branch protection and a
code-owners rule on the chain directories), so nothing lands on the base
branch that removes or rewrites an entry. A change that deletes or
rewrites the chain is rejected by `verify` against the base branch; a
direct push to the base branch that bypasses `verify` is not something
this tool can see.

## Signing

`sign --role human` (the default) refuses to run off a terminal: it reads
the passphrase the same way every other signer in this repository does
(`term.ReadPassword` on `os.Stdin`, no flag, environment variable, file,
default, or redirected input), so an unattended or agent-driven shell can
never reach a human key with a usable passphrase; it rejects
`--key-env`, `--passphrase-file` and `--passphrase-env`. It additionally
refuses a statement whose sampled rules are missing a recorded individual
review (`sampledForFullReview[].reviewRecordDigest` empty): the maintainer
must show they actually reviewed the seeded sample before their signature
can cover the batch.

`sign --role automation` is the unattended path, for automated statements
only. It reads the encrypted key from `--key` (an absolute path to a file
of mode `0600` owned by the current user) or from the environment variable
named by `--key-env`, and its passphrase from `--passphrase-file` (same
file rules; one trailing newline is ignored) or from the environment
variable named by `--passphrase-env` — exactly one source of each. Both
roles refuse, before any secret is read, a statement whose `signerRole` is
not the role given, and `sign` refuses a key whose role in the trust root
is not that role. In CI, the key and the passphrase are two secrets
exposed only to the job that signs, for example:

```yaml
- name: Sign the automated statement
  env:
    REATTEST_AUTOMATION_KEY: ${{ secrets.REATTEST_AUTOMATION_KEY }}
    REATTEST_AUTOMATION_PASSPHRASE: ${{ secrets.REATTEST_AUTOMATION_PASSPHRASE }}
  run: |
    prufyx-maintainer evidence reattest sign --role automation \
      --statement "$PWD/out/statement.json" \
      --trust-root "$PWD/evidence-reattest-trust-root.json" --trust-root-digest "$ROOT_DIGEST" \
      --key-env REATTEST_AUTOMATION_KEY --passphrase-env REATTEST_AUTOMATION_PASSPHRASE \
      --output "$PWD/out/statement.sig.json"
```

Run `verify` on the prepared statement before signing it, and sign only in
a job that cannot be triggered by an untrusted change (for example only on
the protected default branch, in an environment whose secrets are
restricted to it).

Prefer `--key` and `--passphrase-file` (files of mode `0600` mounted for
the job) to the environment variables. `sign` removes `--key-env` and
`--passphrase-env` variables from its own environment as soon as it has
read them and wipes its copies of the key and passphrase, but an
environment variable is still visible to everything else the job runs.

What a stolen automation key can do is bounded, not null. It can sign a
statement that renews a rule only if that rule is a reviewed (not
mechanical), active rule without a version range, due for renewal (within
21 days of its lease end), under the two-consecutive-cycle cap, renewed for
at most 90 days, whose every citation is classified `NO_NEW_RELEASE`,
`FILE_IDENTICAL` or `SPAN_IDENTICAL` against its own release line, as the
signing job's own `evidence repin` run reported it. The worklist is input
the signing job supplies and is not authenticated, so a holder of the key
who also controls that job can claim an unchanged citation that was not; the
bound on the key alone is only as strong as the worklist. That is why the
gate must re-run `evidence repin` in a separate job and pass the result as
`--rerun-worklist` before accepting an automated statement (see
[The gate](#the-gate-what-it-trusts)). The key can never sign a human
statement, never reset a rule's cycle count, and never renew a rule a
person last reviewed outside the chain.

```sh
prufyx-maintainer evidence reattest sign \
  --statement "$PWD/out/statement.json" \
  --trust-root /absolute/operator-private/evidence-reattest-trust-root.json \
  --trust-root-digest sha256:<independently-known-root-digest> \
  --key /absolute/operator-private/evidence-reattest.key.pem \
  --output "$PWD/out/statement.sig.json"
```

`--trust-root-digest` must come from somewhere other than the `--trust-root`
file itself — a value the maintainer already holds, not one computed from
the bytes being checked. `sign` and `VerifySignature` both refuse to run
without it and refuse when it does not match; computing it from the same
file would accept any self-consistent root an attacker hands in, which is
not pinning at all.

The digest is `sha256:` followed by the lowercase hex SHA-256 of the trust
root's canonical JSON bytes, which is the file's content **without** its
single trailing newline (the commands strip exactly one trailing newline
before checking). Canonical JSON contains no raw newline, so whoever
creates the root and publishes its pin can compute it with:

```sh
echo "sha256:$(tr -d '\n' < evidence-reattest-trust-root.json | shasum -a 256 | cut -d' ' -f1)"
```

The signed bytes are the exact canonical statement; the statement's own
`statement` field is a fixed text (never free-form), stating what was run,
what was found, and what the signature does and does not mean — restated
verbatim in `cli/internal/maintainer/evidencereattest/evidencereattest.go`'s
`FixedStatementText` (human) and `AutomatedStatementText` (automated; it
states that no person reviewed the statement).

## Trust roots and roles

A trust root (`prufyx.io/evidence-reattestation-trust-root/v2`) lists every
key that may sign a statement for a pack, each with a `role`: `human` or
`automation`. The threshold applies within one role — a statement is
signed by keys of its own role only — so every role a root lists must have
at least `threshold` keys. A key of the other role in an envelope is
treated exactly like an unknown key.

Earlier formats stay valid:

- A v1 trust root (`.../trust-root/v1`, no `role` fields) is still accepted;
  every key in it is a `human` key. It cannot sign or verify an automated
  statement.
- A v1 statement (`prufyx.io/evidence-reattestation/v1`, no `signerRole`)
  is a human statement. Chains that begin with v1 statements stay
  verifiable; new statements are always v2 and record their role. A
  statement prepared by older tooling does not verify against this version: prepare it
  again, then sign and append the new statement.

`trust-root migrate` derives a v2 root from a v1 or v2 root, reading only
public keys:

```sh
prufyx-maintainer evidence reattest trust-root migrate \
  --from "$PWD/evidence-reattest-trust-root.json" --from-digest "$ROOT_DIGEST" \
  --add-automation-key <64 hex characters: the automation key's Ed25519 public key> \
  --output "$PWD/evidence-reattest-trust-root.v2.json"
```

Every key it keeps keeps its role (a v1 root's keys become `human` keys);
it can add `automation` keys (`--add-automation-key`, repeatable) and
remove keys (`--remove-key <keyId>`, repeatable, for rotation), never adds a
`human` key, keeps the threshold, and keeps the expiry unless `--expires`
is given. It prints the new root's digest, which becomes the new pinned
`--trust-root-digest`. Because the same human key is in the new root, a
chain signed under the old root verifies unchanged under the new one; only
the pin changes, and it must change in the same place for `prepare`,
`sign` and `verify`.

### Generating the automation key

`keygen` creates one Ed25519 automation key from `crypto/rand`:

```sh
PASSPHRASE_VAR=... prufyx-maintainer evidence reattest keygen \
  --out-dir "$PWD/automation-key" --passphrase-env PASSPHRASE_VAR
```

`--passphrase-file <abs path>` (mode 0600, owned by you) is the alternative;
the passphrase is never taken from the command line and must be at least 16
characters. The directory must be absolute and is created with mode 0700 if
missing. It writes `<keyId>.key.pem` (mode 0600: the encrypted PEM that
`sign --key` reads) and `<keyId>.pub` (the 64-hex public key), refuses to
overwrite an existing file, and prints only the key ID and the public key.
Pass the public key to `trust-root migrate --add-automation-key`. The custody
rules below do not change: put the key file and passphrase into the secret
store of the one job that signs automated statements, and do not keep them
on the machine that prepares worklists.

## Key custody

The re-attestation signing key is a separate purpose (`rule-evidence-
reattestation`) from both community-release signing and the TUF roles: a
signature made for one purpose can never verify against another
(`evidencereattest.Purpose`/`Audience`, checked on every parse). No
production trust root is configured anywhere in this repository.
`evidencereattest.ProductionTrustRootPath` is deliberately left as an unset
constant; every function that needs a trust root takes it, and its expected
digest, as explicit caller-supplied inputs instead, and no production path
is ever read implicitly. Tests in this package generate their own
throwaway keys with `ed25519.GenerateKey`; no real key or trust root is
committed anywhere in this repository. Where the production key and its
trust root are stored (hardware token vs. passphrase-encrypted offline key,
single vs. multi-maintainer signature threshold) is a deployment decision
this tool does not make; callers supply both explicitly on every call.
Keep the human and automation keys apart: the human key stays with the
maintainer and is only ever unlocked at a terminal; the automation key and
its passphrase are held as secrets of the one job that signs automated
statements, never on the machine that prepares them.

## Known scope limits

- **Rule-digest scheme.** `priorRuleDigest`/`nextRuleDigest` use
  `sourcecorpus.Canonical`/`SHA` over the generically decoded rule — the
  same scheme `maintainer/reviewrecord` uses for its own `ruleDigest`
  binding. This is deliberately **not** byte-identical to the engine's
  internal `claims[].ruleDigest` (`constraintengine`'s `digestJSON`, which
  marshals an unexported typed struct in Go field-declaration order, not
  sorted-key canonical order). The mismatch never affects a check this
  package makes, because every comparison this package performs uses its
  own scheme consistently on both sides.
- **`ruleSetDigest`.** A digest over just the pack's rule array in
  canonical form, for this package's own prior/next binding (V4). It is not
  claimed to equal `constraintengine.RuleSet.Digest()`, which is unexported
  and tied to the compiled, embedded pack rather than an arbitrary on-disk
  file.
- **`engineCapabilityDigest` for the community pack.** The CNCF pack uses
  `cncfcheck.ExternalCapabilityDigest()`. The community pack has no
  equivalent external capability surface (no external profile exists for it
  at all), so its statements instead carry
  `constraintengine.EngineContractDigest()`, the generic engine contract
  digest. This is a known, narrower binding, not a silent substitution.
- **`upstreamReleasesSincePrior`.** `evidence repin` resolves only each
  repository's latest release (chosen by the shared latest-release rule), not a full release history
  since the prior attestation. This field therefore lists the latest
  resolved tag per cited repository (the compared tag of each citation, which
  for a release-line citation is the newest release on its line), not a
  complete errata list. Not
  implemented: fetching and acknowledging the full release list for each
  cited repository.
- **`toolIdentityDigest`.** A fixed, documented placeholder
  (`evidencereattest.ToolIdentity`, hashed), not a reproducible
  build-provenance attestation; no such system exists in this repository.
- **Wave assignment.** `prepare`/`verify` compute a wave's slot date from
  `attestedAt` (`evidencereattest.SlotDate`), but do not assign projects to
  waves; the wave number is a caller-supplied input. Not implemented:
  deterministic bin-packing of projects into waves by citation count.
- **`--statement-chain-dir` contents.** `prepare` and `verify` read this
  directory to derive the chain (see [The statement chain](#the-statement-chain-v5));
  neither writes to it, and nothing in this tool appends a statement to it
  after signing. Appending each signed statement and its signature under
  a new stem is the caller's responsibility; `verify` enforces that the
  change only appends, against `--base-statement-chain-dir`.
- **Trust root rotation.** Every chain entry is verified under the one
  trust root the command is given, so a new trust root must keep every key
  that signed an existing chain entry, in the same role, for as long as
  that chain is in use. `trust-root migrate` never changes a kept key's
  role, but it does not stop the operator removing a key that signed an
  existing entry; `prepare` and `verify` then reject the chain.
- **Key generation.** `evidence reattest keygen` creates the automation
  key; see "Generating the automation key". Any other Ed25519 key in the
  encrypted PEM format the other signers in this repository use also works.
  Its public key is added with `trust-root migrate --add-automation-key`.
- **Review records for line attestations and path policies.** The review
  record format is the rule review format, and `review-record` does not
  produce or verify a review of an attestation or a path policy, so such a
  review cannot be recorded: records are renewed by automated statements
  only, and a review record naming a record is refused.
- **Review record content.** A record written by `review-record new` is
  bound to the statement's prior pack, worklist and engine, to the rule's
  exact prior-pack version and to its compared citations. It is accepted
  only for a rule the statement renews, and in the sample scope only for a
  sampled rule (`--individual` writes the individual scope, which needs no
  sample membership). It binds no packet, corpus, vectors or target. A declared review record (`review-record verify`'s format) is
  checked structurally and bound to the rule, its project, its exact
  prior-pack version, and the chain's review history (see
  [The statement chain](#the-statement-chain-v5)), but not against the
  rule's evidence packet, source corpus, vectors and target, which this
  tool does not take. Neither record's reviewer nor `decidedAt` is
  authenticated: the signature on the statement is what vouches for them.
