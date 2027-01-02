# Knowledge gate

`prufyx-maintainer gate export|classify|limits|daily-count|verify` checks a proposed change to
the published knowledge — the rule packs, their corpus attestations, the
generated support inventory and the reattestation records — before it can
merge. The `Knowledge gate` workflow (`.github/workflows/knowledge-gate.yml`)
runs it on every pull request to `main` and once a day on `main`.

The gate compares two trees of the repository: the **base** the change is
proposed against and the proposed **head**. It is built from the base and only
reads the head's files; nothing from the proposed change is executed. A change
therefore cannot weaken the gate that checks it. In the workflow both trees are
written by `gate export` from git objects, never checked out, so the change's
own `.gitattributes` (keyword expansion, line-ending or encoding conversion,
filters) cannot make the files the gate checks differ from the blobs that
merge.

Every head file is read without following symbolic links, without blocking (a
FIFO or device is refused, never opened for reading) and up to a size bound. A
symbolic link or special file anywhere under `cli/` in the head fails the
`tree` check.

## Tightening and loosening

Every rule that differs between the base and the head is classified from the
pack diff. Nothing the change declares about itself is used.

| Class | What qualifies | What the gate requires |
| --- | --- | --- |
| Tightening | withdrawing an active rule (`evidence.state` `active` → `withdrawn`); moving `evidence.validUntil` earlier; adding a rule that is already withdrawn. Every other byte of the rule must stay the same. | the pack checks below |
| Loosening | anything else: a new rule, a renewal (later `reviewedAt`, `derivedAt` or `validUntil`), a re-pin (changed `evidence.sources`), reactivation, any change to `range`, any text change, a basis change, and removing a rule | a proof, checked by the gate itself, plus the pack checks |

A tightening change can only turn a `PASS` or `BLOCKED` answer into `UNKNOWN`.
A new rule is loosening even when it only adds `BLOCKED`, because a rule also
makes a scope-complete `PASS` reachable for inputs it does not match.
Narrowing a range is loosening too: when another rule's reviewed pair equals
the transition, a range-matched `BLOCKED` can become a scope-complete `PASS`.
Removing a rule is not admitted; withdraw it instead. The one exception is a
reviewed rule replaced by a re-derived mechanical one: see [Superseding a
reviewed rule](#superseding-a-reviewed-rule).
The gate does not admit a change that sets a withdrawn rule back to `active`
when its evidence is mechanical, before or after that change: re-derivation does
not admit it and neither does an approval. The check compares one change with its
base; it does not follow a rule through several changes.

The comparison is on canonical JSON (keys sorted), so re-formatting a pack
file is not a change. The list of changed files compares content and the
executable bit, so a mode-only change is a change. Each entry is compared as the engine reads it: the gate
decodes the pack with the engine's own types and compares the re-encoded
entries. A pack in which any object holds a repeated member, or two members
whose names differ only in letter case (`"rule"` and `"Rule"`), is refused
outright, by the gate and by the engine, because different JSON readers would
read it differently. Top-level member names must be spelled exactly.

Only `entries` and, in the CNCF pack, the line attestations
(`lineAttestations`) and upgrade-path policies (`pathPolicies`) have
classification rules (see [Line attestations and path
policies](#line-attestations-and-path-policies)). A change to any other
top-level pack member (`schema`, `revision`, the policy and digest members, or
a new member) is a loosening change that this version of the gate never
admits. The exceptions are the `servedAPIs` member, see [Served-API
lists](#served-api-lists), and the provider fields of the `distributions`
member, see [Provider facts](#provider-facts). A reattestation statement must therefore keep the pack's `revision`,
and adding the first record of a section, or removing the last one, changes
the pack's `schema` and is not admitted either. In the community pack the
record sections have no classification rules.

### Verdict data

Embedded data that decides a verdict and that no automation writes is a gate
file: a change needs the owner's `gatePaths` approval. The three lists the
automation writes (the custom-resource table, the chart sources and the
changelog targets) are counted only: a row added, removed or changed is a
loosening change under the loosening cap, the daily limit and the kill switch,
and below those limits it passes without an approval. An added row counts
because it can turn `UNKNOWN` into `PASS`.

A row is a custom-resource table project or reserved group, a chart source
(repository and chart) or a changelog target (component). One row counts once:
a table project counts once however many of its groups or kinds change. What is
compared in a table project is its catalog, fact project, component, upstream
repository, groups and kinds; in a reserved group its owner and repository; in
a chart source its component, project, whether it is active and when it ends
(earlier or later); in a changelog target every field. Other edits, and the
order of rows, groups and kinds, do not count.

### Proofs for loosening changes

| Evidence basis | Admitted when |
| --- | --- |
| `mechanical` | the extractor named in `evidence.extractor`, as compiled into the gate, re-derives the rule from upstream bytes pinned by commit SHA and fetched by the gate itself, and the re-derived entry is byte-identical (canonical JSON) to the proposed one. The rule's own `derivedAt` and lease (`validUntil` − `derivedAt`) are reused, so a renewal is a re-derivation at a later time. `derivedAt` must lie between 24 hours before and 5 minutes after the gate's clock, so a rule cannot be derived ahead of time to become current later. The extractor id, version and code digest must equal the gate's. A rule renewed at a new extractor build (`extract apply --renew-attestations`: same body, new `extractor`, `derivedAt`, `reviewedAt`, `validUntil`) is a loosening change proven by this re-derivation at the gate's own build within 24 hours of the run, with no approval; it counts toward the per-change, daily and weekly stagger caps. The same holds for a rule renewed at the same build, where only `derivedAt`, `reviewedAt` and `validUntil` move ([line attestations: renewal](line-attestations.md#renewal)). |
| `mechanical` line attestation with an empty `ruleIds` | as above, and in addition the five conditions of [Empty-list attestations: admission](line-attestations.md#empty-list-attestations-admission), each with a refusal code `empty-list/<code>`. These changes count as loosening toward the per-change cap and the daily limit. |
| `reviewed` (or absent) | either the change appends one signed reattestation statement to the pack's statement chain and that statement passes every `evidence reattest verify` invariant, including the comparison with a worklist the gate's job produced with its own `evidence repin` run; or the change carries an owner approval for exactly that entry (see below); or the change carries a batch approval that lists it (see [Batch approvals](#batch-approvals)) |
| `consensus` | never as loosening: the engine evaluates consensus as block-only, but this gate has no consensus verifier |
| `empirical` | not admitted by this version: empirical evidence may pass, and the gate cannot yet check its reproduction |
| `lead` | never: a lead is not published through this gate |
| any other | not admitted |

### Remediation-text renewals

A mechanical rule is renewed at a new extractor build only when everything
except the extractor, `derivedAt`, `reviewedAt`, `validUntil` and `sources`
is equal. One bounded exception exists for the advice text (`rule.nextAction`)
of the `crd.version-removal` rules that carry the wording of extractor 2.7.0
and earlier. `extract apply --renew-attestations` replaces such a rule only
when all of these hold, and refuses otherwise:

- The rule id is on the pending-migration list (`remediationAllowList`,
  version `RemediationAllowListVersion`), with the sha256 of the published
  text and the sha256 of the new text. The list is data: a test derives every
  pair by calling the extractor's own `nextAction` on the inputs of the
  published rule, so no text is typed by hand. Any other `nextAction` change
  is still a collision.
- Both entries parse strictly: one JSON object, no trailing data, no repeated
  member name, no two names equal under Unicode simple folding (so `version` and `ver\u017Fion` collide), numbers compared as
  written. `rule.nextAction` is a string in both.
- Both are active mechanical rules of one extractor id of the `crd.version-removal` family, and the new extractor
  release version (`MAJOR.MINOR.PATCH`, parsed as numbers) is strictly greater
  than the published one. A lower or equal version, or a version that does not
  parse, is refused, whatever the code digest.
- The whole entries are equal as canonical JSON once `rule.nextAction` and
  `rule.evidence.{extractor, derivedAt, reviewedAt, validUntil, sources}` are
  removed. Unknown members are compared too.
- The inputs the advice is derived from are unchanged: the rule id, members,
  subject and range by the comparison above, and the pinned evidence by
  requiring the same sources in the same order, equal in every member except
  `startLine` and `endLine` (source id, repository, revision, url and content
  digest). The replacement version and the stored-version state the advice
  encodes are fixed by the new text's pinned hash.
- `derivedAt` is later, `reviewedAt` equals it and `validUntil` is later.

The merge and the audit of the result both apply this check. The gate is
unchanged: the new rule must be the one the gate's own extractor re-derives
byte for byte (see the table above), the extractor id, version and code digest
must equal the gate's and `derivedAt` must be within 24 hours, so advice that
the gate's extractor does not produce is refused whatever its stamps say.

The renewal is reported as `remediation-text`, derived from the old and new
text: the rule id, the advice before and after and the extractor transition
(`extract apply` prints one line per rule; the gate marks the change with the
kind `remediation-text` next to `modify`). Each rule is one change and counts
once toward the per-change, daily and weekly caps. A test requires the advice
of every published `crd-version-removal` rule that has an entry in that table
to equal the current extractor output for inputs read from the rule's members
and subject and from a table of the replacement version and storage state read
from the cited CRDs
(`crdversions/testdata/crd-advice-inputs.json`, bound to the cited sources by
digest), never from the advice text itself, except the rules on the pending list; entries are removed as the
renewals land. A rule of a community project that has neither an entry in that
table nor a verification record is checked differently: its advice must be
exactly what the current extractor renders for the rule's own kind, group and
target, its replacement must be a version name the rule does not remove, and
it must cite at least one source, each with a revision and a sha256 content
digest; for such a rule the test gives the cited revisions and digests that
shape check alone. The test then reads the replacement version and the storage
state from the advice text, and compares neither them nor the cited revisions
and digests with the CRD files; for a mechanical rule the gate's re-derivation
does that. A rule with a verification record and no entry is refused as
incomplete. Any other rule without an entry fails the test for want of a row.
The shared test vectors are in
`cli/internal/extract/extractpack/testdata/renewal-remediation-vectors-v1.json`.

#### Publication paths

A pack change reaches `main` only through a pull request: the ruleset on
`main` requires a pull request and the `Knowledge gate` status check, with no
bypass actor. The gate re-derives a remediation-text renewal in every pull
request, whoever opened it. The release and publish workflows do not decide
pack content; they read what `main` holds.

| Path | Gate in the workflow | Where the renewal is classified, re-derived and limited |
|---|---|---|
| Pull request into `main` (maintainer) | `.github/workflows/knowledge-gate.yml:21` (`pull_request_target`, no path filter), `gate classify` at `:218`, `gate verify` at `:264` | `classify.go:236` marks the change `remediation-text` (a loosening `modify`); `gate.go:582-587` (`freshDerivation`, `derivedAt` within 24 hours); `rederive.go:131,153` (extractor id, version and code digest equal the gate's); `rederive.go:115` (byte-identical to the gate's own extractor output, otherwise `rule differs from what extractor ... derives`); `gate.go:359` (loosening cap) |
| Automation export pull request | the same workflow and steps; author and sender matter only for automatic merge (`BOT_LOGIN`, `knowledge-gate.yml:51`), never for the proof | the same functions; there is no separate admission path for rules |
| Scheduled and manual runs of the gate | `knowledge-gate.yml:24,26` | re-derivation of a slice of `main` (`RederiveAll`, `gate.go:628`): a check of what is already merged, not a way in |
| Release (tag `v*`) | `.github/workflows/release.yml:4` | none: it builds from a tag on `main` and changes no pack; it checks the pinned root and the age of the embedded knowledge only |
| Knowledge publish (push to `main`, schedule, manual) | `.github/workflows/knowledge-publish.yml:28-41` | none: it signs and publishes what `main` holds and does not re-run the gate; it relies on the required check above, so a change that bypassed the ruleset would not be re-derived here |
| Onboarding bundles | `.github/workflows/onboard-bundles.yml:10` | not a pack path: it validates `contrib/onboard-bundles/**` only |

Release blockers for the renewal wave, not enforced by code:

- Mirror corpus identity: the gate fetches the cited CRD files from upstream
  itself and never reads the mirror. Before the renewal pull request is
  opened, the corpus the extractor ran on must have the same file digests as
  what the gate fetches (the cited `contentDigest` values); otherwise the gate
  refuses the pull request, which is the safe outcome.
- Deploy order: the gate is built from the base branch, so the extractor
  build that produces the new advice text (and its `RemediationAllowListVersion`
  list) must be merged to `main` before the renewal pull request is opened.
  A renewal opened earlier is refused by the extractor digest check at
  `rederive.go:153`.

### Superseding a reviewed rule

A reviewed rule R can turn a `BLOCKED` answer into a scope-complete `PASS`
when it is deleted, so a removal is refused unless the same change adds a
mechanical rule M that replaces it. The gate pairs the two from the pack diff
alone. A removal is paired with an addition when all of these hold:

- R is a removed rule whose basis is `reviewed` (or absent), in any state;
  M is a new rule with basis `mechanical` and state `active`;
- M and R are in the same project and the same subject component and have an
  **equal constraint key**: the operator and the constrained fact (side,
  component and fact id; for a dependency rule side and component). The key is
  computed by `constraintengine.ConstraintKey`, the function the engine's
  overlap lint uses, so the gate cannot drift from it;
- the rest of the predicate is identical: the condition's values, `appliesWhen`,
  the dependency's comparison and version, `intermediate` and `severity`.
  Only `id`, `evidence`, `reasonCode`, `nextAction` and `range` may differ;
- M's match region contains R's region on both sides (an exact anchor counts as
  a single version, a range as `[gte, lt)`; a version that is not a release
  version covers nothing), and for a set rule M's forbidden members include all
  of R's.

The pairing is one to one: a removal that several additions could replace, or
an addition that could replace several removals, stays a plain removal and is
refused. A pair is **admitted** only when

1. M is itself admitted by re-derivation (the extractor re-derives it from the
   pinned upstream bytes, byte for byte), checked after the re-derivation step;
2. the change's author (`--author`) **and** the account that triggered the run
   (`--sender`) are the repository owner (`--owner-login`, default `airstand`,
   the CODEOWNERS entry), and the owner is not the automation account;
3. the commit list (`--commits`, `--head-sha`) is supplied, complete, strictly
   ahead of the base and ends at the head, and **every commit is authored and
   committed by the owner** (a foreign commit pushed to the owner's branch
   refuses the pair). Unlike the automation's commits, no signature is required.

R then has kinds `remove, supersede`, proof `superseded` and `supersededBy`
naming M; M carries `supersedes`. A supersede is never eligible for automatic
merging (a reason is added to `autoMerge`), even though the pack checks still
apply and the engine must admit the head pack (its overlap lint would refuse
M next to R, which is why R must go in the same change).

Consequences to know:

- A rule that is already `withdrawn` may be superseded too; only its reviewed
  basis matters.
- The superseded rule's lease is replaced by M's mechanical lease: at expiry
  the answer is `UNKNOWN`, never `PASS`.
- Users who run `--trust-policy reviewed` lose the rule (the assessment is
  `UNKNOWN`), because M is mechanical, not reviewed.
- Pairing is 1:1: one M replacing two reviewed rules is refused; make it two
  changes.
- The entry's `description` and `requiredFacts` are not compared; only the rule
  object decides a verdict.
- A rule whose canonical form cannot be computed is never paired (fail closed).

Counting: a pair is **one** loosening for the cap, the daily limit and the
totals (counted on M). Neither half is a withdrawal for the circuit breakers.
The report lists the pairs under `supersedes` (`pack`, `old`, `new`, `ok`,
`detail`), the log prints `supersede <pack>: R -> M` and the Markdown summary
has a table. Any refusal leaves R's change failed with the reason.

## Line attestations and path policies

The CNCF pack's line attestations and upgrade-path policies are compared
record by record. Each record is keyed by its record ID, the same ID `evidence
repin` and `evidence reattest` use (`line-attestation.` or `path-policy.`
followed by 24 hex digits, derived from the record's scope), never by its
position in the section. Both sections are read strictly, exactly as the
engine reads them; a pack whose records cannot be read is refused.

| Class | What qualifies |
| --- | --- |
| Tightening | removing a line attestation or a served-API list (its line becomes a gap again); withdrawing a path policy (`evidence.state` `active` → `withdrawn`); moving a record's `evidence.validUntil` earlier. Every other byte of the record must stay the same. |
| Loosening | anything else: a new record (also a path policy that is already withdrawn), a renewal, any change to a record's content, and removing a path policy (without a record a path is planned as one direct hop; withdraw it instead) |

A loosening record change is admitted only with one of these proofs:

| Record | Admitted when |
| --- | --- |
| reviewed path policy, renewed | the change appends one signed statement to the pack's statement chain that verifies (as for rules, including the comparison with the gate's own worklist), the statement is an automated one (`signerRole` `automation`), it renews this record, and the record differs from the base only in a later `evidence.reviewedAt` and a later `evidence.validUntil`, set exactly to the statement's `attestedAt` and the `validUntil` the statement gives the record. The gate checks the dates itself; it does not infer them from the statement verifying. |
| reviewed line attestation, added, renewed or changed otherwise | an owner approval for exactly that record (see [Owner approvals](#owner-approvals)) or a batch approval that lists it (see [Batch approvals](#batch-approvals)), and the cross-check below. A reattestation statement never renews one: `a reviewed line attestation is renewed only with an owner approval`. |
| reviewed path policy, new (the base holds no record with that ID) | an owner approval for exactly that record (subject `pathPolicy`, `baseDigest` `absent`; see [Owner approvals](#owner-approvals)), in a change that carries no batch approval. A batch never lists a path policy. |
| reviewed path policy, renewed by the owner | without a statement: an owner approval (subject `pathPolicy`, `baseDigest` the digest of the base record) for exactly the renewed record, signed with an owner key (never a bot key), in a change that carries no batch approval. The record must be `active` before and after and differ from the base only in a later `evidence.reviewedAt` and a later `evidence.validUntil` (at most 90 days after `reviewedAt`); every other member, the policy and the sources included, is identical. `reviewedAt` is not after the approval's `decidedAt`. |
| reviewed path policy, changed otherwise | never: an existing record (also a withdrawn one) changes only by one of the two renewals above, and an approval for any other change is refused; a removal is refused |
| mechanical line attestation | the extractor named in `evidence.extractor`, as compiled into the gate, derives exactly this attestation (canonical JSON) from upstream bytes pinned by commit SHA, with the record's own `derivedAt` and lease, under the same 24-hour derivation-time bound as a mechanical rule. A statement or an approval never admits one. |
| mechanical path policy | never: no extractor derives path policies |
| served-API list | basis mechanical only, and `servedlists` as compiled into the gate re-derives exactly this record (canonical JSON): the cited source is the one specification, `api/openapi-spec/swagger.json` of `github.com/kubernetes/kubernetes`, at the commit the tag `v<line>.0` points at, its `sha256` is `contentDigest`, and `derivedAt` is within the 24-hour bound. A list naming an API the removal table marks as removed at or before its line is refused. Any other basis is never admitted, with or without an approval. |

**Cross-check of a reviewed line attestation.** A line attestation states that
the rules it lists are all the pack's rules for one line and fact family. The
pack checks prove the list matches the pack; they cannot prove that upstream
removed nothing else on that line. So the gate also runs the extractor that
attests the attestation's fact family for its component (one extractor per
project for `crd.custom_resource_versions`) over pinned upstream bytes, at its
own clock, and requires:

- for a line before the first line the extractor is built to derive (1.20 for
  `k8s.served-api-removal`; `crd.version-removal` declares none, so every
  line is cross-checked): nothing more (the approval alone decides);
- for any other line: the extractor derives and attests that line in this run,
  and for every rule it derives for the line the attestation lists a rule with
  the same operator and the identical condition (side, component, fact and
  value; for a set rule, the identical set condition) that is neither a
  one-way notice nor a lead;
- for a release-scoped family, every release the attestation names (version
  and commit) is one the extractor read for that line.

An attestation of a line the extractor does not derive (for example a line
that has no release yet, or whose release could not be resolved), one that
leaves out a removal upstream makes, or one that covers it only with a rule
reading the fact differently, is refused even with an approval. Without an
upstream source (`--source`) the cross-check fails.

Record changes count like rule changes: toward the loosening cap, the daily
limit and the kill switch, and switching records off counts toward the record
breaker (see below). A record change appears in the report with `section`
(`lineAttestations` or `pathPolicies`) and the record ID as `ruleId`.

The CNCF knowledge is published as one target per project, and each record
rides in the target of the project whose component it names (see
[Records in project targets](cncf-knowledge-per-project.md#records-in-project-targets)).
`targets/cncf` sizes those targets with their records. A pack holding
distribution records still cannot be split and fails `targets/cncf`.

A change that changes a record and trust material together fails the
`records-trust` check, whoever makes it: a record would otherwise be admitted
under trust material (for example an approval key) that no earlier gate run
accepted. Change the trust material in its own change first.

With `--source github` the gate reads upstream repositories directly from
GitHub: directory listings from the git trees API (walking tree objects from
the commit's root tree), file bytes from `raw.githubusercontent.com` by
commit SHA, and tags with `git ls-remote --tags` (an annotated tag resolves to
the commit it points at). Every file is checked against the git blob id its
commit records. It never reads the factory mirror. A `GITHUB_TOKEN` or
`GH_TOKEN` in the environment is used for API requests (rate limit only).

**Request budget.** A full re-derivation of the CRD wave costs about a thousand
REST requests, as much as the workflow token's hourly limit. A pull request
re-derives only the rules it changes. The scheduled run re-derives one shard a
day (`--shard day/7`), so every project is fully re-derived at least weekly. Git
trees are cached by id within a run (and between runs with `--cache-dir`);
git objects never change, so a cache hit replaces a conditional request. Every
run reports its REST requests (report `upstream`, metrics `restRequests`, the
step summary). If the budget runs out (`--rest-budget`, or GitHub refuses or
reports too few requests left) the run fails with a `rest-budget` check
"could not run", `couldNotRun` set, and exit status 3: a starved run is never a
pass, and nothing it did compute counts as one. It also raises a
`could-not-run` alarm, so the alarm channel hears about it (a red cron run alone
is easy to miss). The budget is one counter: the citation verifier's
api.github.com calls (changed rules only) draw on it too, and `rest-budget` is
evaluated after the citation check, so starvation during citations is
`couldNotRun` as well. The raw file host is not counted. Calls made by other
steps of the job (`evidence repin`, `gh api`) and by concurrent runs on the same
token are not counted; the 25-request reserve is for them.

**Weekly guarantee, and its limits.** "Every project is re-derived at least
weekly" holds only if every scheduled run happens and finishes. GitHub can drop
a scheduled run, and a manual dispatch cancels a running nightly one (they share
a concurrency group), so a missed shard can wait 7 days or more for its next
turn. A shard that cannot finish (its extractors need more than the budget)
starves every time its day comes round. Two tools make this visible and
recoverable: `--shard-state FILE` records, per shard, the last attempt, the last
passing run and the last result (`prufyx.io/knowledge-gate-shards/v1`), and with
it a shard attempted before but without a pass within its cycle plus a day
raises a `shard-stale` alarm (a shard never recorded is unknown, not stale);
`--shard least/n` re-derives the shard whose last pass is oldest (never passed
counts as oldest), so a missed night is caught up. The workflow does not persist
such a file yet (that needs a cache or the previous run's artifact, a decision
for the owner), so today the nightly run uses `day/7` and neither feature acts;
until then watch the `could-not-run` alarms.

## Pinned leases

A rule may carry `evidence.lease: "pinned"` (see [Pinned
leases](evidence-reattestation.md#pinned-leases)): it is never stale on time. The
gate holds that lease to a narrow contract.

| Change | Class | Admitted when |
| --- | --- | --- |
| `time` → `pinned` (kind `pin`) | loosening | the change appends one verified **human** reattestation statement with a row for this rule that says `lease: "pinned"`, the head rule meets the fixed-version predicate with `validUntil` exactly `reviewedAt` plus ten years, and the oldest supported client (`cli/knowledge/oldest-supported-client.txt`, in the base and in the head) is at least `cncfcheck.PinnedLeaseMinClientVersion`. An owner approval, a batch approval or any other proof never admits it. That version is set above every release on purpose, so today no pinned rule is admitted whatever the pin says. |
| a new rule that is pinned | loosening | never: a rule is not created pinned |
| `pinned` → `time` (kind `unpin`) | tightening | always, with an earlier `validUntil`; no proof |
| `pinned` → withdrawn | tightening | always, no proof |
| any other edit of a pinned rule | loosening | never: every field counts (remediation text, `appliesWhen`, sources, description, dates) |

A refusal carries the reason code `LEASE_PINNED_NOT_ELIGIBLE` and the precise
reasons after it. A pack with a pinned rule also gets the check `pinned/<pack>`,
which recomputes the predicate and the fixed window for every pinned rule of the
head, changed or not. The engine refuses a pinned rule that fails either, so such
a pack is not admitted (`admit/<pack>`).

Pinned rules are exempt from the ISO-week stagger cap and only from it: they have
no end date to spread. They count as loosening changes toward the per-change cap
and the daily limit like any other.

The client floor exists because a client that predates the field rejects a pack
that carries it as an integrity failure, not as "too new"; no pinned lease is
admitted while such a client is still supported. The door is closed on purpose
beyond that: `cncfcheck.PinnedLeaseMinClientVersion` is above every release, so
moving the pin to a later release does not open it. Opening it is a decision of
its own (who signs the statement, how a rule that runs ten years stays reviewed)
and a code change of that constant.

## Pack checks

Run on every pack of the head, whatever the change:

| Check | Fails when |
| --- | --- |
| `admit/<pack>` | the pack (with its landscape, priority list or project registry) is not admitted exactly as shipped knowledge is: registry, policy, identities, review windows, engine parse (string and size limits included) |
| `rulecheck/<pack>` | `rule validate` finds anything in any entry |
| `registry/<pack>` | the compiled fact registry exceeds its cap |
| `size/<pack>` | for a pack that is not split (the community pack): the published target exceeds its size cap, or is at or above 80 percent of it and the change loosens and grows the pack; at or above 80 percent an alarm is reported. For the split CNCF pack the check always passes and only reports the size of the single-target layout, which the publisher no longer releases (informational; `targets/cncf` is the verdict) |
| `targets/cncf` | the CNCF pack, split into the per-project targets and the index it is published as, has a target over the per-target cap or a total over the package bound (the limits of `knowledge-targets check-size`), or a target or the total is at or above its alarm and the change loosens and grows the pack. Alarms are reported |
| `stagger/<pack>` | a loosening change moves a lease into an ISO week that then holds more than 15% of the pack's rules (at least one) |
| `stagger/<pack>/records` | (a pack holding records) a loosening change of a rule or a record moves a lease into an ISO week that then holds more than 15% of the pack's rules and records together (at least one), as a reattestation statement's own check counts them |
| `rulecheck/<pack>/lineAttestations` | (a pack holding line attestations) an attestation does not list exactly the pack's rules for its line and fact family, or lists a rule that does not match every transition into the line; for example, a rule was added to an attested line without the attestation being updated |
| `attestation/<pack>` | the committed corpus attestation differs from a regeneration from the head's pack |
| `generated/…` | the committed support inventory differs from a regeneration from the head's files |
| `block-only/<pack>` | an active rule has an unknown basis, or the engine does not evaluate its basis safely: consensus must be block-only and a lead verdict-neutral |
| `reattestation/<pack>` | the statement chain changed and the appended statement does not verify |
| `tree` | the head holds a symbolic link or a special file under `cli/` |
| `file-modes` | a knowledge file the automation may change has, or changes, an executable bit |
| `trust-material` | the change touches trust material (see below) and is not a person's change matching the pinned digest |
| `records-trust` | the change changes a pack record (line attestation or path policy) and trust material together |
| `knowledge-records` | an approval file, worklist or review record changed without the rule change or statement it belongs to (see below) |
| `batch-approval` | (a change that adds a batch approval) the batch does not verify; see [Batch approvals](#batch-approvals) |
| `onboarding-batch` | (a change that adds an onboarding batch) the batch does not verify; see [Onboarding batches](#onboarding-batches) |
| `onboarding-records` | (a change that touches `cli/knowledge/onboarding/`) it adds a file that is not the batch admitted in this run, changes a batch file, or removes one before 14 days after it expired, or removes at all a bot's or one it cannot read |
| `limits` | the change holds more loosening changes than the cap (default 200) |
| `kill-switch` | the file `factory/PAUSE` exists in the base or the head and the change holds any loosening change |

Run on the changed items only:

| Check | Fails when |
| --- | --- |
| `citations` | an added or changed rule, path policy or line attestation (a new item, a renewal, a reactivation or a re-pin) cites a source whose revision is not a commit object (an annotated tag object is refused, with the peeled commit named); whose commit is neither the commit of a tag of the cited repository nor in the history of its default branch (GitHub also serves commits that exist only in a fork through the upstream URL, so a commit object that resolves is not proof of upstream provenance; the check lists the repository's tags, up to 1000, and asks the compare API, once per commit); whose whole-file sha256 at that commit differs from `contentDigest`; whose lines are not inside the file (`startLine` must be a real line, `endLine` may be the empty position after the final newline); or that has no source at all; or any of this cannot be established (no `--source`, a network or rate-limit failure, a run past `--citations-timeout`). `--source fixture:DIR` is the explicit offline mode: it verifies nothing, so when the change cites a source the check fails with "not verified (offline fixture)" and the change is not eligible for automatic merge (a change that cites nothing has nothing to verify); the workflows use `--source github`. A change that touches no rule or record, a withdrawal and an earlier validUntil are not checked. The same checks run over the whole pack nightly (`rule verify-citations`, workflow `citations-nightly`) |

The kill switch blocks every loosening change and lets tightening through. A
change that adds `factory/PAUSE` pauses itself; a change that deletes it is
still paused, because the base has it.

## Circuit breakers, daily limit, shadow mode

These checks only ever make the gate stricter: a tripped breaker or limit
fails the run, shadow mode makes a change ineligible for automatic merging, and
none of them can make a failing change pass.

**Withdrawal breaker.** Withdrawing a rule is tightening, so without a limit one
change could switch off a whole pack's checks. A change fails, with an alarm, when
it withdraws more than `--max-withdraw-percent` percent (default 5) of a pack's
active rules in the base, or more than `--max-withdraw-project` rules (default 20)
of one project. Exactly the limit passes. Only an `active` to `withdrawn` change
counts: expiring a lease or adding a rule that is already withdrawn does not. The
checks are `breaker/withdrawals/<pack>` and `breaker/withdrawals-project`.
For a pack holding records, `breaker/withdrawals/<pack>/records` also fails
when a change switches off (removes a line attestation, withdraws a path
policy) more records than the same percent of the pack's active rules and
active records together; those records count toward the project breaker
under the projects `line-attestations` and `path-policies`. The rule breaker
counts rules only, as before.
Raise the limits with the repository variables below for a deliberate large
withdrawal.

**Daily limit.** The loosening changes the automation merged in the last 24
hours, plus this change's, may not exceed `--max-daily-loosening` (default
50); this is in addition to the per-change cap. Because the daily total
includes the change itself, no single change can loosen more than 50 rules
unless the limit is raised. A deliberate large renewal wave needs the
repository variable below to be raised first, and lowered again afterwards. Counting needs the history of
`main`, so the caller counts and passes the number as `--daily-loosening-count`.
`gate daily-count` does the counting: for each commit of `main` from the last
day that the automation authored (or whose author GitHub does not know), it
classifies the commit against its first parent with the same code a pull
request is checked with and adds up the loosening changes; commits by other
people do not count. A change that loosens nothing is never held back by the
daily limit. The table rows removed by an undo this run admitted, and the
`registryDigest` change it makes
([Undoing an onboarding batch](#undoing-an-onboarding-batch)), do not count
against the limit for that change, so an admitted undo passes also when the day
is full; rows removed any other way, and the changes of a refused undo, count.
When the count is not supplied, the change is never eligible for
automatic merging; the workflow supplies it only when the GitHub API call and
the count both succeed, so any failure fails closed (the gate still checks the
change normally). A missing count is never read as zero.

**Shadow mode.** With `--shadow` (the workflow sets it from the repository
variable `KNOWLEDGE_GATE_SHADOW=true` or a pull request label `shadow`) the
report is computed exactly as usual, `mode` is `shadow`, and `autoMerge.eligible`
is always false. Labelling or unlabelling a pull request runs the gate again,
and the run counts as triggered by the person who changed the label.

## Metrics and alarm files

`gate verify` can write two files per run; the workflow uploads both with the
report.

`--metrics FILE` writes `gate-metrics.json` (`prufyx.io/knowledge-gate-metrics/v1`):
`mode`, `result`, `paused`, `totals`, `classes` (changes per class and kind; a
change with two kinds counts under each), `projects` (tightening and loosening
changes per project; at most 500 projects, the rest under `(other)`), `renewals`,
`withdrawals`, `rederivations` (changed rules admitted by re-derivation),
`rederivedUnchanged` (rules and line attestations a `--rederive-all` run re-derived), `shard`, `restRequests` (api.github.com requests; -1 when not counted), `couldNotRun`, `failures`
(failed changes, failed checks and their names), `limits`, `breakers` (every
breaker with what it observed and whether it tripped), `alarms`,
`autoMergeEligible` and `durationMs`. Keys are sorted at every depth and the
file is a function of the report, so identical runs give identical bytes except
`durationMs`. It holds only statistics about knowledge changes; every string
is at most 256 bytes.

`--alarms FILE` writes `gate-alarms.json` (`prufyx.io/knowledge-gate-alarms/v1`):
a list of `{kind, detail}` records, one per alarm. Kinds: `loosening-cap`,
`daily-limit`, `withdrawal-breaker-pack`, `withdrawal-breaker-project`, `size`,
`could-not-run`, `shard-stale`, `batch-approval` (every change that adds a batch
approval, admitted or not).
Details are made safe to print and cut to 256 bytes. `--alarms-markdown FILE`
writes the same list as Markdown.

If the repository variable `OPS_ISSUES_REPO` (owner/name of a separate, private
repository) and the secret `OPS_ISSUES_TOKEN` (a token that can write issues in
that repository only, stored as a secret of the `knowledge-alarms`
environment) exist, the `Gate alarms` job opens an issue titled
`Knowledge gate alarms: pull request N` (or `scheduled run`), or comments on the
open one. It runs only when the gate raised alarms, for pull requests only for
the automation's own, holds no repository permission and runs no code of the
change. Without the variable and secret it does nothing; the gate does not
need either.

## Automatic merge eligibility

The gate reports, and never acts on, whether a change would be eligible for
automatic merging, and for which head commit (`headSha` in the report, the
job output `head-sha`). It is eligible only when:

- every check passes and the change contains at least one knowledge change;
- the change adds no batch approval (a batch is merged by the owner);
- the pull request's author (`--author`) and the account whose action
  triggered the run (`--sender`) are the automation account (`--bot-login`);
- every commit between the base and the head is authored and committed by the
  automation account and carries a signature GitHub verified (`--commits`,
  GitHub's compare API for `base...head`), the list is complete and ends at
  `--head-sha`;
- the daily count was supplied (`--daily-loosening-count`) and shadow mode is
  off;
- it touches only these files:
  - `cli/internal/cncfcheck/data/rules.json`, `cli/internal/cncfcheck/data/corpus-attestation.json`
  - `cli/internal/projectcheck/data/rules.json`, `cli/internal/projectcheck/data/corpus-attestation.json`
  - `cli/docs/generated/community-support-inventory.json`, `cli/docs/generated/community-support-inventory.md`
  - anything under `cli/knowledge/approvals/`
  - anything under `cli/knowledge/reattestation/<pack>/chain/`, `…/worklists/` and `…/review-records/`
- it holds no change of a pack's schema level (proof `schema-level`, below): the
  first attested update of a pack is merged by the owner, never automatically;
- it adds no fact definition (an admitted `registryDigest` change, see [Adding
  fact definitions](#adding-fact-definitions)).

Trust material is never on that list. A consumer that merges automatically
must merge exactly the commit in `head-sha` (for example with the expected
head commit of the merge request), and only when the gate job succeeded, not
on the eligibility output alone.

## Trust material

Trust material is everything under `cli/knowledge/trust/`, the reattestation
trust root `cli/knowledge/reattestation/trust-root.json`, and any file named
`trust-root*` or `*approval-keys*` anywhere. The gate reads it from the base
only. A change that touches it fails the `trust-material` check unless all of
these hold: the author is not the automation account, and the run
was not triggered by it, and the changed file is the trust root or the
approval key file and matches the digest pinned in a repository variable
(`REATTEST_TRUST_ROOT_DIGEST`, `WEB_APPROVAL_KEYS_DIGEST`: `sha256:` and the
hex sha256 of the file without its final newline). Update the variable first,
then merge the file. Other files under `cli/knowledge/trust/` cannot pass the
gate. `CODEOWNERS` requires the owner's review for these paths.

## Owner baseline choices

`cli/knowledge/repin-baselines.json` (see [evidence-repin.md](evidence-repin.md))
holds the owner's choice of the tag a repository's citations are compared with
when its latest release is ambiguous. It is not a rule pack and not trust
material, but a change to it is not routine either, so the gate admits it only
with an owner approval per entry and the check `repin-baselines`:

- An entry that is new or differs from the base needs an owner approval for
  exactly that entry: `cli/knowledge/approvals/repin-baselines/<owner>--<repo>.json`
  (names lower-cased; an owner login has no `--`, so the first `--` splits it),
  approval v2 with `subject: "repinBaseline"`, `pack: "repin-baselines"`,
  `ruleId: "<owner>--<repo>"` and `scope: "<owner>/<repo>"`. Its
  `candidateDigest` is the digest of the proposed entry's canonical JSON, its
  `baseDigest` that of the base entry (`absent` for a new one). The entry's
  `approval` must equal the approval's `candidateId`, the entry may not be
  decided after the approval, and a changed entry must be decided strictly after
  the entry it replaces.
- The approval is single-use and forward-only like a record approval: an approval
  already in the base admits nothing, a base approval for the same repository
  decided at the same time or later refuses it, and a live approval may not be
  deleted or replaced by a not strictly later one (`knowledge-records`).
- Removing an entry needs no approval (the repository returns to pending). The
  automation account may not change the file. A change to it is never eligible
  for automatic merging (the file is outside the automatic-merge paths) and is
  owned by the owner in CODEOWNERS.
- The file is read as the gate reads every owner input: the base for what is
  trusted. The independent re-run of `evidence repin` and the statement checks
  (V9, V12) use the **base** file, so a statement can rely on an entry only after
  the change that adds the entry has merged.
- It does not count in the loosening totals or limits: it supplies a baseline, it
  changes no rule.

Sign it with `prufyx-maintainer approval sign --subject repinBaseline`, see
[Signing and checking approvals](#signing-and-checking-approvals).

## Records that belong to a change

- `cli/knowledge/approvals/<pack>/<rule id>.json` may be added or changed only
  together with a change to that rule that the approval admitted; it may be
  removed only together with an admitted change to that rule. The same holds
  for `cli/knowledge/approvals/<pack>/<record id>.json` and a line attestation
  or a new path policy.
- `cli/knowledge/reattestation/<pack>/worklists/<stem>.worklist.json` may only
  be added, and only for the statement `<stem>` the same change appends and the
  gate verifies.
- `cli/knowledge/reattestation/<pack>/review-records/<rule id>.json` may be
  added or changed (never removed) only for rules that statement renews. A
  review record named for a line attestation or path policy record ID is
  refused: no tool produces or verifies one yet.
- `cli/knowledge/approvals/repin-baselines/<owner>--<repo>.json` may be added or
  changed only together with the baseline entry it admitted, and removed only
  when it can no longer verify.
- `cli/knowledge/approvals/batches/<batch id>.json` may be added only as the
  batch approval the same run admits. A batch file in the base is never
  changed, and removed only 14 days and five minutes after its `notAfter`: a
  batch is also the evidence that refuses an older per-entry approval (which
  stays usable for 14 days from its own `decidedAt`, never later than the
  batch's) and an older batch, so it is kept until no such approval can verify.
  The directory is read with a bound of 4096 files; the signer refuses to add
  a batch to one with fewer than 256 files of room left, and the owner prunes
  expired batches (after that retention) before it fills.
- Any other file under these directories fails the `knowledge-records` check.

## File layout

| Path | Read from | Holds |
| --- | --- | --- |
| `factory/PAUSE` | base and head | kill switch (any content) |
| `cli/knowledge/reattestation/<pack>/chain/` | base and head | the pack's signed statement chain: `<stem>.statement.json` and `<stem>.statement.sig.json` pairs |
| `cli/knowledge/reattestation/<pack>/worklists/<stem>.worklist.json` | head | the worklist the statement `<stem>` was prepared from |
| `cli/knowledge/reattestation/<pack>/review-records/<rule id>.json` | head | individual review records, when a human statement uses them |
| `cli/knowledge/reattestation/trust-root.json` | base only | the reattestation trust root; its digest is passed separately (`--trust-root-digest`) |
| `cli/knowledge/approvals/<pack>/<rule id>.json` | head | owner approvals (`<record id>.json` for a line attestation or a new path policy) |
| `cli/knowledge/approvals/batches/<batch id>.json` | base and head | owner batch approvals (see [Batch approvals](#batch-approvals)) |
| `cli/knowledge/trust/web-approval-keys.json` | base only | the pinned owner-approval keys; their digest is passed separately (`--approval-keys-digest`) |
| `cli/knowledge/onboarding/<batch id>.json` | base and head | owner onboarding batches (see [Onboarding batches](#onboarding-batches)) |

`<pack>` is `cncf` or `community`. A reattestation worklist names each pack by
its repository path (`cli/internal/cncfcheck/data/rules.json`,
`cli/internal/projectcheck/data/rules.json`); run `evidence repin` from the
repository root with those `--rules` paths.

## Owner approvals

An owner approval admits one exact entry of basis `reviewed` in place of one
exact base state. The approval is a signature on the exact content; it does not
record that anything was read. The committed file is:

```json
{
  "schema": "prufyx.io/knowledge-approval/v2",
  "record": {
    "baseDigest": "absent",
    "candidateDigest": "sha256:…",
    "candidateId": "…",
    "decidedAt": "2026-10-03T12:00:00Z",
    "decision": "approve",
    "identity": "owner-login",
    "pack": "cncf",
    "ruleId": "…"
  },
  "keyId": "sha256:…",
  "signature": "…"
}
```

- `decision` and `identity`: `approve` and the owner account. The approval is
  the owner's signature on the exact content of the entry.
- `candidateDigest` is `sha256:` and the hex sha256 of the proposed entry's
  canonical JSON: the entry object (`project`, `description`,
  `requiredFacts`, `rule`) as the engine reads it, with object keys sorted,
  two-space indentation, no HTML escaping and one final newline.
- `baseDigest` is the same digest of the entry with that rule id in the base,
  or `absent` when the base has no such rule. An approval therefore cannot be
  replayed after the rule changed, for example to re-activate it after it was
  withdrawn.
- `signature` is the standard base64 Ed25519 signature over the bytes
  `prufyx.io/knowledge-approval/v2`, one NUL byte, then the record as compact
  JSON with its keys in the order shown. Every record field is plain ASCII
  from a restricted alphabet, so any JSON encoder produces the same bytes.
- `keyId` is `sha256:` and the hex sha256 of the raw 32-byte public key.

Version 1 approvals (without `baseDigest`) are refused.

An approval for a line attestation has the same form, with two more members
at the end of `record`, in this order:

```json
    "ruleId": "line-attestation.…",
    "scope": "pkg:github/kubernetes/kubernetes kubernetes.removed_served_gvk 1.33",
    "subject": "lineAttestation"
```

`ruleId` is the attestation's record ID and `scope` is its component, fact
family and line separated by single spaces. `candidateDigest` and
`baseDigest` are taken over the attestation record (its object in the
`lineAttestations` section, in the same canonical JSON), and `baseDigest` is
`absent` when the base has no attestation for that scope. A rule approval
has neither member, so a rule approval never verifies for an attestation, and
the reverse.

An approval for a reviewed path policy (new, or renewed by the owner) names `"subject": "pathPolicy"`:

```json
    "ruleId": "path-policy.…",
    "scope": "pkg:github/kubernetes/kubernetes",
    "subject": "pathPolicy"
```

`ruleId` is the record ID (derived from the component) and `scope` is the
record's component, a package URL. `candidateDigest` is taken over the policy
record (its object in the `pathPolicies` section, in canonical JSON). For a new
record `baseDigest` is `absent`; for a renewal it is the digest of the base
record, so the approval of one never serves as the other. It is refused together
with a batch approval in the same change. Once a component has a record, its
policy changes only by renewal or withdrawal; no approval corrects it: the
owner approval of a renewal admits later `reviewedAt` and `validUntil` and
nothing else. The same single-use and forward-only rules apply as for line
attestations, and the owner's key and the record cannot change in one change
(`records-trust`).

An attestation can be removed (tightening) and added again later, so the base
state alone does not stop an approval from being used twice. A record
approval therefore admits only the change that adds it:

- the gate decodes every approval file in the base's approval directories
  (every pack) and refuses a record approval when any of them holds the same
  signed record or the same signature, whatever its encoding or file name;
- decisions about one record only move forward: a record approval is refused
  when the base holds a record approval for the same record ID, at any path
  and in any pack, decided at the same time or later, so an approval the
  owner superseded cannot be put back;
- a record approval in the base that could still verify (decided less than
  14 days before the gate's clock, or at a time that cannot be read) may not
  be deleted, and may be overwritten only by a record approval decided
  strictly later (the `knowledge-records` check).

If any entry of the base's approval directories cannot be read (for example
a file over the size bound, a subdirectory or a link), every record approval
is refused until the entry is fixed: the gate fails closed rather than
admit an approval it could not compare. A file that is not a valid approval
is skipped, because it can never verify. Rule approvals are not affected by
these checks.

The gate accepts an approval only if the base's `web-approval-keys.json`
matches `--approval-keys-digest`, the key is pinned in it
(`"role": "web-approval"`) and not past its
`notAfter`, the signature verifies, the decision is `approve`, the identity is
one of the pinned `owners`, the pack and rule id match, the decision time is
not in the future (five minutes of clock skew allowed) and at most 14 days
old, the candidate digest matches the proposed entry and the base digest
matches the base. Changing anything in the entry after approval invalidates
it. Approvals never admit a mechanical rule or a mechanical line attestation.

```json
{
  "schema": "prufyx.io/web-approval-keys/v1",
  "role": "web-approval",
  "owners": ["owner-login"],
  "keys": [{"keyId": "sha256:…", "publicKey": "<64 hex>", "notAfter": "2027-10-01T00:00:00Z"}]
}
```

No approval key is pinned in this repository yet, so no approval is accepted.
`candidateId` is not checked for reuse; within its 14 days an approval is
bounded by the base digest instead.

### Signing and checking approvals

For an owner baseline entry (see [Owner baseline choices](#owner-baseline-choices)),
`--subject repinBaseline` replaces the pack flags:

```sh
prufyx-maintainer approval sign --subject repinBaseline \
  --repository owner/repo --head-baselines cli/knowledge/repin-baselines.json \
  --base-baselines "$T/base-baselines.json" \
  --keys "$T/base-keys.json" --keys-digest "$(gh variable get WEB_APPROVAL_KEYS_DIGEST)" \
  --identity airstand --candidate-id pr-15 --key-stdin \
  --output cli/knowledge/approvals/repin-baselines/owner--repo.json
```

`--base-baselines` is omitted when the base has no file. `--repository` must be
spelled as the entry spells it, and `--candidate-id` must equal the entry's
`approval`. `approval verify` takes the same subject flags plus `--base-root DIR` (the base
checkout; see below).

`prufyx-maintainer approval` signs and checks approval files offline. It reads
both packs exactly as the gate does, signs the bytes the gate checks, and runs
the gate's own approval check on the result before it writes anything, so a
file it writes is accepted for that base and head until it is 14 days old (or
the key's `notAfter`, if earlier).

The web-approval key is an Ed25519 private key in PKCS #8 PEM form. Keep it
outside any checkout, for example in a password manager. Creating one needs
OpenSSL 3.x (`openssl version` prints `OpenSSL 3.…`). On macOS,
`/usr/bin/openssl` is LibreSSL, which cannot generate Ed25519 keys
("Algorithm ed25519 not found"); use OpenSSL 3 from Homebrew
(`brew install openssl@3`, then `"$(brew --prefix openssl@3)/bin/openssl"` in
place of `openssl` below), or any Linux system with OpenSSL 3. To create one:

```sh
umask 077
openssl version   # must print OpenSSL 3.x
openssl genpkey -algorithm ed25519 -out "$HOME/web-approval-key.pem"
prufyx-maintainer approval public-key --key "$HOME/web-approval-key.pem"
# {"keyId":"sha256:…","publicKey":"…"}
```

Add the printed `keyId` and `publicKey`, with a `notAfter`, to
`cli/knowledge/trust/web-approval-keys.json` (format above), then print the
digest to pin in `WEB_APPROVAL_KEYS_DIGEST`:

```sh
prufyx-maintainer approval keys-digest --keys cli/knowledge/trust/web-approval-keys.json
```

To approve one rule of a change, give the pack file as it is on the base
branch and as the change proposes it:

```sh
git show origin/main:cli/internal/cncfcheck/data/rules.json > /path/to/base-rules.json
git show origin/main:cli/knowledge/trust/web-approval-keys.json > /path/to/base-keys.json
prufyx-maintainer approval sign \
  --pack cncf --rule RULE_ID \
  --base-pack /path/to/base-rules.json \
  --head-pack cli/internal/cncfcheck/data/rules.json \
  --keys /path/to/base-keys.json --keys-digest sha256:… \
  --identity OWNER_LOGIN --candidate-id pr-123 \
  --key "$HOME/web-approval-key.pem" \
  --output cli/knowledge/approvals/cncf/RULE_ID.json
```

| Option | Meaning |
| --- | --- |
| `--pack` | `cncf` or `community` |
| `--rule` | the rule id; the proposed pack must hold it exactly once with evidence basis `reviewed`, and the change to it must be one the gate classifies as loosening (a change that only withdraws the rule or moves its `validUntil` earlier needs no approval and is refused) |
| `--base-pack`, `--head-pack` | the pack file on the base branch and as proposed; a rule the base does not hold gets `baseDigest` `absent` |
| `--keys`, `--keys-digest` | the base branch's `web-approval-keys.json` and the digest pinned for it; the file must match the digest |
| `--identity` | the owner's login; it must be one of the key file's `owners` |
| `--candidate-id` | a reference for the change, such as its pull request (letters, digits, `.`, `_`, `:`, `-`) |
| `--key FILE` | the private key file: a regular file owned by you with no group or other permission (mode `0600` or `0400`), not a symbolic link, with no symbolic link in its path and only one hard link |
| `--key-stdin` | read the private key from standard input instead; standard input must be a pipe (a terminal, another device or a redirected file is refused; give a file with `--key`) |
| `--output` | the approval file to create; its path must end in `<pack>/<rule id>.json` (the gate reads `cli/knowledge/approvals/<pack>/<rule id>.json`); an existing file or link there is never replaced, no directory in the path may be a symbolic link, missing directories are created, and the file gets mode `0644` |
| `--subject` | what the approval is for: `rule` (the default), `lineAttestation`, `pathPolicy`, `repinBaseline`, `registryDigest` or `servedAPIs` |
| `--record` | with `--subject pathPolicy`, in place of `--rule`: the path policy's record ID; the proposed pack must hold it as a reviewed policy, and the base pack must hold no record with that ID or one that the proposed record renews (only `reviewedAt` and `validUntil` later). With `--subject lineAttestation`, in place of `--rule`: the line attestation's record ID; the proposed pack must hold it with evidence basis `reviewed`, it must differ from the base record, the base record must not be mechanical, and the change must loosen (a change that only shortens `validUntil` is refused) |

### Signing many rule approvals at once

When one change adds or loosens several rules, `approval sign --rules-file`
signs them in one run, for the `community` or the `cncf` pack. The rules file
holds one rule id per line (blank lines ignored; at most 64; no duplicates).
Every rule is read and checked with the same code as a single `--rule`
signing, so a rule that is not reviewed, is unchanged, is tightening or is
missing from the head refuses the whole run.

First print the list and its digest. This reads no key and writes nothing
(`--key`, `--key-stdin`, `--keys` and `--output-dir` are refused with
`--dry-run`), so anyone can do it and the expected list can be recorded for
the owner. `--key-id` is the owner's key id, which `approval public-key` prints:

```sh
prufyx-maintainer approval sign --dry-run --pack community \
  --rules-file RULES_FILE --base-pack /path/to/base-community.json \
  --head-pack cli/internal/projectcheck/data/rules.json \
  --identity OWNER_LOGIN --candidate-id pr-123 --key-id sha256:…
```

It prints the identity, candidate id and key id, one line per rule (pack/id,
first 12 hex digits of the base and candidate digests), `list digest:
sha256:…` and the exact terminal confirmation. The digest covers the identity,
candidate id, key id and the sorted list of pack, id, base digest and candidate
digest in full, so a change to any of them is a different digest. The owner
signs with the same arguments and confirms that list once, either by typing
`sign N DIGEST` on the terminal (N the count, DIGEST the 64 hex digits of the
list digest, without `sha256:`) or with both flags, which refuse a changed set:

```sh
prufyx-maintainer approval sign --pack community --rules-file RULES_FILE \
  --base-pack /path/to/base-community.json \
  --head-pack cli/internal/projectcheck/data/rules.json \
  --keys /path/to/base-keys.json --keys-digest sha256:… \
  --identity OWNER_LOGIN --candidate-id pr-123 --key-id sha256:… \
  --key "$HOME/web-approval-key.pem" \
  --output-dir cli/knowledge/approvals/community \
  --expect-count N --expect-list-digest sha256:…
```

`--key-id` must be pinned (owner tier) in the key file, and the key that is read
must have that id, or the run stops before anything is signed. The key is read
once, after the list is confirmed. All records are signed and verified in
memory (the same `decidedAt`, so the same 14 day window), staged in a
`.approval-stage-*` directory beside `--output-dir`, and then moved in; if any
step fails nothing remains. The parent of `--output-dir` (`cli/knowledge/approvals`)
must exist; it is opened without following a symbolic link, and every later step
is relative to it. An existing approval file for any listed rule refuses the
run, and a link never replaces a file. When a link fails part way, the links
already made are removed, each only if it is still the file this run linked;
a process that swaps a file in the instant between that check and the removal
cannot be excluded. A staging directory left by a killed run (same owner, older
than an hour) is removed by the next run. The file written for a rule is byte
for byte the one `--rule` writes.

A line attestation approval names `"subject": "lineAttestation"` and the
record's `scope`, and its digests are those of the base and proposed record.
Mechanical attestations cannot be approved, and an existing path policy only for a renewal. The gate uses a
record approval once and only forward: it refuses an approval file already in
the base, and one decided at or before an approval the base holds for the same
record, so write a new one for each change (`decidedAt` is the current time).
The signer reads no base approvals, so it cannot warn about either rule;
`approval verify --base-root DIR` applies both before it prints `approval OK`.

```sh
prufyx-maintainer approval sign --subject lineAttestation --pack cncf \
  --record <record id> --base-pack "$T/base-cncf.json" --head-pack cli/internal/cncfcheck/data/rules.json \
  --keys "$T/base-keys.json" --keys-digest "$(gh variable get WEB_APPROVAL_KEYS_DIGEST)" \
  --identity airstand --candidate-id pr-15 --key-stdin \
  --output cli/knowledge/approvals/cncf/<record id>.json
```

A new path policy, or the owner renewal of an existing one, is signed the same
way with `--subject pathPolicy --record <record id>` (the output is
`cli/knowledge/approvals/cncf/<record id>.json`; an older approval file there
is removed first, the new decision replaces it).

`decidedAt` is the current time. The key may end with line breaks and nothing
else; any other text before or after the PEM block is refused. The command
never prints key material, and its messages never include the key file's
content. To read the key from a password manager without writing it to disk,
pipe it in, for example `op read "op://…/web-approval-key" | prufyx-maintainer
approval sign … --key-stdin`.

`approval verify` runs the gate's approval check for one file:

```sh
prufyx-maintainer approval verify \
  --approval cli/knowledge/approvals/cncf/RULE_ID.json \
  --pack cncf --rule RULE_ID \
  --base-pack /path/to/base-rules.json \
  --head-pack cli/internal/cncfcheck/data/rules.json \
  --keys /path/to/base-keys.json --keys-digest sha256:…
```

For a line attestation, a path policy or a repin baseline, `approval verify` also needs
`--base-root DIR`, the base checkout. It then applies the gate's checks of the
base's approvals before it prints `approval OK`: an approval the base already
holds, and an approval for the same record that the base superseded with a
decision made at the same time or later, are refused. `--base-root` must be a
base checkout: it has to hold the layout's pack file(s), and the file it holds
must equal `--base-pack` (or `--base-baselines`, when given; a base checkout that
holds a baseline file needs `--base-baselines` too); an empty or other directory
is an error, never `approval OK`. `--base-root` is refused
for a rule approval. The baseline flags (`--repository`, `--base-baselines`,
`--head-baselines`) belong to `--subject repinBaseline` and are refused for the
other subjects.

`--now RFC3339` (UTC, `Z`) checks at another time. `--help` on `approval` or
any of its commands prints the usage and exits `0`. Exit codes for `approval`:
`0` signed, or the approval is accepted; `1` (`verify` only) the approval is
refused, with the reason; `2` rejected input or a refused signing. Nothing
uses the network.

### Adding fact definitions

The fact registry is Go code (`packagedDefinitions` in
`cli/internal/cncfcheck/registry.go`), and the CNCF pack's `registryDigest`
member is the digest of the registry compiled into Prufyx: Prufyx refuses a pack
whose `registryDigest` is not the digest of its own registry. Adding a fact
definition therefore moves the member. The gate admits that member change (proof
`approval`) only when all of these hold, and refuses it otherwise with the reason:

- the base's `registryDigest` is the digest of the registry compiled into the
  gate (the base's);
- the gate reads the literal definitions of `packagedDefinitions` from the base
  and the head source without running any code of the change (only the literal
  form, string literals and the three fact types are read; any other form is
  refused); the base's literal definitions must be exactly those of the compiled
  registry;
- the head's definition list (the compiled registry with the base's literal
  definitions replaced by the head's) is a valid registry, keeps every base
  definition unchanged (none removed or renamed, retyped, moved to another
  component or given other enum tokens) and adds at least one;
- the head's `registryDigest` is the digest of that list; a definition added
  anywhere else than in the literal list is therefore refused;
- no other top-level member of any pack changes (`schema` and `revision`
  included), and the change touches no trust material, no registry file and no
  reattestation chain;
- the change adds an owner approval at
  `cli/knowledge/approvals/cncf/member.registryDigest.json` that verifies under
  the base's pinned owner keys (no key pinned: refused): `subject`
  `registryDigest`, `ruleId` `member.registryDigest`, `scope` `registryDigest`,
  `baseDigest` the base `registryDigest`, and `candidateDigest` the digest of the
  canonical statement

  ```json
  {"added": [{"component": "…", "enumTokens": null, "id": "…", "type": "bool"}],
   "baseRegistryDigest": "sha256:…", "headRegistryDigest": "sha256:…",
   "schema": "prufyx.io/fact-registry-addition/v1"}
  ```

  (keys sorted, two-space indent, one final newline; `added` sorted by `id`,
  enum tokens sorted). The approval is single-use and forward-only like a record
  approval, at most 14 days old, and counts as one loosening change.

With the change admitted, the gate admits the pack and regenerates its corpus
attestation under the head's definition list. A new definition is inert until a
rule reads it, and that rule is admitted by its own proof. Such a change is never
eligible for automatic merging.

Sign and check the approval from a build of the base (its compiled registry is
the base list) with both checkouts:

```sh
prufyx-maintainer approval sign --subject registryDigest --pack cncf \
  --base-root "$BASE" --head-root "$HEAD" \
  --keys "$BASE/cli/knowledge/trust/web-approval-keys.json" \
  --keys-digest "$(gh variable get WEB_APPROVAL_KEYS_DIGEST)" \
  --identity owner-login --candidate-id pr-123 --key-stdin \
  --output "$HEAD/cli/knowledge/approvals/cncf/member.registryDigest.json"
prufyx-maintainer approval verify --subject registryDigest --pack cncf \
  --base-root "$BASE" --head-root "$HEAD" --keys … --keys-digest … \
  --approval "$HEAD/cli/knowledge/approvals/cncf/member.registryDigest.json"
```

`--base-root` and `--head-root` belong to `--subject registryDigest` (and
`--base-root` to `verify` of the record subjects); the rule, record and baseline
flags are refused with it.

## Served-API lists

A served-API list (`servedAPIs` pack member) is a record keyed by
`served-list.` and 24 hex digits. Each list is re-derived from the pinned
OpenAPI specification by the `k8s.served-api-list` deriver compiled into the
gate (its code digest covers `internal/servedlists` and `internal/servedapis`);
the tag-to-commit check binds a list to its line. `rederive-all` re-derives
unchanged lists too. A list is derived with a lease of 89 days.

The first change that adds the member (the base has none) also needs an owner
approval of subject `servedAPIs`, `ruleId` `member.servedAPIs`, `scope`
`servedAPIs` and no base digest, at
`cli/knowledge/approvals/<pack>/member.servedAPIs.json`. It verifies under the
base's pinned owner keys and binds the statement
`prufyx.io/served-api-lists-introduction/v1`: the deriver identity, every list's
component, line, record ID and digest of its canonical bytes, and the digests of
the base and head pack files. Once the member is in the base, lists are added,
renewed and removed with no approval. Sign with
`approval sign --subject servedAPIs --pack cncf --base-root DIR --head-root DIR`
(the other options as for `registryDigest`).

### Building the lists: `served-lists build`

```sh
prufyx-maintainer served-lists build --pack cli/internal/cncfcheck/data/rules.json \
  --lines 1.19-1.37 --now 2026-10-23T10:00:00Z
```

The maintainer command derives the list of every requested line with the same
`servedlists` code the gate runs, reads the specification from GitHub at the
commit the line's `v<line>.0` tag points at (`--source github`, the default;
`--source fixture:DIR` reads an offline tree in the layout of
`extract.FixtureReader`), and writes the pack's `servedAPIs` member with the
rewrite the other pack tools use. It sets the schema to the lowest level the
engine loader admits (`v1alpha10` for a pack without a higher-level feature)
and changes no other byte of the pack. A pack that is not already in canonical
form is refused, so is a request outside the lines the pack's Kubernetes rules
and attestations cover (a range must lie inside them; one uncovered line is
built only as the single item of `--lines`, for example `--lines 1.38`). A list of a line not
requested is kept; a list of a requested line is replaced. The run is
sequential, stops at the first error and writes nothing unless every line was
derived. The same inputs and `--now` give the same bytes. `GITHUB_TOKEN` (or
`GH_TOKEN`) raises the API rate limit; a run is capped at 400 API requests.

`--now` is each list's `derivedAt`, and the gate admits a derivation only within
24 hours of its own clock. For the first introduction: generate the lists, sign
the introduction approval (`approval sign --subject servedAPIs`, which names
every list's digest), and push within 24 hours; derive again, and sign again,
when the window has passed. All lists of one run have the same `validUntil`
(`--now` plus 89 days) and so fall in one ISO week; the record stagger cap
(15 percent of the pack's rules and records per ISO week) must have room for
them in that week.

## Provider facts

A distribution record (`distributions` pack member, one record per
distribution, id `distribution/<id>`) is classified record by record. Only its
provider fields (`lifecycle`, `channels`, `deprecations` and the record's
`evidence`) can change through the gate, and only mechanically. A record is
admitted when all of these hold; anything else is refused, with no approval
that admits it:

1. the base and head records are canonically identical outside the provider
   fields (the distribution, its control plane and its OpenShift mapping never
   change through the gate), and the base record is mechanical too;
2. the head record is mechanical, active, has at least one provider field,
   names an extractor, and equals byte for byte (canonical JSON) what the
   deriver compiled into the gate derives from the excerpts it cites, with the
   record's own `derivedAt` and `validUntil`; `derivedAt` lies in the window
   of every mechanical record (24 hours before to 5 minutes after the gate's
   clock) and the extractor id, version and code digest equal the gate's;
3. the cited excerpts pass the excerpt store check
   (`providerexcerpt.CheckSourcesAt`): each is a file of this repository that
   was committed on the base before this change, hashes to its manifest digest
   (the base's `cli/knowledge/provider-excerpts/manifest.json`), was fetched no
   later than the commit that cites it, and the cited span lies in its body;
4. the oldest-supported-client pin of the base and of the head
   (`cli/knowledge/oldest-supported-client.txt`) names a version at or above the
   first release that reads provider facts (a build-time constant, currently
   `v0.1.0-beta.1`), so no provider fact is admitted while an older client is
   still supported;
5. the deriver reads only the files the record cites: the gate hands it a
   reader that serves exactly the cited (revision, path) pairs and records
   every read. Any other read (another path, a path with `..` or `.`, another
   revision) refuses the record, even if the deriver ignores the error;
6. the pack's applicability statements equal the base's. The first
   introduction of a distributions section carries records only; a statement
   added, removed or changed beside a record change refuses that record
   change.

A removed record, a record for a distribution the base's section lacks, a
reviewed record, a record of an unknown deriver and a missing excerpt store
are refused. The applicability statements of the section are never a record
change: a change to them is a pack-member change, refused, also when it comes
beside a record change.

No deriver is compiled into the gate yet, so the gate admits no provider fact
until one is added by a reviewed code change. The excerpt store is built by
the caller (`GitExcerptStore`); a gate run without one refuses every provider
record.

The first change that adds the member (the base has none) also needs an owner
approval of subject `distributions`, `ruleId` `member.distributions`, `scope`
`distributions` and no base digest, at
`cli/knowledge/approvals/<pack>/member.distributions.json`. It verifies under
the base's pinned owner keys and binds the statement
`prufyx.io/distribution-records-introduction/v1`: every record's distribution,
record ID and digest of its canonical bytes, and the digests of the base and
head pack files. The introduction carries no applicability statement. The
pack's `schema` bump rides the existing [schema path](#tightening-and-loosening)
and is admitted only to the lowest level the content requires, when every
record change is admitted. Sign with
`approval sign --subject distributions --pack cncf --base-root DIR --head-root DIR`
(the other options as for `servedAPIs`).

A package that carries provider facts must name `minClientVersion` at or above
that release, so an older client reports it as too new (exit 15). No target
carries distribution records yet: the publisher refuses any pack whose
`distributions` section is not empty (see
[knowledge-publisher.md](knowledge-publisher.md)).

## Batch approvals

A batch approval admits up to 50 reviewed entries of one change (rules and
line attestations) with one owner signature, in place of one approval file
per entry. It is decided all or nothing: if any check below fails, no entry
of the change is admitted by it. "Reviewed" then means: the owner signed the
exact entry, here together with at most 49 others, after reading a sample of
them in full; the automated checks are the same as for a per-entry approval.

The file is `cli/knowledge/approvals/batches/<batch id>.json` (one directory
for every pack; the pack approval directories may not hold a subdirectory):

```json
{
  "schema": "prufyx.io/knowledge-approval-batch/v1",
  "record": {
    "batchId": "b-20261207-1",
    "candidateId": "pr-123",
    "changeSetDigest": "sha256:…",
    "citationsDigest": "sha256:…",
    "decidedAt": "2026-12-07T10:00:00Z",
    "decision": "approve",
    "entries": [
      {"baseDigest": "sha256:…", "candidateDigest": "sha256:…", "id": "<rule id>", "pack": "cncf", "subject": "rule"},
      {"baseDigest": "absent", "candidateDigest": "sha256:…", "id": "line-attestation.…", "pack": "cncf",
       "scope": "pkg:github/kubernetes/kubernetes kubernetes.removed_served_gvk 1.33", "subject": "lineAttestation"}
    ],
    "identity": "owner-login",
    "nonce": "<32 hex digits>",
    "notAfter": "2026-12-10T10:00:00Z",
    "packs": [{"base": "sha256:…", "head": "sha256:…", "pack": "cncf"}, {"base": "sha256:…", "head": "sha256:…", "pack": "community"}],
    "sample": [3, 17, 41],
    "summaryDigest": "sha256:…"
  },
  "keyId": "sha256:…",
  "signature": "…"
}
```

| Field | Meaning |
| --- | --- |
| `batchId` | `b-YYYYMMDD-N`; the file is named after it |
| `entries` | 1 to 50, sorted by pack, subject and id. The digests are those of a per-entry approval (canonical JSON of the entry or record; `absent` for a new one). |
| `packs` | for every pack, `sha256:` and the hex sha256 of the pack file's bytes in the base and the head (`absent` for a missing file) |
| `changeSetDigest` | the digest of the gate's own classification of the whole change (every changed rule and record with its class, kinds, basis and base and head digests, the changed statement chains, the kill switch) |
| `citationsDigest` | the digest of the entries' `evidence.sources` |
| `nonce` | 128 random bits the signing tool draws when it shows the batch; the sample depends on it, so whoever prepared the change cannot steer which entries are read |
| `sample` | the entries the owner reads in full: a tenth of them, rounded up, at least 3 (all of a smaller batch), drawn from the SHA-256 of the batch's content and nonce |
| `summaryDigest` | the sha256 of the review summary the signing tool showed |
| `decidedAt`, `notAfter` | `notAfter` at most 72 hours after `decidedAt` |

The signature is the standard base64 Ed25519 signature, with a pinned
web-approval key, over the bytes `prufyx.io/knowledge-approval-batch/v1`, one
NUL byte, then the record as compact JSON with its keys in the order shown.
The prefix differs from a per-entry approval's, so neither signature verifies
as the other.

The gate admits the batch only when all of these hold:

- the change adds exactly one batch file, it decodes strictly, it is signed
  by a key pinned in the base (`--approval-keys-digest`) that has not
  expired, the decision is `approve` by a pinned owner, `decidedAt` is not
  in the future (five minutes allowed) and the gate's clock is before
  `notAfter`;
- the entries are exactly the change's reviewed loosening changes: every
  added or changed reviewed rule and every added or changed reviewed line
  attestation (not one that was mechanical in the base), with their digests.
  An entry for a change that is tightening, mechanical or absent is refused
  by name: a batch may not present a change that needs no approval as
  approved;
- the pack files, the classification, the cited sources, the sample and the
  summary are the ones the batch binds: the gate computes each again from the
  trees it checks (the summary is rendered by the gate's code), so the owner
  must sign with the tool of the base branch;
- the gate's citation verifier (the same one as the `citations` check) checks
  every entry's sources upstream with no finding: each revision is a commit
  object that is a tag commit of, or in the default branch history of, the
  cited repository (a commit served only through a fork, or one whose
  reachability cannot be established, is refused), each whole-file digest and
  line span matches, and a pass that checked no source is refused. Without `--source github` (no verifier, or the offline fixture
  mode) no batch is admitted;
- the change touches no file except the two pack files, their corpus
  attestations, the generated support inventory and the batch file: no trust
  material, registry, baseline, per-entry approval, statement chain, code or
  documentation. It removes no rule, supersedes none, changes no path policy
  and no top-level pack member, turns no mechanical line attestation into a
  reviewed one and changes no statement chain;
- it is used once and only forward: the base holds no batch with the same
  batch id, signed record or signature (whatever the file name or encoding),
  and for no entry does the base hold a per-entry approval or a batch entry
  decided at the same time or later. The same holds the other way: a
  per-entry approval, of a rule or of a record, decided at or before a base
  batch entry for it is refused. A rule is the rule of its pack; a record id
  names no pack, so records compare across all packs, in both directions. A
  per-entry rule approval is otherwise not single use: it is bounded by its
  base digest and its 14 days.

Each line attestation entry must also pass the extractor cross-check, as with
a per-entry approval. Admitted entries have the proof `batch-approval`; every
batch raises the alarm `batch-approval`, and a change with a batch is never
eligible for automatic merging. Tightening changes and mechanical changes
admitted by re-derivation may be part of the same change; they are listed in
the summary and the classification digest, but never as entries.

### Signing and checking a batch

```sh
git worktree add "$T/base" origin/main
op read "op://…/web-approval-key" | prufyx-maintainer approval sign --batch \
  --base "$T/base" --head . --batch-id b-20261207-1 --candidate-id pr-123 \
  --keys "$T/base/cli/knowledge/trust/web-approval-keys.json" \
  --keys-digest "$(gh variable get WEB_APPROVAL_KEYS_DIGEST)" \
  --identity airstand --key-stdin --summary-out "$T/batch.md"
```

The command classifies the change with the gate's code and refuses one with
no reviewed change, more than 50, or a change no batch may hold. It prints the
review summary, counts first: every entry in a table, the other changes of the
change (counts by class, then at most 100 rows; the change-set digest binds
all of them), and in full (base and proposed JSON) each sampled entry and each
entry that reactivates a rule, changes its basis, its range or anything else
of an existing entry (`modify`). Characters outside printable ASCII are shown
escaped. It refuses before anything else a change that touches a path a batch
may not touch (the check the gate makes). Before it asks anything it settles
the signer, and it then asks, on the terminal, for the batch id; the prompt
itself states the identity, the key id, the validity window, the number of
entries, the numbers of the entries to read in full and the number of other
changes, so none of it can be scrolled away or redirected. Anything but the
batch id aborts and nothing is written. The displayed summary is the signed
summary only if the signing binary is honest: build it from the base branch. It signs, runs the
gate's offline batch checks on the result and against the base's batches,
and writes `cli/knowledge/approvals/batches/<batch id>.json` under `--head`
(or `--output`, which must end in `batches/<batch id>.json`); an existing file
is never replaced. `--valid-for` (default and maximum `72h`) shortens the
validity.

| Option | Meaning |
| --- | --- |
| `--base`, `--head` | the base checkout and the proposed checkout; each must hold the pack files |
| `--batch-id` | `b-YYYYMMDD-N` |
| `--candidate-id` | a reference for the change, such as its pull request |
| `--keys`, `--keys-digest`, `--identity`, `--key`, `--key-stdin` | as for a per-entry approval |
| `--summary-out FILE` | also write the summary to a new file (created exclusively, never through a symbolic link) |

```sh
prufyx-maintainer approval verify --batch cli/knowledge/approvals/batches/b-20261207-1.json \
  --base "$T/base" --head . --keys "$T/base/cli/knowledge/trust/web-approval-keys.json" \
  --keys-digest "$(gh variable get WEB_APPROVAL_KEYS_DIGEST)"
```

`verify --batch` runs every check that needs no network, including the
changed-path rule (give a clean checkout or trees written by `gate export`)
and the single-use checks against `--base`, and prints `batch OK` or
`batch REFUSED` with the reason. It does not verify the citations upstream or
run the extractor cross-check; the gate does both. Exit codes are those of
`approval`.

## Onboarding batches

An onboarding batch is one owner signature that adds up to 50 projects to the
reviewed custom-resource catalogue as data only, for projects of the CNCF
landscape and for community-catalog projects. Per project it admits the
project's CRD version target (`cli/internal/extract/crdversions/target-<slug>.json`)
and its row of the reviewed custom-resource table
(`cli/internal/customresources/table.json`), and the CNCF pack members that move
with them: the pack's `registryDigest` (when a project is added). The pack's
`revision` never changes in a batch: it moves in a release step of its own. It can also turn on line attestation for a project that is
already in the base (kind `attest`), as the only change to that project's target.
It admits no rule, record or attestation: those enter later through the usual
proofs (re-derivation, a reattestation statement or an owner approval). This
holds for a community project too: its row moves the CNCF pack's
`registryDigest` exactly as a CNCF row does, and its rules and line
attestations are stored in the CNCF pack beside it, never in the batch.

The batch is the file `cli/knowledge/onboarding/<batch id>.json`
(`prufyx.io/knowledge-onboarding-batch/v1`). Its signature uses its own domain,
so it never verifies as an approval or a knowledge batch, and the reverse; the
key is the pinned owner-approval key. The gate reads it only when the change
adds it, and decides it all or nothing. Every failure fails the
`onboarding-batch` check and leaves the pack member changes refused. Every run
that carries one raises the `onboarding-batch` alarm, and such a change is never
eligible for automatic merging: the owner merges it.

| Check | The gate refuses the change when |
| --- | --- |
| O1 file and signature | the change adds more than one batch file, or a file not named after its batch id; the file does not decode strictly; the key is not pinned in the base key file (whose digest is `--approval-keys-digest`) or has expired; the identity is not an owner; the signature does not verify; `decidedAt` is in the future, `notAfter` has passed or is more than 72 hours after `decidedAt`; the base holds the same batch (id, record or signature), or a batch about one of its projects decided at the same time or later |
| O2 paths | the change touches anything but the batch file, the listed projects' target files (added for kind `new`, changed for kind `attest`, never removed), the table, the CNCF pack file, its corpus attestation, the generated support inventory and the generated tables `cli/docs/generated/crd-version-targets.md` and `cli/docs/generated/custom-resource-projects.md` (which must equal the base's rendering of the head's targets and table); any file it touches has an executable bit; the classification holds anything but, with a new project, the pack's `registryDigest`; the table changes a row of the base, changes or removes a reserved-group record or adds one not born with its new row (O4), or adds a row the batch does not list |
| O3 states | a target file differs from the digest the batch lists; the batch's base or head state (pack revision, registry digest, table digest, targets digest) differs from the gate's own computation from that tree; a pack's `registryDigest` is not the registry the base's code compiles from that tree's table; the pack revision differs between base and head (or in the batch's two states) |
| O4 loaders | for any project, of either kind, the proposal reports no confirmed claim or a refuted one (the counts are the proposal's own and are not re-derived; the signer refuses such a draft before it reads the key; batches already in the base are not checked again); the targets or the table do not load with the base's loaders, or the table is not in its canonical spelling; the target and the row name different catalogs (a target without a `catalog` is a CNCF one), or the batch names another catalog than the row's; for a new project: its target or row is already in the base, a CNCF project is not in the CNCF landscape or its repository is not the landscape's (the landscape's spelling may differ from the lowercase target repository in ASCII case only), a community project is in the landscape or its target repository is not the row's `upstream` repository (the table loader already requires the `upstream` block of a community row), the target attests, declares a remote source, install channels or any scan exclusion, the target and row name different facts or components, a group is a Kubernetes group, or lies in a reserved namespace (`k8s.io`, `x-k8s.io`, `kubernetes.io`) without a record in the head's reserved list for exactly that slug and repository (a reserved record may be added in the batch only together with its owner's new row, naming that row's repository, with the row listing the group whole; no existing record changes or goes; the records are part of the table bytes whose digest the signature covers), a group is listed by another project, a fact project is used twice; for kind `attest`: the base target is missing or already attests, anything but `attest` changes, the target has scan exclusions, a remote source or install channels, the table row changes, or the proposal reports a refuted claim (the count is the proposal's own; the gate's evidence for turning attestation on is its own dry run, O6, which must attest the pair) |
| O5 registry | the registry the base's code compiles from the head table is not the base's registry plus exactly each new project's `component.<project>.custom_resource_versions_set`, or a project lists other facts |
| O6 dry run | for every project, the gate builds the extractor from the head's target bytes with its own code and runs the newest release pair the target names against GitHub; it refuses when that pair is not the pair the proposal names, is not derived, the full-tree scan finds a file the proposal did not list, a new project's group is not declared in the file its table row cites (which must be under a listed path of the project's own repository, at the pair's later release), or a kind `attest` target does not attest the pair. Each project may use 250 GitHub REST requests, 3000 file reads and 10000 directory listings (the run budget `--rest-budget`, 900 by default, still caps the sum over all projects); over any of the three budgets the batch is refused. Without a source that counts its requests (`--source github`) no batch is admitted |
| O7 digests | the change-set digest (the classification and the changed paths), the sample of projects read in full or the digest of the review summary differs from the gate's own |
| O8 kill switch | `factory/PAUSE` is set |

The gate keeps no list of the groups kube-apiserver serves, so a signed batch could in principle record an apiserver-served `*.k8s.io` group for a new project. Two controls stand against it: the owner's signature over the table bytes (the record is part of what is signed), and O6, which refuses a batch whose new project's group is not declared by CustomResourceDefinitions in the file its row cites, at the upstream repository's own release (an apiserver-served group has no such file in a third-party repository). A group listed by two projects fails to load, so a record cannot compete with another project's claim.

A change that adds no batch is checked as before: the gate admits the CNCF pack
against the table it was built with, so a moved `registryDigest` member
without a batch fails `admit/cncf` and the member check (in a `table.json` edit
alone the gate only [counts the added, removed and changed rows](#verdict-data)).
Only once a batch is admitted are `admit/cncf` and
`attestation/cncf` run against the head's table, compiled by the base's code.
A batch file in the base is never changed. One an owner key signed is removed
only 14 days after it expired; any other (a bot's, or an owner's whose key has
since left the key file) is never removed, and neither is a file that cannot be
read. A knowledge batch may not touch `cli/knowledge/onboarding/`.

The gate's run budget (`--rest-budget`) is shared by every project's dry run,
so a batch holds as many projects as that budget allows (one project may use up to 250 requests); a run that runs out of it never passes.

An onboarding batch and a fact-registry change with an owner approval (the
`packagedDefinitions` literal and `member.registryDigest.json`) are two
separate ways to move the CNCF pack's `registryDigest`. A pull request that
carries both is refused with the reason "an onboarding batch and a
registry-member change are two registry-change paths and are never combined in
one change": the gate never combines them, and neither path admits `revision`.
A registry-member change that also edits the custom-resource table is refused
with its own reason, "the custom-resource table changed in the same change".

For the exact `kubevirt-v1` profile, a group may cite KubeVirt's immutable
`pkg/virt-operator/resource/generate/components/crds.go` source instead of a
listed YAML manifest. O6 rechecks every source grant input and parses the
complete constructor inventory with the extractor's existing reader. The
group must occur in the constructor output at that exact file; comments,
YAML-looking text and supplied inventories are not proof. The same source
budgets apply. This exception does not permit scan exclusions in an onboarding
batch or turn on attestation.

### Scan findings a proof may list

A proof lists the files the full-tree scan of the project's newest release pair
found outside the listed paths (O6 requires the gate's own scan to find nothing
the proof did not list). The scan only describes what the extractor left unread
or recognised as a copy: a batch admits no rule, record or attestation, and
attestation is turned on only for a pair the gate's own dry run finds clean. A
proof may list these classes:

| Class | Meaning |
| --- | --- |
| `copy` | a definition that agrees with the listed paths |
| `templated-copy` | a chart template that is a copy of the listed paths once its template directives are removed |
| `legacy-copy` | `apiextensions.k8s.io/v1beta1` definitions with the versions and served flags of the listed paths |
| `schema-patch` | a kustomization that only patches version schemas, conversion settings or metadata |
| `crd-patch` | a patch fragment that only sets conversion, `preserveUnknownFields` or metadata of a listed definition |
| `kustomize-config` | a kustomize transformer configuration that only reaches conversion settings or metadata |
| `conflict` | a definition of a listed CRD with other versions or served flags |
| `extra` | a definition the listed paths do not hold |
| `reference` | a file that names the definition kind but defines none at the top level |
| `unread` | a file that names the kind and could not be read (templated, over the bounds, not strictly decodable) |
| `unsupported` | a source the scan does not parse (template, jsonnet or cue source, packaged chart) |
| `go-defined` | Go code that builds a definition in a literal; its served versions are not read |
| `external` | a chart dependency or kustomize resource from another repository |
| `excluded` | a definition-like file under a reviewed exclusion |

The classes `exclusion-void`, `excluded-unread`, `pre-patch-copy` and
`pre-patch` arise only under a reviewed scan exclusion, which a batch's target
never has, and are refused in a proof, as is any class not listed here. A new
class of the scanner is refused until the list is extended.

### Signing and checking an onboarding batch

Before preparing a new-project data proposal, a trusted binary built from
the operational BASE can prepare the CNCF pack's registry metadata offline:

```sh
prufyx-maintainer gate prepare-onboarding-metadata \
  --git-dir REPOSITORY/.git --base BASE_COMMIT --head CANDIDATE_COMMIT > unsigned-pack.json
```

Land the tooling before using it: the operational BASE must contain this
command, and the binary must be built from that exact BASE using a trusted
build. A binary with unmerged tooling changes does not qualify merely because
its registry digest matches. Binary provenance is the caller's responsibility;
the command checks registry consistency, not executable authenticity.

The command requires trusted `/usr/bin/git` with `--no-lazy-fetch` support
(Git 2.45 or newer). Missing local objects refuse; lazy fetching and all
transports are disabled. Full commit IDs and BASE ancestry are required.
Complete object exports are compared under a private temporary directory;
no proposed code, hooks, filters or upstream requests run.

The candidate may add canonical table rows and their new targets only, with
the CNCF pack either unchanged or already carrying the exact computed digest.
Existing rows, reserved groups, existing targets, every other pack and every
unrelated path must remain unchanged. Inputs must be regular non-executable
data. The output preserves every pack byte except the top-level
`registryDigest` string value; revisions and rules stay unchanged.

Stdout contains only the fully prepared unsigned pack JSON. Check the exit
status before using redirected output: a failed write can leave partial
bytes. Review the pack, place it at
`cli/internal/cncfcheck/data/rules.json` in the separate data proposal, then
run the normal table-aware corpus attestation, inventory, documentation and
coverage generators. No approval, source proof or claims are created.

Metadata preparation grants no admission. The normal O2–O7 checks, real source
proofs, owner authorization/signature, review and required test gates remain.
Malformed or missing proof fields fail the applicable offline signer checks;
structurally valid evidence that fails the upstream dry run is rejected by
the gate's O6. Neither this command nor the signer runs O6.

```sh
prufyx-maintainer approval sign --onboarding draft.json --base BASE --head HEAD \
  --keys web-approval-keys.json --keys-digest sha256:... --identity LOGIN --key-stdin
prufyx-maintainer approval verify --onboarding cli/knowledge/onboarding/ob-YYYYMMDD-N.json \
  --base BASE --head HEAD --keys web-approval-keys.json --keys-digest sha256:...
```

`prufyx-maintainer approval verify --onboarding-signature FILE --keys FILE --keys-digest sha256:... [--now RFC3339]`
checks only the signature (strict decoding, file named after its batch id, pinned key, identity tier, validity
window), reads no tree and prints one JSON line with the signed artifact paths and digests. The QA batch gate uses it,
built from the base tree, to accept a new CRD version target repo that a signed batch added by the head commits to;
it grants no admission.

The draft holds the batch id (`ob-YYYYMMDD-N`), a candidate id and the
projects, each with its dry-run pair, the scan findings it saw and its claims
summary. The signer computes everything else from the two checkouts with the
gate's code, runs every check that needs no network, draws the review nonce and
the sample (a tenth of the projects, at least 3), prints the review summary
(attestation turned on first, every project, and the sampled ones in full:
target, table row with its cited sources, dry-run pair, scan findings and
claims), asks for the batch id on the terminal and signs. Sign with a binary
built from the base revision: the gate recomputes every digest with the base's
code. `verify` runs the same offline checks; the dry run needs upstream and is
run by the gate only. The signer and the gate require at least one confirmed
and no refuted claim per project; the counts are the proposal's own and are not
re-derived.

### Bot onboarding v2 admission

New bot-tier approvals use `prufyx.io/knowledge-onboarding-batch/v2` and its
separate signature and sample domains. The gate refuses a newly added bot-v1
batch even when its signature is valid. Historical v1 bytes remain verifiable
and count toward the same non-owner weekly limits alongside v2. Owner-v1 keeps
its existing manual route; v2 grants no owner-key or automatic-merge route.

The v2 signed record includes a typed published-gate profile, retained-input
SHA256 identities, exact BASE and unsigned candidate commits/trees, complete
changed paths with both modes/blobs/byte hashes, and daily/history observations.
The profile is recomputed from the BASE-built verifier and pinned BASE keyset;
a proposed policy file or a matching caller-supplied policy hash cannot
authorize admission. An approval commit must add only its batch file on top of
the exact bound unsigned candidate. Git replacement objects are ignored.

The bot signing command performs offline admission, real BASE-history caps,
source dry runs, pack/corpus-attestation and generated-output checks, and
Git/ref/snapshot checks before accessing the private key. The unsigned candidate
must not already add an approval. After key input, the command rechecks local
refs, object/caller snapshots and the current clock before signing; this local
recheck does not refresh remote controls.
It requires an expected public bot key ID instead of deriving that ID from
the private key during preparation. The limits remain 15 new projects per
batch and 14 bot batches/210 projects per seven-day window, counted by
`notAfter`. The separate gate options remain `--max-loosening 200`,
`--max-withdraw-percent 5`, `--max-withdraw-project 20`,
`--max-daily-loosening 50`, and `--rest-budget 900`. The daily limit counts
classified loosening changes, not signatures. Added, removed and changed rows of
the verdict data tables count, so every project a batch adds counts through its
table row, next to the `registryDigest` member change: under the default limit
one batch holds at most 49 projects, fewer when other loosening changes were
merged that day. Unknown history refuses bot admission. The automation login used by the daily counter is
distinct from the pinned onboarding signer identity.

Bot v2 requires `--key-stdin` and a separate write-only readiness pipe.
The pathname action uses `--admission-ready-fd FD` (descriptor at least 3);
`sign-supervised` uses fixed descriptor 3, as described below. The command marks it close-on-exec before source
subprocesses run, refuses aliases of human stdout/stderr or key stdin, and
transfers ownership of that descriptor. After preparation, confirmation and
final local checks it writes one canonical JSON line with schema
`prufyx.io/onboarding-admission-ready/v1`, expected `keyId`, the complete typed
v2 `request`, and `requestDigest` (SHA256 of its exact domain-separated signing
bytes), then closes the control pipe. Human and source output cannot be used
as a readiness channel.

The trusted supervisor validates the frame against its immutable inputs and
requires EOF after exactly one frame; `ReadOnboardingReadiness` implements the
bounded decoder. Missing, duplicate, wrong, noncanonical or truncated frames
refuse. The supervisor owns its read deadline and producer authentication,
refreshes its authoritative live controls after this frame, and only then
opens/feeds key stdin. Preloading the key before preparation defeats that
boundary. This nonsecret control channel adds no secret transport, signature
or publication permission. The actual privileged supervisor and its live
refresh still need independent implementation and testing.

For bot signing, add these flags to `approval sign --onboarding`:

| Flag | Required input |
| --- | --- |
| `--expected-key-id` | The expected pinned public bot-tier key ID |
| `--admission-ready-fd` | Dedicated write-only supervisor control pipe; the command closes it after one bounded canonical frame, before reading key stdin |
| `--admission-export` | Strict JSON with `planDigest`, `manifestDigest`, `draftDigest`, `factsDigest`, `bundleDigest` (SHA256), and `exportLineHash`, `publicLineHash` (legacy changed-line SHA1); raw input byte identities do not establish the producer's correctness |
| `--admission-source` | `github`; the source checks run before key access |
| `--admission-git-dir` | Authenticated object store with fixed `refs/admission/base` and `refs/admission/head` |
| `--admission-base`, `--admission-head` | Exact BASE and unsigned candidate commit IDs; for verification, HEAD is the approval commit |
| `--admission-daily-commits` | Complete authenticated commit/first-parent/login observations using the existing daily-count JSON format; verification may supply a broader observed window covering the signed daily window |
| `--admission-paused` | Observed pause value, exactly `false`; absent/unknown values refuse |
| `--admission-observed-at` | UTC capture time of those observations; a stale or future capture refuses |

V2 `approval verify --onboarding` and `gate verify` require the Git/history/pause
context flags too. They verify full exported trees against Git objects rather
than trusting the input directories or a sidecar's assertions. Bot preparation
and v2 verification derive semantic state from owned object exports; caller
directories are additional equivalence checks, and cannot supply stale state
by changing and restoring their files around those checks. Public CI
validates its authenticated job snapshot; a timestamp does not turn that
snapshot into a live Variables API check. The privileged caller must refresh
its existing authoritative refs, pins and pause immediately before private-key
access and before publication. Missing capabilities remain a refusal; these
commands grant no new credential permission or live-control authority.

Opaque retained-input hashes support replay only when the corresponding bytes
are available. Old maintainers reject v2; the new verifier still understands
historical v1. Customer knowledge packages do not contain these repository
approval files, and no new package target or customer v2 audit decoder is
introduced here. Package layout and oldest-client compatibility still require
their own release verification. Onboarding remains ineligible for automatic
merge regardless of a passing gate report.

## What a bot approval may cover

A bot key may approve only:

- a member change (`registryDigest`, `servedAPIs`, `distributions`);
- a narrow onboarding batch (below).

Everything else that needs an approval needs the owner's:

- every change of a reviewed rule, of any kind: nothing checks that the cited
  lines say what the rule claims (mechanical rules are re-derived and need no
  approval);
- every approval of a line attestation, a new one and a renewal alike
  (mechanical ones are re-derived). A reattestation statement renews no
  reviewed line attestation either. Removing an attestation needs no approval,
  so a bot that could add one would replace the owner's in two changes;
- every gate file, data files such as `cncf-subprojects.json` and the repository
  authority file included;
- a baseline entry, a path policy and a knowledge batch.

A bot signature of kind `rule`, `lineAttestation`, `gatePaths` or
`repinBaseline` is refused even from a key that lists the kind, and no key file may give a bot key
the kinds `pathPolicy` or `batch`.

A bot approval of a member needs the head commit to have one
parent, to carry only approval and ledger files, and the candidate id to be
`pr-<number>-<parent>`. `gate bot-ledger` prints the ledger entry to commit with
the approval.

A change that takes a `project` entry out of
`cli/internal/customresources/guard.json`, or rewrites one, is a gate change. A
change that leaves that file deleted or unreadable is refused.

## Attesting targets

A custom-resource version target (`target-<slug>.json`) that sets `attest`
decides which release lines may be attested. Those attestations arrive later by
re-derivation, with no approval of their own, and re-derivation reads the
sources the same way the first derivation did. So a change that adds or changes
a target that attests is a gate change: it needs the `gatePaths` approval. A
target that does not load counts as attesting. Turning `attest` off and removing
a target stay data changes. An admitted onboarding batch of the same change
decides its own targets.

A bot approval of such a change is always refused: the owner approves it. No
flag and no repository variable changes that.

The targets that attested before this rule existed are listed in
`cli/internal/maintainer/knowledgegate/attesting-targets-2026-12-28.json`, each
with the SHA-256 of its target file. The approval of the change that adds the
list covers it. `TestAttestingTargetsList` holds every listed target that still
attests to its listed bytes: a change to such a target renews its row or takes
it out in the same change. A listed target that is removed or no longer attests
never fails the test. To renew the rows, run the test with
`-update-attesting-targets`; add `pullRequest` and `passLines` of a new project
by hand first. With `-attesting-targets-complete` the test also asks for a row
for every target that attests.

### The narrow bot tier

A batch signed with a bot-tier key is admitted only inside these further
rules. None of them applies to a batch signed with an owner key.

- **Whole new groups only.** Every table row of the base stays as it is and the
  reserved group list does not change. A new row names no kinds, lists no group
  another row or reserved record holds, and no group of a reserved Kubernetes
  namespace.
- **Listed repositories only.** A new row is admitted only when the repository
  of its target (`owner/name`, without regard to letter case) is on the clear
  list in `cli/internal/maintainer/knowledgegate/onboarding_clear.go`, a gate
  file. The list starts empty, so until an owner-signed change adds an entry a
  bot key adds no row. An entry names the repository, the tag read, the day it
  was read and one class: `A`, the program applies the same definition files
  that are read; `B`, definitions are built in code only in tests, examples or
  tools nobody installs; `C`, they are built in code with the same names and
  served versions as in the files read, and the entry names the file that holds
  the same definitions. An entry admits up to the 180th day after its read date,
  counted in UTC days at the time the gate decides. A read date in the future
  does not admit. A malformed entry or a repository named twice refuses every
  new row of a bot batch.
- **CNCF landscape projects only.** A community row is refused: its repository
  is only the batch's own claim.
- **The base is the tip.** A run without `--base-is-tip` admits no bot batch.
- **The group names the repository owner.** For every group of a new row, the
  label before the last one equals the GitHub owner of the target's repository
  (`tempo.grafana.com` for `github.com/grafana/tempo`). A project whose groups
  do not say so needs an owner-signed batch.
- **No attestation, exclusions, remote source or install channels**, as for
  every new project of any batch.
- **No `generation`, `maxBefore` or `literalKustomization`** on a new target.
- **No project removed before.** A slug with a `project` entry under
  `removals` in the base's `cli/internal/customresources/guard.json` (from an
  undo or written by hand) needs an owner-signed batch. A base `guard.json`
  that cannot be read refuses every bot batch.
- **One batch and five projects in 24 hours**, this one included. The time of
  an earlier batch is the committer time of the commit that added its file to
  the base branch's first-parent history; no date in the batch is read for it.
  A batch file of that day that cannot be read counts as a full day, one whose
  time is unknown counts as inside it, and a shallow history is refused. The
  weekly limits above stay.
- **The daily loosening cap and the automation login of a v2 admission are the
  gate's own**: a configured cap above 50 is taken as 50, a lower one still
  refuses v2, and the daily count is taken for `prufyx-factory[bot]`. The
  configured values keep steering every other check. Loosening changes merged
  under another automation login are not part of this count.

The gate file list (files whose change needs a `gatePaths` approval) guards
data edits, among them the landscape catalog these rules read, and every source
file of the packages the gate is built from (`gate_build.go`). The code these
rules and the narrow bot tier rest on is among them:
`cli/internal/cncfcheck/pack.go`,
`cli/internal/customresources/customresources.go` and `table.go`,
`cli/internal/extract/crdversions/targets.go`, and the file of `ParseRepo` in
`cli/internal/extract`. Test files are not built into the gate; edits of those,
and of code outside these packages that is not listed, rest on review.

### Undoing an onboarding batch

One change may take back one batch. It removes exactly the table rows and
target files of the batch's projects, appends to
`cli/internal/customresources/guard.json` one `project` and one `target` entry
per removed project (each with a reason of 12 to 300 characters), regenerates
what follows from the table and the targets, moves the `cncf` pack's
`registryDigest`, and changes nothing else. The batch file stays, so the batch
cannot be replayed.

It needs an owner approval, `cli/knowledge/approvals/onboarding-undo/<batch
id>.json`, that binds the batch file and every changed file:

```
prufyx-maintainer approval sign --subject onboardingUndo --record ob-YYYYMMDD-N \
  --base-root BASE --head-root HEAD --keys BASE/cli/knowledge/trust/web-approval-keys.json \
  --keys-digest sha256:... --identity LOGIN --candidate-id pr-NUMBER --key FILE \
  --output HEAD/cli/knowledge/approvals/onboarding-undo/ob-YYYYMMDD-N.json
```

The gate reports it as `onboarding-undo` and never merges it automatically. It
refuses the undo when a rule or record of a pack names a removed project's
fact, component or slug, when a remaining row shares a group, fact project or
component with a removed one, when a reserved group record belongs to one, when
a later batch decided about one, when a row or target changed since the batch,
when another batch file of the base cannot be read, and while the kill switch
is set. The gate has no other path for a refused undo, for the owner either. A
published rule may not be removed, and a withdrawn rule still counts as naming
the project, so the undo of a batch closes with the first rule of one of its
projects, for the owner too. A batch file no pinned owner key signed (a bot's)
is never removed, so it stays there for the undo. An owner batch whose key
later leaves the key file also stays for good. One signed by a key the file
still holds as an owner's, over a record that names an owner, may be removed 14
days after it expired; after that it cannot be undone this way.

A batch file that cannot be read can never be removed, and while it is in the
base it stops every undo and every bot batch. The way out is an owner-signed
change of the gate. The batch directory holds at most 2048 entries, a larger one
is refused, and nothing warns before that.

## Commands

`classify`, `limits` and `verify` take `--base DIR` and `--head DIR`
(repository roots). Exit codes: `0` the gate passes (for `classify`: always,
when the input can be read), `1` it fails, `2` rejected input or an error.
Strings taken from the proposed change are printed with line breaks, other
control characters, `%` and `::` escaped and their length capped, so they can
never form a CI log command.

### `gate export`

Writes the tree of one commit into a new directory with the exact bytes of
every blob, read with `git cat-file` from the object store (no checkout, no
attributes, no filters). Symbolic links are written as links; a submodule, a
path component `.`, `..` or `.git`, or a tree over the size bounds fails.

| Flag | Meaning |
| --- | --- |
| `--git-dir DIR` | repository (usually bare) holding the commit |
| `--commit SHA` | full 40-hex commit id |
| `--out DIR` | directory to create; it must not exist |

### `gate classify`

Prints every changed rule with its class, kinds and basis, the packs whose
statement chain changed, and whether the kill switch is set.

| Flag | Meaning |
| --- | --- |
| `--json` | print JSON instead (`changes`, `totals`, `chainsChanged`, `paused`) |

Change kinds: `withdraw`, `expire`, `add-withdrawn` (tightening); `new`,
`remove`, `reactivate`, `renew`, `repin`, `widen`, `narrow`, `range-change`,
`basis-change`, `modify`, `remediation-text` (a changed `nextAction`, always together with `modify`), `pack-member` (loosening). A removal that is half of a supersede pair also has the kind `supersede`. A `pack-member` change
names the member (`member`) instead of a rule id.

A `pack-member` change is never admitted, with two exceptions: the pack's top-level
`schema` member (below), and the CNCF pack's `registryDigest` member when the change
adds fact definitions with an owner approval (see [Adding fact
definitions](#adding-fact-definitions)). The first exception: the pack's top-level
`schema` member. The first attested update of a pack that holds an older schema
must move the pack to the schema its new content requires (line attestations need
`v1alpha4`), so the gate admits a `schema` change (proof `schema-level`) only when
all of these hold, and refuses it otherwise: the head's schema is exactly the lowest
schema the head's content requires, computed by the function the pack parser and
validator use; the base's schema is a known, lower schema (never a downgrade, never
a higher level than needed); no other top-level member changes; every rule and record
change of the pack is itself admitted by its own rules (re-derivation, reattestation
statement or approval); and the change touches neither trust material nor a registry
file. Only the CNCF pack has schema levels; every other pack refuses the change as
before. The gate that decides is the one built from the base branch (see below), so
this admission takes effect only for changes proposed after the code that holds it is
in `main`: a pull request opened earlier is still judged by the old gate.

A `schema-level` change is never eligible for automatic merging. A downgrade is
never admitted, so removing the last record that needs a schema level (which
would lower the required schema) is refused. Retract a wrong record by
withdrawing it (a state change: the record stays in the pack and the schema does
not move). Deleting the last record needs the owner path.

### `gate limits`

Only the loosening cap, the withdrawal breakers, the daily limit and the kill
switch.

| Flag | Meaning |
| --- | --- |
| `--max-loosening N` | cap on loosening changes (default 200) |
| `--max-withdraw-percent N` | breaker: percent of a pack's active rules one change may withdraw, 1–100 (default 5) |
| `--max-withdraw-project N` | breaker: rules of one project one change may withdraw (default 20) |
| `--daily-loosening-count N` | loosening changes the automation merged in the last day (default: unknown) |
| `--max-daily-loosening N` | cap on that count plus this change (default 50) |
| `--json` | print the report as JSON |

### `gate daily-count`

Prints the number of loosening changes in the listed commits of `main`
that the automation authored (or whose author is unknown).

| Flag | Meaning |
| --- | --- |
| `--git-dir DIR` | repository holding the commits and their parents |
| `--commits FILE` | JSON list of `{sha, parent, author}` (the first parent, and the author's login or null), at most 300 commits |
| `--bot-login LOGIN` | the automation account (default `prufyx-factory[bot]`) |
| `--owner-login LOGIN` | the repository owner (default `airstand`); only the owner's own change (author and sender) may supersede a reviewed rule |

A commit that cannot be compared with its first parent, or a list over 300
commits, is an error (exit 2), never a smaller count.

### `gate verify`

The whole gate.

| Flag | Meaning |
| --- | --- |
| `--now RFC3339Z` | required: the gate's clock (the workflow passes the runner's observation time); bounds the line attestation and capture times; an omitted flag is refused, the gate never defaults to the host clock |
| `--source github` | fetch pinned upstream bytes from GitHub for re-derivation |
| `--source fixture:DIR` | read them from a fixture tree instead (`<host>/<owner>/<name>/tags.json` and `commits/<sha>/…`, the layout `extract run --fixture` reads) |
| `--author LOGIN` | the change's author, for automatic-merge eligibility and trust material |
| `--sender LOGIN` | the account whose action triggered the run |
| `--bot-login LOGIN` | the automation account (default `prufyx-factory[bot]`) |
| `--head-sha SHA` | the head commit being checked; reported as `headSha` |
| `--commits FILE` | the change's commits as GitHub's compare API returns them (`status`, `ahead_by`, `behind_by`, `total_commits`, and per commit `sha`, `author.login`, `committer.login`, `commit.verification.verified`) |
| `--approval-keys-digest sha256:…` | pinned digest of the base's owner-approval key file; without it no approval is accepted |
| `--max-loosening N` | cap on loosening changes (default 200) |
| `--max-withdraw-percent N`, `--max-withdraw-project N` | the withdrawal breakers (defaults 5 and 20), see above |
| `--daily-loosening-count N`, `--max-daily-loosening N` | the daily limit (default cap 50); without a count the change is not eligible |
| `--shadow` | shadow mode: never eligible for automatic merging |
| `--metrics FILE`, `--alarms FILE`, `--alarms-markdown FILE` | write the metrics and alarm files |
| `--trust-root-digest sha256:…` | pinned digest of the base's reattestation trust root; without it no statement is accepted |
| `--rerun-worklist FILE` | worklist from this job's own `evidence repin` run; without it no statement is accepted |
| `--rederive-all` | also re-derive every active mechanical rule and every mechanical line attestation, changed or not |
| `--shard all\|i/n\|day/n\|least/n` | with `--rederive-all`: re-derive one deterministic slice of the extractors. An extractor belongs to the shard chosen by a hash of its id (stable when others are added); `day/n` uses the UTC day number mod n, so a daily run covers every extractor every n days. `least/n` picks the shard with the oldest last pass in `--shard-state`. The scheduled run uses `day/7` |
| `--shard-state FILE` | with a `--shard`: file recording each shard's last attempt and last pass; read before the run, rewritten after it. Needed for `least/n`; enables the `shard-stale` alarm |
| `--rest-budget N` | cap on api.github.com requests (0: only GitHub's own limit). The gate also keeps 25 of GitHub's reported remaining requests for the rest of the job and treats a rate-limit refusal as exhausted |
| `--cache-dir DIR` | keep git trees and small blobs on disk between runs; an entry is used only if it hashes to its own object id, with the exact canonical mode and the type that mode implies (a tree entry cannot be reclassified); the cache is never written through a symlinked directory and never read through a symlink |
| `--concurrency N` | concurrent upstream reads during re-derivation (0–64) |
| `--citations-timeout D` | overall deadline of the citation verification (default 20m); a run that does not finish in time fails the `citations` check |
| `--now RFC3339` | the gate's clock, UTC (default: now); for reproducing a past run |
| `--report FILE` | write the JSON report |
| `--summary FILE` | append a Markdown summary (the workflow passes `$GITHUB_STEP_SUMMARY`) |
| `--json` | print the report as JSON |

Without `--source`, every mechanical loosening change fails, and so does every
change that adds or changes a rule or record with cited sources (the
`citations` check): a citation that cannot be checked is not a pass. With
`--source fixture:DIR` (offline, for tests and local runs) citations are not
verified, so a change that cites sources fails the `citations` check and is
never eligible for automatic merge.

The citation check makes a bounded number of GitHub REST calls (one commit
lookup and at most one compare per distinct commit, a tag listing (one request
per 100 tags, up to 10) and one repository lookup per repository, plus raw file
reads). A very large renewal change can exhaust the
API rate limit of the workflow token (about 1000 requests per hour per
repository); the check then fails closed, and the run is repeated later.

The report (`prufyx.io/knowledge-gate-report/v1`) lists `result` (`pass` or
`fail`), `changes` (each with `class`, `kinds`, `basis`, `proof`, `ok` and
`detail`, and `supersededBy` or `supersedes` on a supersede pair), `supersedes` (the pairs), `checks`, `alarms`, `limits`, `daily`, `breakers`, `mode` (`enforce` or `shadow`), `changedPaths`, `chainsChanged`,
`autoMerge` (`eligible` and the reasons it is not), `author`, `sender` and
`headSha`.

## Example

Comparing a checkout with itself passes and is not eligible for automatic
merging (no knowledge change):

```sh
cd cli
go run ./cmd/prufyx-maintainer gate verify --base .. --head .. --now 2026-11-11T12:00:00Z
```

```text
ok   check tree: 0 links or special files under cli/
ok   check admit/cncf: 191 entries admitted
ok   check registry/cncf: 160 of 2048 facts
…
ok   check trust-material: 0 trust files changed
ok   check records-trust: 0 record changes, 0 trust files changed
ok   check knowledge-records: 0 record files changed
ok   check limits: 0 loosening changes, cap 200
ok   check limits/daily: the number of loosening changes merged in the last day was not supplied; the change is not eligible for automatic merging
ok   check breaker/withdrawals/cncf: 0 of 190 active rules withdrawn, breaker above 5 percent
ok   check breaker/withdrawals/community: 0 of 34 active rules withdrawn, breaker above 5 percent
ok   check breaker/withdrawals-project: 0 projects with withdrawals, breaker above 20 rules of one project
gate: PASS (0 tightening, 0 loosening; kill switch not set; mode enforce)
auto-merge: not eligible (author "" is not the automation account "prufyx-factory[bot]"; the run was triggered by "", not the automation account; the change's commit list was not supplied; the change holds no knowledge change; the number of loosening changes merged by the automation in the last day is unknown)
```

## The workflow

`Knowledge gate` runs on `pull_request_target` so that its definition and
the gate code always come from the base branch. For a pull request it resolves
the tip of `main` at run time and fails when the pull request's base is not
that tip (the branch must be up to date). It checks out only the base, without
stored credentials, and builds the gate from it with module caching off. It
fetches the base and head commits into a bare repository, requires the head to
contain the base, and exports both trees with `gate export`. It lists the
change's commits with GitHub's compare API, then runs `gate classify` and
`gate verify --source github` with the author, the event sender, the head
commit and the commit list; gate output is printed with workflow commands
stopped. When a statement chain changed it first runs `evidence repin` itself
and passes the result as `--rerun-worklist`. For a pull request it also counts
the loosening changes the automation merged in the last day (`gate daily-count`
over the history of `main`) and passes the number. The token is read-only. When
the repository variable `KNOWLEDGE_GATE_APP_ID` is set, re-derivation reads the
upstream projects with an installation token of a read-only GitHub App
(contents and metadata read, about 5000 REST requests an hour instead of about
1000 for the workflow token) and the default `--rest-budget` is 4000 instead of
900. The App's private key (`KNOWLEDGE_GATE_APP_PRIVATE_KEY`) reaches only the
pinned `actions/create-github-app-token` step; no run step sees a secret. The
only other secret in the workflow belongs to the separate `Gate alarms` job.
On the daily run it adds `--rederive-all`.

It does not run for a merge queue: a `merge_group` run would use the workflow
definition of the queued commit. Pull requests must instead be up to date with
`main` before they merge (branch protection "require branches to be up to
date"), so the merged tree is the tree the gate checked.

Repository variables: `REATTEST_TRUST_ROOT_DIGEST` (the pinned trust root
digest; unset means no statement is accepted), `WEB_APPROVAL_KEYS_DIGEST` (the
pinned owner-approval key file digest; unset means no approval is accepted),
`KNOWLEDGE_BOT_LOGIN` (default `prufyx-factory[bot]`), `KNOWLEDGE_MAX_LOOSENING`
(default 200), `KNOWLEDGE_MAX_DAILY_LOOSENING` (default 50),
`KNOWLEDGE_MAX_WITHDRAW_PERCENT` (default 5), `KNOWLEDGE_MAX_WITHDRAW_PROJECT`
(default 20), `KNOWLEDGE_GATE_SHADOW` (`true` for shadow mode) and, for alarm
issues, `OPS_ISSUES_REPO`.

The job's outputs `result`, `auto-merge-eligible`, `head-sha` and `alarm-count` and the
uploaded `knowledge-gate-report` artifact carry the result. The workflow never
merges. The factory must open its pull requests with its GitHub App token
(pull requests opened with the workflow token start no workflows) and create
its commits as the App, so they are authored, committed and signed by it.

## Regenerating the attestation for a candidate tree

`corpus-attestation generate` binds, by default, to the rule pack embedded in the
binary that runs it, so after `extract apply` has changed a pack in a checkout it
rejects that pack ("rule pack binding rejected"). To attest the checkout instead,
name it:

```sh
prufyx-maintainer corpus-attestation generate --pack cncf --tree /path/to/checkout
prufyx-maintainer corpus-attestation generate --pack community --tree /path/to/checkout
prufyx-maintainer corpus-attestation check --pack cncf --tree /path/to/checkout
```

`--tree` takes the checkout root or its `cli/` directory. What it guarantees,
and what it does not:

- The attestation document is computed from the tree's files by the same function
  the gate uses (admission rules included), then written to the tree's committed
  asset path (`internal/<pack>/data/corpus-attestation.json`). The admission rules
  are those of the binary that runs the command. The verdict therefore agrees
  with CI's only when that binary is built from the same revision as the gate
  that CI runs (the base revision); otherwise the two can differ. CI regenerates
  the attestation independently with its own binary and reader, and CI is
  authoritative: a locally written attestation is never trusted by it.
- The reader is not the gate's reader, but it has the same semantics: no symbolic
  link on any path component below the tree, a FIFO or device is refused without
  being opened for reading, type and size are checked on the open descriptor, and
  an input over 4 MiB is refused before it is read. The same holds for the
  asset that `check` reads. The output is written to a temporary file in the
  asset's directory, flushed and renamed into place; a symbolic link or other
  non-regular file at the asset path, or a symbolic link as any of its parent
  directories, is refused and nothing outside the tree is touched. The tree's
  root (and, with `--output` or `--rules`, the directory you name) is opened as
  given; only the components below it are not followed.
- The tree must hold the whole layout (both packs' `data/` directories with the
  community `projects.json` and `rules.json` and the CNCF `landscape-projects.json`,
  `priority-portfolio.json` and `rules.json`). A root and a `cli/` child that
  both hold it are ambiguous and refused, as is a `cli` that is a symbolic link.
- The binding is stated in the output (`packDigest=...` and `binding=tree:<cli
  dir>` or `binding=embedded`). Before anything is written the pack's `rules.json`
  is re-read and re-hashed against the attestation's `packDigest`. That digest
  covers only `rules.json`, not `landscape-projects.json` and
  `priority-portfolio.json` (CNCF) or `projects.json` (community); those are
  bound by the attestation's content, not by the digest. In tree mode, with the
  default `--rules`, the re-read is of the same file the attestation was computed
  from, so it is a consistency check and not an independent one; it is
  independent only when `--rules` names another file, or in the default embedded
  mode where the attestation comes from the compiled pack.
- Anything unexpected fails with exit 2 and writes nothing: a path that is not a
  source tree, a missing, oversized, symlinked or non-regular input or asset, or a
  `--rules` file that is not the pack that was attested. `--tree` does not run the
  admission of a whole change (that is `gate verify`), and it needs no
  working-directory CLI root. The default without `--tree` is unchanged apart from
  the hardened asset write and read.

`knowledge-targets check-size` likewise checks the pack embedded in the running
binary unless told otherwise, and says so. Use `--tree CHECKOUT` to check the
checkout's CNCF pack files (it prints the tree it checked); `--dir` checks a
directory written by `build`. The tree files are read with the same hardened
reader as above. `--tree` measures what the gate measures (the pack files
serialized as an external bundle, as in the gate's `targets/cncf` step), while the
embedded default and the publisher size the targets `knowledge-targets build`
emits; for one pack the two differ by a few hundred bytes (per-project targets
by about 18 bytes each, the single target by tens of bytes). A tree within that
margin of an alarm is decided by the gate in CI. The single-target line names its
target (`knowledge/constraints.v1.json`), is informational only and never fails;
it carries the same sentinel-revision difference. The verdict is the per-project
targets and their total.

`evidence repin --source mirror` exits 0 even when files are missing from the
mirror, because the worklist is complete in the sense that matters (missing files
are `PENDING`, never "unchanged") and the wants file is the signal. Scripts that
must stop on an incomplete run pass `--fail-on-missing`: the worklist and wants
file are still written and the exit code is 3. The flag is refused with
`--source http`, like `--wants-out` and `--mirror-state`
([evidence-repin.md](evidence-repin.md#--fail-on-missing)).

### Sealed supervised onboarding inputs

On Linux, `approval sign-supervised` uses the existing bot admission and v2
signature path with fixed inherited descriptors. It adopts the transferred descriptors
before parsing command options and closes its owned inputs on every return. The legacy
`approval sign` commands retain their input and dispatch semantics.

| Descriptor | Role | Required access |
| --- | --- | --- |
| 0 | Existing private-key stdin, supplied only after admitted readiness | Read-only pipe |
| 3 | Dedicated readiness channel | Write-only pipe |
| 4 | The executable actually running | Read-only sealed regular file |
| 5 | Unsigned onboarding draft | Read-only sealed regular file |
| 6 | Authenticated BASE public approval key file | Read-only sealed regular file |
| 7 | Typed export binding | Read-only sealed regular file |
| 8 | Daily observations | Read-only sealed regular file |

Descriptors 4–8 require write, grow, shrink and seal seals. The five
`--admission-{executable,draft,keys,export,daily}-sha256` options bind their exact
raw bytes using bare 64-character hexadecimal SHA256 values. The raw keys hash
includes any final newline; the existing `--keys-digest` continues to use its
existing key-file digest semantics. Inherited file offsets are ignored.
Descriptors cannot alias each other or standard streams. All fixed slots are
discovered and protected before wrapping any descriptor can initialize the
runtime poller. Already close-on-exec handles were not transferred across exec
and remain untouched on refusal. Stdin must be a readable, read-only pipe before
readiness; path-only handles are refused. Descriptor 4 closes after its
running-executable match; the remaining owned inputs close on return. Git and
upstream helper subprocesses do not inherit these objects.

The action requires the pinned bot tier and `--key-stdin`; it rejects owner
fallback, key files, `--onboarding`, `--keys`, `--admission-export`,
`--admission-daily-commits`, `--admission-ready-fd`, and batch mode. Existing
Git context, expected public key, source, observation, pause and admission
checks still apply before readiness. Unsupported systems refuse this action.

The hashes prove byte correspondence only. The supervisor must authenticate
the BASE executable, source evidence and input capture independently, validate
the readiness frame, and immediately recheck its authoritative live controls
before releasing key stdin. This interface supplies neither that authority
nor protection against another process with the same user identity inspecting
process descriptors. It does not activate a signing service or publication.
