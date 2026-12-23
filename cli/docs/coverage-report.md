# Coverage report

`prufyx-maintainer coverage report` measures how much of each project's recent
upgrade surface the knowledge pack decides. It is a reporting tool for
maintainers. It reads a rule pack and a snapshot of upstream release lines,
classifies pairs of consecutive release lines and prints counts. It evaluates no
rule, produces no verdict and changes nothing a check reports.

## What is measured

For each project the report takes a window of the last N release lines
(default 6, so 5 consecutive pairs `L(i)` to `L(i+1)`). A release line is a
`major.minor` pair with at least one final release. Each pair gets exactly one
status, the strongest that applies:

| Status | Meaning |
|---|---|
| A (attested) | A current line attestation for `L(i+1)` exists, `L(i)` is the line directly before it, and every rule the attestation lists is valid and line-wide for the pair. An empty list counts: it states that the pack holds no rule for the line. |
| B (bounded) | A valid rule's range covers the whole of `L(i)` on the from side and the whole of `L(i+1)` on the to side, or a valid crossing rule has its removal release inside `L(i+1)` and its crossing region covers the whole of `L(i)`. The answer for such a pair is BLOCKED or UNKNOWN, never PASS. |
| S (spot) | Only a rule for an exact pair of versions, with `from` in `L(i)` and `to` in `L(i+1)`. It decides those versions only. |
| G (gap) | None of the above. |

A pair counts only when `scan` or `check` answers it with what a user has:
manifests, the release's published install file and the ordinary declarations.
A line attestation with install profiles answers only when the input holds the
exact upstream CRD source files of one profile, byte for byte; the published
install file does not match them. Such an attestation decides no pair here, in
the pair statuses or in the complete predicate, until the program answers from
the published install file. It stays in the pack and the program's answers do
not change. A test asks the program about every A and B pair and fails when one
gets no PASS or BLOCKED from manifests and the `scan` declarations. Some pairs
are answered only by `check cncf` with a fact the caller declares by hand; the
test names each of them.

A rule or attestation is valid when its state is active and the evaluation time
lies in `[reviewedAt, validUntil)`. Verdict-neutral rules (notices and leads)
never count. The matching uses the engine's own helpers (`CoversLine`,
`CrossingBounds`, the line attestation families), not separate logic.

Derived numbers:

- `VC` of a project is `(A + B) / pairs`; `VCA` is `A / pairs`. S is shown and
  never counted.
- C1: projects with at least one valid rule or attestation. C3: `VC >= 0.6`.
  C5: `VCA = 1`.
- A and B are also reported per fact family (rules outside every attestable
  family appear as `other`).

A status "A" means the pack decides the pair within the attested family's scope.
It is not a statement that an upgrade is safe. The families are those of
[line-attestations.md](line-attestations.md): `kubernetes.removed_served_gvk`
for Kubernetes and `crd.custom_resource_versions` for each project of the
custom-resource table. An attestation of the custom-resource family also names
the releases it read; the report counts the pair, while `scan` decides only a
hop between two of those releases.

### Listed pairs (L)

A project with a reviewed changelog row (`changelog.listed_entries`, see
[changelog-entries.md](changelog-entries.md)) can have a pair marked `changelog:
true`: every final release of the pair's target line has a listed changelog entry in
the pack, read at the tag's own commit, and the releases the record names are exactly the snapshot's. Such a
pair keeps status `G`. It is not decided: it is never counted in A or B, never
in the decided figures, and it is a list, not a verdict, never a pass (no scan reads it yet). A pair a valid line-wide rule bounds stays B. A listed record of a
component that has no reviewed row, or that is also a custom-resource member,
counts nothing. The changelog row of the README block counts these pairs and
gives a typed reason for every other pair of a member project.

L figures and the README coverage block are repository knowledge: they come from the records in the repository, and a knowledge package delivers those records only to clients from the floor release (`cncfcheck.ListedFamilyFloor`) on (a release that holds the family also has the records of its own commit built in); see [knowledge-publisher.md](knowledge-publisher.md#oldest-supported-client-gate).

Projects whose release lines are not the `major.minor` of the engine version
(today `cloud-custodian`, whose releases `0.9.N` form line `9.N`) are measured
on exact pairs only: their ranges, crossings and attestations are never read as
line-wide.

## Per-family cell method (internal)

An internal method, not published; it is not shown in the README. It comes from
`coverage readme` (`Input.V2` in the library) from two embedded data files in
`cli/internal/maintainer/coveragereport/data/`:

- `tiers.json`: Tier 1 and Tier 2 project lists, with `verified` and a
  `source`. Tier 1 is the priority portfolio of the pinned lines snapshot;
  Tier 2 is empty until a reviewed list exists.
- `family-applicability.json`: reviewed exemptions only (project, family,
  reason, basis). Every family applies to every project otherwise.

Universe: the tiered projects that have lines in the snapshot, last three
release lines each, so two consecutive upgrades (a project with only two
lines yields one upgrade). Each upgrade is split into
cells, one per applicable family of `crd.versions`, `crd.schema`,
`helm.values`, `cli.flags`, `config.keys`, `k8s.api`, `k8s.min`. A cell is
`attested` (the upgrade is A and the family decides it), `bounded` (B, a rule
range) or `open`. Only `attested` counts. A family without a measurement
source yet (all but `crd.versions` and `k8s.api`) is `open`, never "not
applicable".

The declared share is the weighted share of attested cells (an upgrade with 1 of 7
cells attested counts 1/7). Weights: Tier 1 three times Tier 2, the newest
upgrade twice the one before. The reachable share counts an attested cell only when
the shipped client can produce its fact from manifests: `crd.versions` for
projects with a CNCF custom-resource row, `k8s.api` for Kubernetes. The
producer is derived from the scan routes, not read from a fact definition
(the registry has no such field). A declared cell without a producer is
reported as declared only. The report JSON gains `cells` and `weight` on those
pairs and a `v2` member only when v2 is requested.

## Inputs

The pack is the embedded pack, or a file given with `--pack`. The versions come
from an offline lines snapshot, `--lines`. The command has no network access.

```
prufyx-maintainer coverage report --lines lines.json --now 2026-10-08T12:00:00Z \
  [--pack rules.json] [--window 6|ALL] [--declared declared.json] [--complete] \
  [--json-out report.json] [--md-out report.md]
```

`--now` and `--lines` are required: the report never reads the clock. Without
`--json-out` and `--md-out` the JSON goes to standard output. The same inputs
give the same bytes; the report records the SHA-256 digests of the pack and of
the lines file.

### README counts

`prufyx-maintainer coverage readme [--check] [--root DIR] [--json-out FILE]`
regenerates the README coverage block. With `--json-out` it also writes the
exact report the block is rendered from (the block states the decided upgrades
as counts, and how many of the upgrades belong to projects with a known release
list and no decided upgrade), the support-inventory counts the block
prints and the SHA-256 of the block (`prufyx.io/coverage-readme-counts/v2`, which also carries the by-form table; v1 files stay readable).
Release notes and the site can render from that file; the same tree gives the
same bytes. It works with and without `--check`; the file is written before
the README, so an unwritable path changes nothing.

### Lines snapshot

```json
{
  "schema": "prufyx.io/coverage-lines/v1",
  "capturedOn": "2026-10-08",
  "projects": {
    "example": { "priority": true, "lines": ["1.28", "1.29", "1.30"] }
  }
}
```

Lines are `major.minor`, ascending and unique. `priority`, `component` and
`releases` are optional (`component` lets a project without rules still own line
attestations). Unknown members are rejected. A project with rules but no entry
is listed under `projectsWithoutLines`; its pairs are unknown and are never
counted as covered.
A community-catalog project that has a valid rule but no valid line
attestation is neither counted in `packProjectsCovered` nor listed under
`projectsWithoutLines`.

`scheme` is optional too: `"scheme": "calver-edge"` marks a project whose tags
follow the release scheme of that name (`edge-YY.M.N` or `YY.M.N-edge`, see
[extractors/crd.version-removal.md](extractors/crd.version-removal.md)). Its
lines are calendar months `YY.M` (month 1 to 12), its releases `YY.M.N`, and
the line before `YY.1` is `(YY-1).12`. Absent means final semver tags. Any
other value is rejected.

`pinnedOn` is optional (`YYYY-MM-DD`, not before `capturedOn`): the date the
README coverage block is evaluated on, noon of that day. It is not a capture
date and is printed beside it. Absent, the block is evaluated on `capturedOn`.
A binary that predates it rejects a file that holds it.

A project entry may carry its own optional `capturedOn` (`YYYY-MM-DD`): the
capture date of that project's tag listing when it differs from the file's.
It replaces the file-level date for that project's snapshot age only, never
moves the evaluation clock, and is refused when it is after the file's
evaluation date (`pinnedOn`, else `capturedOn`) or the file has no date.
Files without it are read and written exactly as before.

`releases` maps a line to the final releases of that line, ascending
(`"releases": {"1.28": ["1.28.0", "1.28.1"]}`). Every key must be a listed
line and every version a final release of that line. The ALL window compares
it with the releases a release-scoped attestation names (see below); a line
without an entry cannot be compared. The member is additive to schema
`prufyx.io/coverage-lines/v1`: a binary that predates it rejects a file that
holds it, so an old tool never reads such a snapshot silently.

### Canonical snapshot

`internal/maintainer/coveragereport/data/coverage-lines.json` is the canonical
release-lines snapshot: the pinned snapshot plus the additions file, merged into
one lines file in canonical form (`MarshalLines`). It is refreshed only by a
reviewed pull request; automated capture is a later step. Nothing reads it yet:
the README block is still measured against the pinned paths in `readme.go`.

`capturedOn` is the pinned snapshot's date. A project captured on another date,
including every addition, carries it as a per-project `capturedOn`, which
replaces the file-level date for that project's snapshot age exactly as an
addition's date does, so a report computed from this file alone equals the
README block's numbers. `tagFileSha256` and `entryDigest` are
not carried by the lines schema; they stay in the additions file. Binaries
built before the per-project field reject it as an unknown field.

### Building the snapshot from tags

Capturing tags is a separate step so that the command itself stays offline. An
operator lists the tags of each project, for example:

```
git ls-remote --tags https://example.org/org/project.git > tags/project.tags
```

then converts them:

```
prufyx-maintainer coverage lines-from-tags --tags-dir tags --out lines.json \
  --priority project-a,project-b --captured-on 2026-10-08
```

Each `<project>.tags` file holds one tag per line or `git ls-remote` output.
Only final release tags make a line: `v1.2.3` or `1.2.3`. Pre-releases, snapshots
and unknown spellings are ignored, so an unrecognised tag scheme yields fewer
lines, never invented ones. The same tags fill `releases` (`v1.2.3` is release
`1.2.3`); a project with its own tag scheme (`linkerd`, `cloud-custodian`) gets
none. A project whose reviewed `crd.version-removal` target names the release
scheme `calver-edge` is read with that scheme and gets `"scheme": "calver-edge"`. A reviewed table covers `linkerd`
(`stable-2.X.Y`, `version-2.X.Y`) and `cloud-custodian` (`0.9.N[.M]` to line
`9.N`).

### Re-pinning the snapshot

The pinned snapshot is
`cli/internal/maintainer/coveragereport/data/lines-pinned.json`; a re-pin
overwrites it and git holds the history. A change of it needs no approval. The
merge gate, built from the base branch, passes it only when it can reproduce it:

- the file is in canonical form and holds every project of the base snapshot,
  each with the same `component`, `priority` and `scheme`; no project is
  removed;
- `capturedOn`, the evaluation date and every project's effective capture date
  never move back and are never after the gate's date;
- `capturedOn` changes only to the capture date of a project that moved or was
  added, and the evaluation date changes only when a project did;
- a project whose capture date stays keeps its `lines` and `releases`;
- a project whose capture date moves later equals the base entry united with
  what the gate reads from its repository's tags at that moment. A release
  deleted upstream therefore stays, and a release published after the capture
  fails that run until the tags are captured again;
- the repository is the row of the base branch's repository authority file
  (see *Repository authority*), else the `repositoryURL` of the base branch's
  landscape projects; the head's copies of both are never used. A project that
  does not resolve to one GitHub repository keeps its entry and capture date;
- an entry may carry `repository` (`owner/repo`, lower case): the repository its
  release list was read from. A read binds it. A bound entry is read from that
  repository only: if the base branch now names another one the change is
  refused (`repository changed`) and nothing is re-read silently, and the
  binding may not be dropped. An entry that is not bound (every entry before
  the member existed) is bound at its first read, which the producer always
  does; when the base names its repository by an authority row the entry must
  carry it. That first read through an authority row is refused when the entry
  has no release line (nothing holds the repository to the project) or unless
  the tags hold every release line of the entry: one shared line is not
  enough. A refused project is named, keeps its entry and its capture date,
  and is not bound. A project whose capture date stays keeps its entry, `repository`
  included;
- a project the base snapshot does not hold may be added only when the base
  branch's landscape projects list its slug once, with one GitHub repository
  (an authority row alone admits no project; it only decides which repository
  is read),
  and it is not in the additions file. Its entry must be exactly what the gate
  reads from that repository's tags: at least one line, no `priority`, no
  `component`, the reader's own `scheme`, and a capture date not before the
  base snapshot's;
- a listing that shares no release line with an existing entry, a listing that
  lacks a release line of an entry at its first binding through an authority
  row, a read error or a missing source refuses the change.

The gate reads one tag listing for each project that moved or was added. Each listing has
its own time limit, but there is no cap on the number of listings and no overall
deadline for them: only the timeout of the CI job bounds the whole run.

The coverage floor and the README block are then computed from the new
snapshot.

A project whose entry holds everything the base entry holds and nothing its
tags do not, and only lags them, is **late or incomplete**: a release was
published after the capture, or one was left out, which the tags alone cannot
tell apart. It is refused like any other mismatch; the gate never accepts a
lagging list with a new date. The gate reads every project before it refuses, so
one run names all late or incomplete projects, apart from the other refusals
(check `lines-late`). A read error ends the run, and the list is then marked as
possibly incomplete.

A re-pin the gate admits is stated on the pass line (`re-pin reproduced: R
refreshed, A added`), and the added projects are named in the `lines-added`
check lines.

`prufyx-maintainer coverage repin --root DIR --tags-dir DIR
[--recheck-tags-dir DIR] --captured-on
YYYY-MM-DD --out FILE [--canonical-out FILE]` builds such a re-pin offline from
`<project>.tags` listings: a pinned project with a listing takes the union and
the new date, a landscape project with a release is added, and every other
project keeps its entry and date (listings that change nothing are printed with
the reason). When no project moves or is added, the pin written is the current
one, unchanged, so no date moves. `--canonical-out` writes
`data/coverage-lines.json`, the union with the additions file.

`--recheck-tags-dir` takes a second, newer set of listings, made right before
the change is submitted. A project whose newer listing does not give the same
lines and releases as its first one (above all, a release published in between),
or that has no newer listing, stays at its current entry (a new project is left
out) and is printed as `late or incomplete, next run: <project>: <reason>`; the
others move. Every added project is printed as `added <project>`.
A release published after this second listing is still refused by the gate and
needs one more run.

Newer releases can push decided pairs out of a project's window. A project that
would decide fewer pairs with its listing than with its current entry, both
computed from the tree at the new pin's clock, is **held**: its entry and capture
date stay (a project the snapshot does not hold decides nothing before, so it is
never held this way). Held projects are printed as `held <project>: <reason>`.
The result is then checked against the tree's own coverage baseline; if it is
below the floor for any reason holding does not repair (an attestation that
expires at the new clock, for example) the command fails and writes nothing.
The command therefore needs the tree's rule packs, targets, custom-resource
table, inventory and baseline.

The command writes `repository` on every project it reads (refreshed or added).
A pinned project whose bound repository differs from the one the tree names now
is kept and printed (`repository changed`); a project whose entry an authority
row binds for the first time is kept and printed when its entry has no
release line or the tags of that repository do not hold every release line
of its entry (it stays unbound, with its entry and capture date); a project
that only an authority row names, and the landscape does not, is not added.

### Repository authority

`cli/internal/maintainer/coveragereport/data/repository-authority.json` names,
for a project, the one GitHub repository its release list is read from, ahead of
the landscape row. The gate reads it from the base branch only. It is optional
(absent: the landscape alone, as before); a present file that is not valid
refuses every re-pin that reads tags, and a change that brings an invalid file
is refused.

```json
{
  "schema": "prufyx.io/repository-authority/v1",
  "rows": [
    {
      "slug": "example",
      "repositoryURL": "https://github.com/owner/repo",
      "source": "import-catalogue",
      "sourceDigest": "sha256:<64 hex>"
    }
  ]
}
```

The bytes are canonical (two-space indent, trailing newline, no other member).
Rows are in ascending slug order, so a slug has one row. `repositoryURL` is one
plain GitHub repository (no organisation URL, no other host, no `.git`, no path).
`source` is a lower-case token and `sourceDigest` the digest of the record the
row was taken from; both are provenance only, the gate does not fetch them.
`sourceDigest` is never "verified": nobody outside can check the record it is
the digest of, and no text may word a row as verified because it carries one.

The digest is defined once, the same for both source tokens known to the gate
(`import-catalogue` and `project-registry`) apart from its preimage: it is
`sha256:` and the lower-case hex SHA-256 of the preimage, a UTF-8 text. For
`import-catalogue` the preimage is the entry the row was taken from, as compact
JSON (no spaces, the keys in the order of the source file). For
`project-registry` the preimage is that entry followed by one line feed and the
forty lower-case hex characters of the commit the entry was read at; the file
carries no member for the commit, and the mapping of a digest to its commit is
kept by the source, not here. A row that does not follow this definition is
named synthetic. The token and the digest say where a row was taken from and
nothing about the project: no text calls a row or its project reviewed, tested
or decided.

A row of the `tree-file` token is an owner-approved row taken from one file of
this repository that names the project's upstream. Its preimage is the whole
bytes of that file as they were when the row was written. The gate has no rule
for the token and a bot row may not carry it. The files of the current rows:

| Rows | File |
| --- | --- |
| cluster-api, eck-operator, gateway-api, kong-ingress-controller, kueue, mongodb-kubernetes, node-feature-discovery, percona-postgresql-operator, prometheus-operator, rancher | `cli/internal/extract/crdversions/target-<slug>.json` |
| fluent-bit, grafana, loki | `cli/internal/projectcheck/data/projects.json` |
| external-dns | the CNCF subprojects overlay under `cli/internal/cncfcheck/data/` |
| kube-state-metrics | `cli/internal/imageidentity/data/image-sources.json` |
| metrics-server | `cli/internal/tools/kindval/scenarios/metrics-server/0.8-to-0.9.json` |

Rows of the `project-registry` token are held to one more rule, applied to every
signer, the owner included, because the rows are made by an export command and
are never typed. The change touches this file and no other gate file, only
appends rows (every base row is in the head byte for byte), carries no new row
of another token, and has at most 20 new rows. Each new row is never a
replacement (its slug has no row in the base file), names a slug that is an
unbound entry of the base snapshot and that the base landscape does not list,
and names a repository that no base row, no bound base entry, no project the
base landscape names and no other new row names. The token is not on the list of
tokens a bot row may carry. These guards on an owner row are a guard against a
mistake, not a boundary: an owner row may carry any other token, and the rule
never reads it.

The file is a gate file: a change of any row needs the owner's `gatePaths`
approval, with one exception. The approval bot (kind `gatePaths`) may only
**append** rows, and only when all of these hold, read from the base branch:

- the change touches this file and no other gate file, and every base row is in
  the head byte for byte (a row is never replaced or removed by a bot);
- each new row names a slug that is an unbound entry of the base snapshot and
  that the base landscape projects do not list (a project the landscape names,
  a bound project and a project the snapshot does not hold are the owner's);
- each new row's `source` is on the list pinned in code (one token today), and
  its repository is named by no base row, no bound base entry, no project the
  base landscape resolves to it and no other new row (one row per
  repository);
- at most 20 new rows in one change.

The gate output for a bot-signed approval says `bot approval verified` (not the
owner's) and names every appended row with its repository. A bound repository is replaced in
two changes. First the authority row (owner-approved); the base then names
another repository than the entry is bound to, and nothing refreshes that
project. Then a re-pin whose entry for the project carries the new `repository`
(the one the base row names; a landscape row or a row only in the head
authorises nothing), a later capture date and exactly what the gate reads from
the new repository's tags: no union with the old entry, so lines that only the
old repository had are gone. The coverage floor still refuses a replacement that
lowers decided pairs. Removing a whole project stays refused.

### Additions: projects appended to the snapshot

A project can also be appended with its committed tag file, in
a second, append-only file, `--additions FILE` (schema
`prufyx.io/coverage-lines-additions/v1`, in the repository
`cli/internal/maintainer/coveragereport/testdata/lines-additions.json`, a path
pinned in code like the snapshot's). An absent or empty file, or one with an
empty `additions` object, is valid and changes no number.

```
{"schema": "prufyx.io/coverage-lines-additions/v1",
 "additions": {"<project>": {
   "capturedOn": "YYYY-MM-DD", "tagFileSha256": "sha256:<hex>",
   "entryDigest": "sha256:<hex>", "lines": [...], "releases": {...},
   "priority": true, "component": "...", "scheme": "..."}}}
```

An entry has the per-project members of the snapshot plus: `capturedOn`
(required, a real date, the date of the tag listing the entry came from; it is
per entry), `tagFileSha256` (the digest of the committed
`tags/<project>.tags` file the entry is derived from) and `entryDigest` (the
digest of the canonical entry without that member). A bad date, a malformed
digest, an entry digest that does not match, an entry without lines or an
unknown member refuses the whole file. Keys must be disjoint from the
snapshot's: a project in both is an error, an addition never overrides a
pinned entry.

The report measures the union of the snapshot and the additions and reports
two digests, one for each file (`lines.digest`, `additions.digest`), never a
merged buffer. `additions` is present in the report only when the file holds
entries.

**The clock.** The README block is evaluated at the later of noon UTC of the
snapshot's evaluation date (`pinnedOn`, else `capturedOn`), noon UTC of the
`capturedOn` of every addition, and the exact time of the newest `derivedAt` or
`reviewedAt` among the line attestations of the evaluated CNCF and community
rule packs (`EvaluationClockFromPack`); the wall clock is never read, and the same tree
always gives the same clock. A renewal or a new attestation made after the
snapshot was pinned is therefore in force at the clock of the tree that carries
it. An attestation counts only if it was reviewed at or before the clock and is
still valid at it (validUntil later than the clock), so a clock moved later by
one attestation can end another whose validUntil has passed; when the clock is
an attestation's time the block says so. The merge gate refuses a head whose
newest attestation is dated after the gate's own time (`--now`, the admission
observation time; no tolerance), so no attestation makes itself current; a gate without a clock refuses. The
coverage floor refuses a head whose tree clock is earlier than the base's (newest
attestation removed or backdated), so the clock is monotone over admitted
history and cannot be rolled back to revive expired attestations; the published
block is rendered with the same clock function. The
offline report has no gate time: it takes `--now` as given (the block prints
the clock), and the README generator uses the tree-derived clock, the bound
being the gate's check. The floor compares the base's stored baseline numbers
with the numbers of the head evaluated at the head's clock, so it never
compares two clocks of one tree. It counts what the decided count counts (an attestation is current
while its validUntil is later than the clock); the 14-day expiry horizon applies
only to the ALL-window completeness clauses and the "expiring" figure. The
floors protect counts, not which pairs are decided: new coverage in a project
can offset expired coverage there (a stated residual). The
offline report equals the gate when `--now` is that clock (the block prints the
date) and `--additions` is given. In the ALL window an added project is judged
by its own `capturedOn` (snapshot-future, snapshot-stale), not the snapshot's.
Old projects are protected by the floor of the base branch: an old attestation
that expires under a later clock fails the floor, and the fix is to
re-attest, never to edit the floor.

**Disclosure.** When the additions file holds entries the block also lists the
projects with a rule or attestation but no release lines in the snapshot, and
the projects with an attestation reviewed after the evaluation date, so a
project is never silently left out.

**Entry rule for catalogue table projects.** A re-pin may add any project of
the CNCF landscape list whose release lines the gate reads itself (see
*Re-pinning the snapshot*); it does not depend on the project's `attest` member.
An entry in the snapshot says only that the project's release list is known and
dated. For the additions file this remains a policy, not a check the gate
enforces on its own: a catalogue table project is appended there only when its
`attest` member in the project's target file is enabled. Being listed in the
catalogue or in the snapshot says that the project is known, not that it is
tested or safe to upgrade; its upgrade pairs stay unknown until decided. A decided pair
is rule or attestation coverage and is the only kind of pair counted as decided.
The community catalogue stays a separate line and is not merged into the table
projects' numbers.

**Scorecard level L1 is not tested coverage.** For a project that a re-pin
added or refreshed, L1 means that the release list is reproduced from the tags
of the catalogue repository, and it is NOT tested coverage. The level asks only
that the list is at most 14 days old at the as-of date and holds at least two
release lines. A project with fewer than six release lines in the snapshot is
read on every pair of its list (four at most, not five), so its level is
computed on all of them; whether that list is the project's whole history
stays the claim of the snapshot. No rule,
attestation, test or decided upgrade stands behind it.
It is also not the report's `C1` or `Covered` column, which says that the pack
holds at least one valid rule or attestation for the project.

**What the gate holds.** On every change the knowledge gate (a) requires the
pinned snapshot to be byte-identical to the base branch's or a re-pin it
reproduces (see *Re-pinning the snapshot*), (b) regenerates
and validates every entry of the additions file against its committed tag file
with the repository's own offline tag reader, and (c) refuses a change that
removes or renames the additions file or an added project, or changes an
existing entry (compared as the canonical, digest-bound entry: file formatting around an entry may differ, no member of it may). A base without the file is the empty set (the
introducing change is a code change). The file and the `tags/<slug>.tags` files
are allowed in a batch or onboarding change, never in the automatic-merge
paths, and the baseline file is not writable by a bot.

**Provenance, stated plainly.** Regenerating an entry from its tag file proves
that the entry is the reading of that tag file; it does not prove that the tag
file is the upstream tag set. A tag file that leaves out the newest patch
release or line would make undecided pairs look decided. Until a cross-check of
the committed tag set against the upstream final tags exists in the gate, the
measure rests on the owner's review of the tag list in the batch change that
adds an entry. The tag file digest and the entry digest are members of the
signed batch record only once that record carries them (planned, not yet in
force).

## Output

The JSON report holds the schema, evaluation time, window, pack and lines
digests, fleet and priority totals (projects, pairs, A, B, S, G, C1, C3, C5,
`vcPairs`, `vcMean`, `sPairs`), per-family counts, one row per project with its
window and pairs, the projects without lines, and the projects with an entry
expiring within 14 days. The Markdown file is a summary of the same facts.

`rulesInWindow` counts valid rules whose from and to versions both lie in the
window.

## The ALL window and the complete predicate

`--window ALL` measures every release line from the project's `minFrom` (the
first line its extractors read) instead of the last N lines. `--window N`
(N from 2 to 64) and the default of 6 are unchanged: their output is
byte-identical to what earlier versions of the tool wrote, and none of the
members below appears in it. In the ALL window the report carries
`"windowAll": true` instead of `window`, at most 1024 lines per project, and
the extra members below. The window of a project starts at the lowest
`minFrom` of the families it is registered in (`kubernetes.removed_served_gvk`
from line 1.19, `crd.custom_resource_versions` from the `minFrom` of its target
file); a project registered in none uses all its lines and can never be
complete.

Per project, and per family under `familyCounts`:

| Member | Meaning |
|---|---|
| `linesTotal` | Lines of the window. |
| `decided` | Pairs `L(i)` to `L(i+1)` decided by a qualifying attestation. |
| `declaredUnknown` | Pairs with no attestation and a valid declaration (below). |
| `undeclared` | `linesTotal - 1 - decided - declaredUnknown`: pairs nobody has stated anything about. |
| `complete` | True only when every clause below holds. |
| `invalidDeclarations` | Declarations of the project that name a family it is not registered in, a chart-line family, or lines that are not consecutive in the snapshot. |
| `incompleteReasons` | Why `complete` is false, from a closed list (`snapshot-stale`, `snapshot-undated`, `snapshot-future`, `snapshot-truncated`, `snapshot-hole`, `no-registered-family`, `chart-lines-unmapped`, `calendar-lines`, `too-few-lines`, `invalid-declaration`, `undeclared-pairs`, `count-mismatch`). `count-mismatch` is an assertion of the counting itself and is not expected to appear; a gap shows as `undeclared-pairs`. |

At project level a pair is `decided` only when every family the project is
registered in decides it, and `declaredUnknown` when each family that does not
decide it declares it unknown. The `families` list gets the same four counts as
sums over the CNCF projects. `complete` is per project and never part of the
fleet or priority totals; community-catalog projects are reported apart as
before.

### The predicate

`complete` is true for a project only when all of the following hold. It is
computed from the pack and the inputs named on the command line, never from
any other state.

1. Lines. The project is in the lines snapshot; the snapshot has a
   `capturedOn` date that is not in the future and at most 14 days before
   `--now` (counted from midnight of that date); the first line is not later
   than the `minFrom` of any family the project is registered in; the window
   of each family starts exactly at its `minFrom` line (a missing `minFrom`
   line is a hole); inside one major version consecutive lines differ by
   exactly one minor, and a new major follows the previous major and starts at
   `X.0` (anything else is a missing line). Whether the snapshot lists every upstream line is the
   snapshot's claim: the report states the snapshot's date and digest under
   `linesSnapshot` and in the Markdown, and `complete` is relative to it.
2. Pairs. For every family the project is registered in, each pair has an
   attestation for `L(i+1)` whose previous line is `L(i)`, every rule it lists is
   valid and line-wide for the pair (an empty list is allowed), and, for a
   release-scoped family, the attestation's `releases.from` and `releases.to` are
   exactly the snapshot's `releases` of the two lines (the attestation's own list
   is never trusted; a snapshot without `releases` for either line decides
   nothing). Otherwise the pair must carry a valid declaration. A pair into a new
   major version has no previous line, so it needs a declaration.
3. Citations. The attestation and every listed rule cite at least one source
   with a 40-hex commit and a path in it.
4. Evidence. The attestation and every listed rule have basis `mechanical`, name
   the extractor id, version and code digest that this build of the tool ships,
   and are valid for more than 14 days beyond `--now` (a record valid for exactly
   14 days does not count). A `reviewed` record never satisfies this clause.
5. Counts. `undeclared = 0` and `decided + declaredUnknown = linesTotal - 1`,
   with at least two lines, in every family and for the project.

The extractor identity is computed at run time from the sources compiled into
the tool, so an attestation derived by another version of the extractor does
not count until it is derived again.

`helm.values_schema` is registered for the projects that have a chart target,
but its pairs are pairs of chart lines, which the snapshot does not hold, and
no attestation exists for it. Its pairs are always `undeclared` (declarations
for it are ignored and counted as invalid): a project with a chart target is
never complete (`chart-lines-unmapped`). Chart lines are not mapped onto the
project's lines. A project whose snapshot entry has a `scheme` (calendar
lines) is never complete either (`calendar-lines`): it skips months
legitimately, so a gap between two lines cannot be told from a missing line.
Its pairs are still decided, and counted, as for any project.

What `complete` claims: for every pair of consecutive lines of the snapshot in
the window, the pack holds a current, mechanically derived statement of the
rules of the registered families (or a reviewed declaration that the pair cannot
be decided). What it does not claim: that an upgrade is safe, that facts outside
the families are covered, or that the snapshot lists every upstream release.

### Declared unknown

A pair that cannot be decided can be declared unknown with a reason from a
closed list. The declarations are a reviewed file embedded in the tool
(`data/declared-unknown.json` in the package; it declares nothing yet), or the
file given with `--declared`. They are not part of the rule pack. The report
records the digest and the number of records used under `declared`.

```json
{
  "schema": "prufyx.io/coverage-declared-unknown/v1",
  "declarations": [
    {
      "project": "example", "family": "crd.custom_resource_versions",
      "from": "1.2", "to": "1.3", "reason": "blocked:go-defined-crds",
      "note": "short reviewed explanation",
      "declaredAt": "2026-10-01T00:00:00Z", "validUntil": "2026-12-15T00:00:00Z"
    }
  ]
}
```

Reasons: `blocked:go-defined-crds`, `blocked:templated-only`,
`blocked:other-repository`, `frozen:tag-deleted`, `conflict:shared-group`,
`scan:not-clean`. The decoder is strict: unknown members are rejected, records
are sorted by project, family and `from`, a project, family and `from` appear
once, `note` is at most 512 bytes and `validUntil` is after `declaredAt` by at
most 90 days. A bad file refuses the whole report. A declaration counts only
while it is current and valid for more than 14 days beyond `--now`; an
expired one is ignored. `to` must be the next snapshot line after `from`, and
the family must be one the project is registered in; a declaration that is not
is ignored and counted in `invalidDeclarations`, which makes the project
incomplete. A declaration never replaces an attestation: it only fills a pair
that has none.

### `--complete`

`--complete` implies the ALL window and prints the projects whose `complete` is
true, one slug per line, sorted. When there are none the output is empty and the
exit code is 0. It cannot be combined with `--window N`, `--json-out` or
`--md-out` (usage error, exit code 2); `--declared` needs `--window ALL` or
`--complete`.
