# Evidence repin

`prufyx-maintainer evidence repin` is a maintainer tool that checks, for every
source cited by the shipped rule packs, whether the cited upstream content has
changed since the commit the rule pinned. It is deterministic, uses no model,
reads the rule packs and public GitHub data (or a local mirror of it, see
below), and writes a worklist (and an optional resumable state file), plus a separate renewed chart-source table when `--chart-sources` and `--chart-sources-out` are supplied. It never edits a rule pack, a review record, or the input chart-source table in place,
and it never makes or alters a compatibility claim.

```sh
prufyx-maintainer evidence repin --state "$PWD/state" --output "$PWD/worklist.json"
```

Set `GITHUB_TOKEN` (or `GH_TOKEN`) to raise GitHub's API rate limit; the token
is never logged or written. Re-run with the same `--state` to resume after a
rate limit.

On the first API HTTP 403 or 429 response, stderr reports its numeric status and
bounded, normalized rate-limit metadata when available. Missing or invalid
metadata is `UNKNOWN`. This diagnostic contains no URLs, credentials or response
bodies and does not change classification, retry or stop behavior.

## Sources: `--source http|mirror`

By default repin asks GitHub (`--source http`). With `--source mirror` it reads
tags, release metadata and file bytes only from a local mirror made by
`prufyx-maintainer factory mirror`, and makes no network request of any kind:

```sh
prufyx-maintainer evidence repin --source mirror --mirror-state "$PWD/mirror-state" \
  --wants-out "$PWD/wants.json" --output "$PWD/worklist.json"
```

The classification code is the same for both sources, so the same repositories,
tags and files classify identically either way. The mirror source recomputes
everything on each run (it is offline, so that is cheap) and does not use
`--state`.

What the mirror cannot answer is `PENDING`, never "unchanged". The citation's
`detail` says why:

| Situation | Result |
|---|---|
| A cited file's contents are not materialized in the mirror (the mirror never downloads on demand) or the commit is not in the mirror | `PENDING`, with a note to add the file to the mirror's wants |
| The repository has an unacknowledged alarm (a tag moved or vanished) | `PENDING` for every citation of the repository: nothing is compared against tags that may have been rewritten, until a person acknowledges the alarm with `factory ack` |
| The repository is not in the mirror | `PENDING` |
| Release metadata is unknown (the mirror had no GitHub credential), stale, or missing | `PENDING` for the repository |
| Release metadata is known but the mirror cut the list short | The newest release is still used, but no release line is derived: citations keep the latest-release baseline and `baselineNote` says the line scan is incomplete |

A repository with a complete, known, empty release list falls back to its tags
exactly as over HTTP (`tag_fallback`, never batch-attestable). With the mirror,
that fallback considers every recorded tag rather than the first page GitHub
returns. In release-line mode such a repository's citations are compared on a
tag line (see "Repositories without GitHub Releases" below), derived from the
mirror's recorded tags exactly as over HTTP from the live ref listing.

### `--fail-on-missing`

A mirror run exits 0 when files are missing from the mirror: the worklist is
complete in the sense that matters (missing files are `PENDING`, never
"unchanged") and the wants file is the signal. A script that must stop on an
incomplete run passes `--fail-on-missing`; the run then exits 3 after writing the
worklist and the wants file. The flag changes only the exit code (0 stays 0 when
nothing is missing, and exit 2 stays a rejection). It belongs to `--source
mirror` and is refused with `--source http`, as `--mirror-state` and `--wants-out`
are.

### Getting the files into the mirror: a two-step flow

Which commit a citation is compared with (the newest release, or the newest on
its release line) is only known once the mirror has the repository's tags and
releases, so the files to materialize cannot be listed from the rule packs
alone. The flow is:

1. `factory mirror --registry ... --state DIR` (refs, tags, releases).
2. `evidence repin --source mirror --mirror-state DIR --wants-out wants.json ...`
   lists in `wants.json` every file it could not read, at both the pinned and
   the baseline commit (the file at the pinned commit of the same path is
   requested in the same round, so one more round is enough). The file has the
   shape `factory mirror --wants` reads and is deterministic. It is empty when
   nothing is missing.
3. `factory mirror --registry ... --state DIR --wants wants.json` materializes
   them.
4. Run repin again. Steps 2 to 4 are only needed for files not yet in the
   mirror; once a warm mirror holds them, repin needs no further step.

(`factory registry derive --wants-out` still lists the pinned files only,
which is all that can be known before the first mirror run.)

### Freshness comes from the mirror

A worklist built from a mirror that was last refreshed days ago must not look as
fresh as the moment it was built. For `--source mirror`:

* every repository carries `source: "mirror"`, `mirrorCheckedAt` (the mirror's
  last successful look at the repository's refs; if its last check failed, the
  time its refs last changed) and `mirrorReleasesAt` (the last successful
  revalidation of its release metadata);
* `resolvedAt` of a repository and of each release line is the older of those
  two times (never later than the run), so `summary.oldestResolvedAt` is the
  mirror's age;
* a repository, line or classified citation older than `--max-age` is marked
  `stale`;
* the worklist records `source` (also in `scope.source`) and `mirror`
  (`indexUpdatedAt`, `indexDigest`) to identify the mirror snapshot used.

`evidence reattest` applies its 72-hour freshness bound to that time: it takes
the oldest of `resolvedAt`, `mirrorCheckedAt` and `mirrorReleasesAt` of a
repository or line whose `source` is `mirror`, and treats a missing or
unparsable time, or an unknown `source`, as stale.

## Classes

Each citation is compared against a baseline commit (see below) and gets one
class:

| Class | Meaning |
|---|---|
| `NO_NEW_RELEASE` | The baseline commit is the citation's own pinned commit. |
| `FILE_IDENTICAL` | The whole file at the baseline commit is byte-identical to the recorded `contentDigest` (a whole-file sha256). |
| `SPAN_IDENTICAL` | The file changed, but the cited lines are byte-identical at the same line range. |
| `SPAN_MOVED` | The cited bytes appear at a different line range. |
| `CONTENT_CHANGED` | The path exists and the cited bytes are gone. |
| `PATH_GONE` | The path does not exist at the baseline commit. |
| `CORPUS_DIGEST_MISMATCH` | The file at the citation's own pinned commit does not hash to the recorded `contentDigest`; an integrity finding, not drift. |
| `NO_RELEASE_BASELINE` | Terminal: the citation's repository definitively publishes no GitHub Releases and no tags (typically a website or docs repository), so there is nothing to compare against. See below. |
| `PENDING` | Not resolved this run (rate limit, transport error, unresolved baseline); retried on the next run. |

Only `NO_NEW_RELEASE`, `FILE_IDENTICAL` and `SPAN_IDENTICAL` can make a rule
eligible for batch renewal in either mode, and a `SPAN_MOVED` citation that
carries a `movedTo` record (below) can make it eligible in a human statement
(see [evidence-reattestation.md](evidence-reattestation.md)). The other classes,
and a `SPAN_MOVED` citation without `movedTo`, need a human reviewer.

### `SPAN_MOVED` and `movedTo`

A `SPAN_MOVED` citation records where the bytes went, `movedTo`
(`commit`, `path`, `startLine`, `endLine`, `contentDigest`), only when every
guard below holds. A failed guard leaves the class `SPAN_MOVED` with no
`movedTo`, and the rule stays for a human:

- **Unique.** The cited bytes occur exactly once in the new file, counted
  both at line boundaries (every start line, overlapping windows included, so
  a periodic span counts as often as it can start) and as bytes anywhere in
  the file. The comparison is byte-exact: carriage returns and trailing
  whitespace are never normalised.
- **Large enough.** At least two non-blank lines and at least 40 bytes.
- **Same surroundings.** The three non-blank lines before and after the span
  are byte-identical to the old file's, or the span is at the start or end of
  the file in both.
- **Near.** The first line moved by at most 200 lines.
- **Order kept.** The order of the rule's other cited spans of the same file
  is the same as before.
- **Not into a comment or string.** The span and its surroundings carry the
  same comment markers as before, and the text before the span leaves the same
  block comments, triple-quoted strings, backtick strings and fences open as
  the text before the old place did.
- **The line head, same path.** The comparison commit is the newest release of
  the pinned tag's own release line (`release_line` or `tag_line`, with later
  releases on the line, fresh, resolved from Releases or git tags), never the
  latest-release or an owner-chosen baseline, and the path is the cited path.

`contentDigest` is the whole-file digest of the new file, like a source's
`contentDigest`, recomputed from the fetched bytes. `--moved-blobs-dir DIR`
(a new directory) writes the old and new file of every recorded move, one file
per hex digest, for `evidence reattest prepare|verify --moved-blobs-dir`.

Repin also classifies the citations of a pack's line attestations and
upgrade-path policies. Their `ruleId` is the record ID (`line-attestation.…`
or `path-policy.…`, see
[evidence-reattestation.md](evidence-reattestation.md#line-attestations-and-path-policies))
and their `project` is `line-attestations` or `path-policies`. A pack whose
attestation or policy section does not parse, or whose top-level member names
are not exact, is refused.

### `NO_RELEASE_BASELINE` versus `PENDING`

`PENDING` means the answer is not known yet and a later run can supply it;
it blocks batch renewal of the whole pack. `NO_RELEASE_BASELINE` means the
answer is known and is "there is no release or tag to compare against". It is
recorded only when, for that repository, the Releases list request and the
tags list request (the fallback described under Baselines) each returned a
success status with a JSON array holding no entry. The first page of either
list is conclusive, so an empty first page is an empty list. Anything else
stays `PENDING`: a 404, a rate limit (403 or 429), any other error status, a
transport error, a body that is not a JSON array, a Releases list holding only
drafts and pre-releases, or a tag that exists but does not resolve to a commit.

The repository's resolution in the worklist's `repos` list then has status
`NO_RELEASES_OR_TAGS` and a `determination` object
(`{"releasesListEmpty": true, "tagsListEmpty": true}`), and each of its
citations carries class `NO_RELEASE_BASELINE` with a `detail` stating how it
was determined. The class is never resumed from the state file: it is derived
from the repository's current resolution on every run, so a repository that
later publishes a release is compared against it. It counts as classified (not
pending) in the summary, so it also counts in the denominator of
`batchAttestableFraction`. It is never batch-attestable: the rules that cite
it need individual review or expire.

## Baselines: `--baseline release-line|latest`

Many rules describe a fixed historical version pair (for example `1.24` to
`1.25`) and cite files at a tag of that release line. Comparing such a citation
with the repository's newest release, which is usually on a different line,
reports "changed" for changes that do not bear on the pair. The relevant
question for a pinned pair is whether the cited content changed in later
releases of the same line (patch releases and errata).

* `--baseline release-line` (the default) compares a citation with the newest
  GitHub Release on the release line of its pinned tag when that line can be
  proven, and with the repository's most recent release otherwise.
* `--baseline latest` compares every citation with the repository's latest
  release under the rule below (or, for a repository with no Releases, its
  latest tag, marked `tag_fallback`).

### The "latest" rule (the same for `--source http` and `--source mirror`)

One function chooses the latest release for both sources, so the two cannot
pick different baselines from the same data:

* Drafts and pre-releases are never candidates.
* Only tags with no prefix, `v` or `go`, followed by `MAJOR.MINOR.PATCH` and
  nothing after it (a strict version), compete. The highest version wins, so
  `v1.10.0` is newer than `v1.9.0` and a backport such as `v1.7.36` published
  after `v2.4.1` does not displace it.
* The rule never guesses. A repository is **ambiguous** when strict tags carry
  a prefix other than none, `v` or `go` (a chart, SDK or API tag), or more than
  one prefix, or when no release has a strict version, or when any non-strict
  release (calendar tags such as `2025.1.0`, or two-part tags) is newer
  (higher release id) than the oldest strict one, so the project has moved to
  another tag scheme, even if a later maintenance release on the old scheme
  exists. Its baseline is not chosen: the repository is
  `PENDING_AMBIGUOUS_LATEST` and every citation that needs the latest baseline
  is `PENDING` with the reason in its detail, for a human to decide. In
  release-line mode a citation whose release line is proven still uses that
  line.
* For the tags fallback only strict-version tags count, under the same
  ambiguity rule; tags such as `weekly.2012-03-27` or `release.r60.3` never do.
  A repository with no such tag has no baseline and stays `PENDING`.
* The order in which a source lists releases or tags plays no part. The whole
  release list is read once per run, in pages of 20 (at most 100 pages, that
  is the 2000 newest releases), and shared by the latest rule and the release
  lines; a list cut by that bound is marked `releaseListTruncated` on the
  repository. The whole tags list is read in pages of 100 (at most 50 pages; a
  longer list is not trusted).

The prefix rule lives in `latestrelease.AmbiguousPrefixes`
(`cli/internal/maintainer/latestrelease`); code that derives versions from tags
uses it rather than its own definition.

The rule is recorded in the worklist limitations.

### Owner baseline choice: `--baselines`

The rule above stays strict. Where it refuses, the owner may decide, for one
repository, which tag its citations are compared with. The decision is a
reviewed file, `cli/knowledge/repin-baselines.json`:

```json
{
  "entries": [
    {
      "approval": "pr-15",
      "commit": "<40 lowercase hex digits>",
      "decidedAt": "2026-10-05T10:00:00Z",
      "reason": "why this tag is the baseline",
      "repository": "owner/repo",
      "tag": "v1.2.3"
    }
  ],
  "schema": "prufyx.io/repin-baselines/v1"
}
```

The file is strict: no other member, entries sorted by repository, one entry
per repository (names are case-insensitive), `commit` the exact commit the tag
must resolve to, `approval` the candidate id of the owner approval that admitted
the entry. `evidence repin --baselines FILE` reads it. A repository that would
be `PENDING_AMBIGUOUS_LATEST` and has an entry uses the chosen tag **only if the
tag exists and resolves (peeling an annotated tag) to exactly the recorded
commit**. A tag that moved, was deleted or never existed, or an entry that
records another commit, leaves the repository pending and says why in the
repository and citation detail (`owner baseline <tag> refused: ...`). The
repository status stays `PENDING_AMBIGUOUS_LATEST`; the verified choice is
recorded as `ownerBaseline` (`tag`, `commit`, `entryDigest`) on the repository.

The choice only fills in where a citation would otherwise be pending: in
release-line mode a citation whose release line is proven still uses its line.
Every other citation of that repository is compared with the chosen tag's
commit and records `baseline: "owner_choice"`, `baselineTag`, and
`baselineEntryDigest` (sha256 of the entry's canonical JSON: keys sorted,
two-space indent, one final newline). The worklist records `baselinesDigest`
(sha256 of the file) and `summary.ownerBaselines`. A stored classification made
on a choice is not resumed once the choice no longer holds.

Who may change the file, and what a renewal needs, is in
[evidence-reattestation.md](evidence-reattestation.md#owner-baseline-choice) and
[knowledge-gate.md](knowledge-gate.md#owner-baseline-choices).

### Why release-line is the default, and what it does not cover

A release-line comparison is not strictly "never weaker" than a latest
comparison: a change on a newer release line is not visible to it. That is
intended, because a rule bound to a fixed pair makes a claim about those
versions only. The default is safe for such rules because the line baseline
is only used when it is proven, every use is recorded, and a batch renewal
that relies on it carries extra checks. Use `--baseline latest` when you want
to see every change to a cited file on any line, for example when reviewing a
rule whose claim is meant to hold for "this version and later". The worklist
records the requested mode (`scope.baseline`) and each citation records the
baseline it actually used, so the two kinds of result are never confused.

### How the line is derived

1. **Pinned tag.** The line comes from the citation's pinned commit, never
   from a name. Version-looking tokens in the source id, rule id and rule
   subject only suggest candidate release tags. A candidate is accepted only
   when that tag, among the repository's published GitHub Releases, resolves
   to exactly the citation's pinned commit. A wrong hint can only cause a
   missed derivation.
2. **Strict tag grammar.** The pinned tag must be a conservative prefix
   followed by exactly `MAJOR.MINOR.PATCH`: no prefix, `v`, or word segments
   ending in `-`, `_` or `/` optionally followed by `v` (for example
   `release-1.2.3`, `release-v1.2.3`, `api/v1.2.3`, `knative-v1.23.0`). Pre-release
   or build suffixes, four components, zero-padded numbers, calendar-style
   versions and anything else do not derive a line.
3. **Line members.** The line is `MAJOR.MINOR` under the pinned tag's exact
   prefix. Its newest release is the highest patch among non-draft,
   non-pre-release GitHub Releases with that prefix and line, found by
   scanning the repository's complete Releases list.
4. **Ambiguity falls back.** The citation keeps the latest baseline when the
   pinned commit has no proven release tag, when the repository publishes no
   Releases (a tags-only repository may get a tag line instead, see below), when the Releases
   list is too long to scan completely, when the pinned tag is not a published
   release, when the same numeric line is released under more than one prefix,
   or when any release on the line has a tag the strict grammar rejects.
   A release whose tag names a pre-release of the line is skipped even when
   GitHub does not flag it as a pre-release. A pre-release suffix is one of
   the whole words `alpha`, `beta`, `rc`, `pre`, `preview` or `dev`, in any
   case, optionally after `-` or `.`, followed only by numbers (for example
   `v1.30.0-rc1`, `v2.10.17-RC.1`, `v1.9.0-dev-20250601`). Any other suffix
   (`-hotfix-1`, `-binary`, `-prebuilt`, `-rc1-hotfix`, `-devsecfix`) still
   makes the line ambiguous.
   If the scan is cut short by a rate limit or an error, the citation stays
   `PENDING` rather than falling back silently.

### Repositories without GitHub Releases: tag lines

A repository that publishes no usable GitHub Releases (its newest release
came from the tags fallback, for example `golang/go`) has no Releases list to
prove a line from. In release-line mode its citations are compared on a
**tag line** instead, recorded as `baseline: tag_line`:

1. **Ref listing.** Repin reads the repository's complete list of tags and
   branch heads, the data `git ls-remote https://github.com/<owner>/<repo>.git`
   prints, once per repository and run (over HTTP from github.com, with no
   credentials; with `--source mirror` from the mirror's recorded tags). An
   annotated tag counts as its peeled commit, a lightweight tag as its own
   object. A malformed or oversized listing derives nothing; a listing that
   cannot be fetched leaves the citation `PENDING`.
2. **One version prefix per repository.** Only tags with no prefix, `v` or
   `go` may carry versions (any tag ending in `MAJOR.MINOR.PATCH` counts), and
   only one of the three. A repository that also tags versions under another
   prefix (`helm-chart-5.0.0`, `sdk/go/v2.0.0`, `spec-v1.0.0`) or under two of
   them (`v1.2.0` and `2024.10.15`) gets no tag line.
3. **Pinned tag.** The pinned commit must be exactly the commit of a release
   tag: the strict grammar above, whose prefix may also be one bare lowercase
   word (`go1.21.4`). A pin with no tag, a pin that is only a branch head, a
   pin carrying only pre-release tags, and a pin carrying two release tags or
   tags of two lines derive nothing. Branches never name a line and are never
   compared with: a line that has a release branch but no release tag has no
   tag line.
4. **Line members.** Every tag on the pinned tag's numeric line is
   classified. Release tags with the pinned prefix are members; recognised
   pre-releases (as above, and Go's `go1.26rc1` form) are ignored and listed
   in the line record. The same numeric line under a second prefix (also in a
   tag that is not a release, such as `1.2.9-hotfix` next to `v1.2.3`), a
   zero-padded number on the line (`v1.02.9`), or any other tag on the line
   (`v1.9.0-hotfix-1`, `v2.10.27-binary`, `v1.2.4-prebuilt`, a four-part
   version, a bare `go1.20`) makes the line unusable: a release this code
   cannot order might be newer than the head it would pick. Tags on other
   lines, and tags that are not versions at all, are ignored.
5. **Compared tag.** The highest `PATCH` among the members. It always has the
   pinned tag's prefix and line and is never older than the pinned tag. The
   ref listing cannot tell a commit from a tree or blob, so the compared tag
   is also resolved through the GitHub tag API (one or two requests per line,
   peeling an annotated tag): it must resolve to a commit, and to the same
   commit the listing names, or the line is unusable. If that lookup fails
   (for example a rate limit) the citation stays `PENDING`.

The line record's `tagsDigest` is recorded for audit; nothing verifies it. A
tag moved between the run that prepared a renewal and the gate's independent
run changes the compared tag or commit and is caught there; a tag moved before
both runs is not detectable from tags alone, as with Releases lines.

When no tag line can be used the citation keeps the tags fallback
(`baseline: latest`, `resolution: tag_fallback`) and `baselineNote` gives the
reason. A tag-line citation carries no `tag_fallback` marker, because the
compared commit is the line's newest release tag, not the fallback's tag.
`--baseline latest` is unchanged.

### What the worklist records

The worklist schema is `prufyx.io/evidence-repin-worklist/v2` (the earlier `v1`
shape is still parsed by `evidence reattest`, which treats a citation without a
baseline as a latest-release comparison). Renewal requires the compared tag
and commit to match a fresh usable repository resolution. A legacy worklist
without the compared tag must be regenerated. A failed repository refresh
leaves cached comparisons pending or stale; its attempt timestamp cannot
authorize renewal, including when a previously saved worklist is supplied
directly to human reattestation. Release-line and verified owner-choice
comparisons retain their respective binding checks. Future resolution times
are refused. Each citation
carries:

| Field | Meaning |
|---|---|
| `baselineMode` | The requested mode, `release-line` or `latest`. |
| `baseline` | The baseline actually used, `release_line`, `tag_line`, `owner_choice` or `latest`. |
| `baselineTag` | The release tag whose commit was compared (`newCommit`). |
| `baselineLine` | The `MAJOR.MINOR` line, for `release_line` and `tag_line`. |
| `pinnedTag` | The release tag proven to point at `oldCommit`, for `release_line` and `tag_line`. |
| `lineStatus` | For `release_line` and `tag_line`: `pinned_is_latest` when the pinned tag is itself the newest release of its line (the line can no longer change, so the comparison is trivially unchanged), otherwise `later_releases_on_line`. Recorded for downstream policy; eligibility does not depend on it. |
| `baselineNote` | Why a release-line request used `latest` instead. |
| `baselineEntryDigest` | For `owner_choice`: the digest of the baseline file entry that chose `baselineTag`. |
| `observedDigest`, `observedSize` | For `CORPUS_DIGEST_MISMATCH` only: the digest and byte size of the file actually served at the citation's own pinned commit. |

The top-level `lines` list holds one resolution per release line a baseline
relies on (`owner`, `repo`, `prefix`, `line`, `tag`, `commit`, `resolvedAt`),
and `summary.baselineDistribution` counts citations by baseline. A tag line's
record also has `basis: "git_tags"`, `tagsDigest` (SHA-256 of the line's
release tags and their commits, one `<tag> <commit>` line each, sorted by tag),
`ignoredTags` (up to 20 pre-release tags on the line, each with its reason) and
`ignoredTagCount`. A record without `basis` was proven from GitHub Releases. The state
file schema is `prufyx.io/evidence-repin-state/v2`; a `v1` state keeps its
repository resolutions and recomputes citation results.

### Limits to keep in mind

* Corrections published only on later release lines are not seen in
  release-line mode. This matters most for `pinned_is_latest` citations: the
  line is closed, so the result stays unchanged even if a later line corrects
  the cited content. Use `--baseline latest` to see such changes.

* A line baseline compares the pinned commit with the line's newest release
  only; a change made and reverted between two releases of the line is not
  visible, exactly as with the latest baseline.
* Pinned tags and lines are only as good as the repository's tag naming. A
  monorepo that tags independent modules under different prefixes on the same
  numeric line is treated as ambiguous and falls back.
* The unit of comparison is still the cited file at a whole-repository commit;
  a change released only under a different tag prefix is not seen.

## Chart-source table (`--chart-sources`, `--chart-sources-out`, `--pinned-lines`)

With `--chart-sources` the command also evaluates the reviewed chart-source
table, `cli/internal/chartidentity/data/chart-sources.json`, and writes the
renewed table to `--chart-sources-out`, a separate path: the input file is never
edited in place. The baseline must be `release-line`. The pinned release lines
come from `--pinned-lines` (default: the pinned coverage lines).

A row names no release line of its own. Its line is the line of the published
final release that is proven to point at the cited commit, bounded to the lines
the pinned release lines hold for the project. A row is renewed only when it is
active, no source of its project or repository carries a digest mismatch, and
every cited line span is byte-identical at a strictly newer patch release of that
line. The renewal rewrites only the revision, the url and the content digest
of the renewed sources and the `reviewedAt` and `validUntil` of the renewed
rows; the lease is 90 days. No row is added, removed or reordered, and no line
span changes.

Every other row stays byte-identical: a withdrawn row, a project with no line in
the pinned release lines, a span that moved, changed or is gone, a line whose
newest release is the pinned one, a rate limit or a missing page. Each is
recorded in `worklist.chartSources` with its reason, and the command prints one
line for it with the repository, the chart, the reason and the unchanged
`validUntil`. The exit code does not change. The fields of the rule-pack
worklist are unchanged by this option.
