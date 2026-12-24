# Releasing a pre-release

This is the maintainer procedure for cutting a Prufyx pre-release tag, and the
procedure for a user to verify the result. It describes what
`.github/workflows/release.yml` does at the time of writing; if the workflow and
this page disagree, the workflow is authoritative and this page is a bug.

A pre-release is a candidate build. It is not a signed compatibility statement
(see [`candidateOnly`](#what-candidateonly-and-unpinned-mean) below).

## Tag name

Tags must match `v<major>.<minor>.<patch>[-<prerelease>]`, for example
`v0.0.1-alpha.1`; build metadata (`+...`) is refused, and a pre-release part
starts with a letter or digit. The workflow triggers on any tag starting with
`v`, and `scripts/action/install.sh` accepts only that shape. Do not reuse a
tag that was ever pushed, even if its release was deleted: the tag, the
attestation and the `SHA256SUMS` of a version must stay one-to-one.

## Cutting a pre-release tag

1. Decide the commit. It must be on `main`, merged through the normal pull
   request flow, with CI green on that exact commit. The workflow refuses a
   tagged commit that is not on the first-parent line of `origin/main`. This is
   defense in depth only: the tagged commit carries its own copy of the
   workflow, so the real boundary is a repository tag ruleset on `refs/tags/v*`
   (only the owner may create such tags).
2. In the cut pull request, first run `release-docs regen --root .. --mode
   unreleased --release-blocks` (see [Regenerating what the check
   compares](#regenerating-what-the-check-compares)): data merges leave the
   generated blocks of the unreleased notes and CHANGELOG entry stale. Then run
   `release-docs check --root .. --mode unreleased` **without**
   `--blocks-base`, which requires every block to be current. Do not push a tag
   while another pull request that touches release notes or `CHANGELOG.md` is
   open for merge, and whoever merges one re-reads the tags of the canonical
   repository first.

   Generate the CHANGELOG entry and the release notes from the tree diff, in
   a normal pull request, before tagging. Both state exactly what the release
   adds since the previous tag: projects added to the catalogue, rules per
   project, line attestations and Kubernetes minors, owner-approved onboarding
   batches, the README coverage figures (A+B, S, G) and the merged pull
   requests. Nobody types these figures; the maintainer subcommand computes
   them from the data files of the two revisions (`rules.json` of the CNCF and
   community packs, the generated support inventory and `cli/knowledge/onboarding`)
   and evaluates no rule. The coverage figures and the per-project comparison
   come from two counts files, not from the README text:
   `cli/docs/generated/coverage-counts.json` of the described tree and the one
   committed at the previous tag. Regenerate the counts file of the described
   tree first (`prufyx-maintainer coverage readme --json-out FILE`, to a new
   file, then replace the committed copy) and commit it together with the README block it
   was generated with. The notes name the previous release as tag, commit and
   counts sha256; `--previous-counts-sha256` is the sha256 of
   `git show <prev>:cli/docs/generated/coverage-counts.json`, and the command
   fails when the bytes differ, when the file is missing, or when its schema is
   neither `prufyx.io/coverage-readme-counts/v2` nor the older `v1`, which stays readable. The one exception is
   `v0.1.0-beta.0`, which predates the counts file: its counts are the committed
   `cli/docs/generated/coverage-counts-v0.1.0-beta.0.json`, pinned by a sha256
   constant in the code (computed once from the beta.0 rules and packs with the
   pinned release-line data of the current tree). Freeze data merges first, then, with `<prev>` the
   previous tag, `<prev-sha>` that sha256 and `<head>` the `main` commit that holds the last data merge:

   ```sh
   cd cli
   go run ./cmd/prufyx-maintainer release-notes --repo .. --from <prev> --previous-counts-sha256 <prev-sha> --to <head> --to-label <tag> --level 4 --into ../CHANGELOG.md --changelog-section Unreleased
   go run ./cmd/prufyx-maintainer release-notes --repo .. --from <prev> --previous-counts-sha256 <prev-sha> --to <head> --to-label <tag> --into docs/release-notes-<tag>.md
   ```

   For the second command, first create `docs/release-notes-<tag>.md` with the
   hand-written text and an empty marker pair. `--into` rewrites only the text between the
   `<!-- release-notes:begin -->` and `<!-- release-notes:end -->` lines of the
   file and refuses a file without exactly one such pair.
   Add `--omit-merged-prs` to omit the pull request list while retaining the
   generated data comparison. Use the same option with `--check`.
   For `CHANGELOG.md`, first run `scripts/changelog-assemble.sh` from the repository root: it moves
   the `changelog.d/` fragments into `CHANGELOG.md` below the generated block
   and deletes them (`--check` only validates). The new section headings land above the hand-written
   ones of the same name; merge duplicate headings by hand. Then rename `## [Unreleased]` to `## [<version>] - <date>`, keep the generated
   block, and open a new `## [Unreleased]` section with its own marker pair.
   The release notes file is `cli/docs/release-notes-<tag>.md`: hand-written
   text above the marker pair (what the build is, its limits; see
   `release-notes-v0.0.1-alpha.1.md`) and the generated block inside it. The
   workflow uses this file as the draft release text and fails before building
   anything if it is missing. The generator prints counts and lists only: it
   does not say a project is safe, a catalogued project is not tested
   coverage, and decided is not safe. Do not add claims to the generated block;
   add them above the markers, from the same commands, or not at all. Read the
   result before merging. The generator never prints `n/a`: a missing counts
   file, a wrong sha256 or an unknown schema stops it.

   After the pull request merges, tag the merge commit. Before the tag push,
   run both commands again with `--to <tagged commit>` and the same `--to-label` (using
   `--changelog-section <version>` for the renamed CHANGELOG section); `git diff` must show
   only the commit hash in the first line of each generated block. Any other
   difference means a data file changed after the freeze: commit the
   regenerated files in a new pull request and tag after it.
3. Check the embedded rule expiry dates against the planned publication date.
   After a rule expires its verdict is `UNKNOWN` by design, so a release
   published shortly before an expiry date ships rules that are about to lapse.
4. Before the first tag push, the owner creates the GitHub environment
   `release`. Settings > Environments > New environment > `release`, then:

   - Required reviewers: the owner (1 reviewer).
   - Leave "Prevent self-review" OFF. The owner pushes the tag, so with it ON
     nobody could approve the run.
   - Deployment branches and tags: Selected branches and tags. Add a rule
     with Ref type Tag and pattern `v*`.
   - No secrets and no variables.

   Create the environment before the first run. If it does not exist, GitHub
   creates the referenced environment automatically with no protection rules,
   and the approval gate does not exist.
5. Check out that commit with a clean tree. Before the tag exists, the strict
   check must pass on it (it fails while any generated block is stale):

   ```sh
   git fetch --tags origin main
   git checkout --detach <full-40-character-commit>
   (cd cli && go run ./cmd/prufyx-maintainer release-docs check --root .. --mode unreleased)
   ```

   Then create the annotated tag locally, run the `cut` check on it, and push
   only the tag, and only when that check passed. If it fails, delete the local
   tag, fix the tree in a pull request and start this step again.

   ```sh
   git tag -a v0.0.1-alpha.1 <full-40-character-commit> -m "v0.0.1-alpha.1"
   (cd cli && go run ./cmd/prufyx-maintainer release-docs check --root .. --mode cut --tag v0.0.1-alpha.1 --previous <prev> --deny-file <names> --site-counts <site copy>) &&
   git push origin v0.0.1-alpha.1
   ```

6. Watch the `Release` workflow. The "Checksums and provenance" job waits for
   the owner's approval. Approve it within 7 days of the tag push: the build
   artifacts are kept 7 days (`retention-days: 7` in `release.yml`), and after
   that the run fails and the tag must be redone. When the run succeeds it
   leaves a **draft** GitHub release. Nothing is public until a maintainer
   publishes the draft.
7. Before publishing, download the draft's assets and run the verification
   steps below against them. A tag with a hyphen (`-alpha.1`) is created as a
   pre-release by the workflow; keep that flag when publishing.
8. Publish the draft. Then run the verification once more from the public
   download URLs, and run `scripts/action/install.sh` through the composite
   action with `version: <tag>` on a throwaway repository.

A tag cannot be edited after it has been published: if something is wrong,
delete the draft, leave the tag as burned, and cut the next prerelease number.

## The release docs gate

`prufyx-maintainer release-docs check` proves that the generated coverage text
of a tree is what the generator writes and that no hand-typed number or
coverage claim sits around it. It reads files and git objects only. It fails
closed: any unreadable file, missing marker, unknown schema or unresolvable tag
is a finding, every finding fails, and there is no warning mode. The exit code
is the lowest failed class: 2 usage, 10 README block, 11 counts file, 12 notes,
13 CHANGELOG, 14 site copy, 15 previous release, 16 prose numbers, 17 deny
list, 18 labels, 19 tag binding, 20 blocks base.

```sh
cd cli
go run ./cmd/prufyx-maintainer release-docs check --root .. --mode unreleased
go run ./cmd/prufyx-maintainer release-docs check --root .. --mode unreleased --blocks-base <40-digit base commit>
go run ./cmd/prufyx-maintainer release-docs check --root .. --mode release --tag <tag> --previous <prev> --deny-file <names>
go run ./cmd/prufyx-maintainer release-docs check --root .. --mode cut --tag <tag> --previous <prev> --deny-file <names> --site-counts <site copy>
```

Modes:

- `unreleased` (CI, and `make check` in `cli/`): the README generated regions
  and the counts file equal their regeneration, and every
  `cli/docs/release-notes-<tag>.md` whose tag has no git tag yet is checked
  against the current tree: its block, the matching CHANGELOG entry, the
  labels, the prose and the deny list. A notes file without its markers fails.
  The previous release is the one the notes name; its counts come from its own
  tag. The vendor and model name list is read when `--deny-file` is given (CI
  passes the repository variable `RELEASE_DENY_NAMES` when it is set); when it
  is not given only that list is skipped and the output says so.
  Without `--blocks-base` (the default, also of `make check`) every checked
  block must equal its regeneration. CI passes `--blocks-base` (see [Stale
  blocks between releases](#stale-blocks-between-releases)).
- `release` (the `release-docs-gate` job of `release.yml`): everything above
  for `--tag`, plus: the checkout is the tagged commit with no modified tracked
  file, the previous release is strictly lower and an ancestor, the first
  heading of the notes and the README status line name the tag, and
  `CHANGELOG.md` has exactly one `## [<version>]` heading. `--deny-file` is
  mandatory. Every other job of the release workflow needs this job.
- `cut` is `release` plus a mandatory `--site-counts FILE`: the site's copy of
  `coverage-counts.json` must equal the committed file byte for byte. The site
  is a private tree, so the release manager runs `cut` before the tag is pushed
  and supplies that copy; the public release job cannot see it. The site copy
  is therefore checked at cut time by the release manager, not in CI.

What is checked. The previous counts are never read from the notes under test:
they come from the previous tag's own committed counts file (sha256 computed by
the check) or, for `v0.1.0-beta.0`, from the pinned bootstrap file and the
sha256 constant in the code. The notes are regenerated with
`--omit-merged-prs`, so generate them that way. Integers outside the generated
blocks are refused: every integer in a notes file, and every integer on a line
of `README.md` or of the `CHANGELOG.md` sections under check (Unreleased and the
entries being released) that contains one of `project`, `pair`, `version`,
`coverage`, `covered`, `decided`, `catalog` (case-insensitive). Allowed:
semantic versions, ISO dates, list indexes, `v`-prefixed versions, the digits of
a label such as `beta.0`, and, on README and CHANGELOG lines, dotted versions
such as `1.30`, exit codes, sizes with a unit and the content of an inline code
span. Fenced code in README and CHANGELOG is not prose. The phrases
`production-supported`, `all CNCF`, `full coverage`, `fully covered`,
`complete coverage`, `SAFE`, and a project count that says it is covered or
supported without one of the labels `catalogued`, `rule-decided`,
`attestation-only` or `gap` in the same sentence are refused everywhere in these
texts, inside the generated blocks too. The names of vendors and models are
refused from the `--deny-file` list (one name per line, whole words,
case-insensitive).

The `[Unreleased]` entry of `CHANGELOG.md` is never regenerated, so in every
mode its marker pair, when present, must be single and hold only white space.

Every rendered block is also refused, in all modes and by `regen`, when it
contains `<`, `](`, a control or invisible character other than a line break, or
a line that starts a `## ` heading.

The check proves that the tree is consistent with its generator; it does not
prove the generator right.

### Stale blocks between releases

A data change must keep the README generated regions and the counts file
current. It does not have to rewrite the release notes or the CHANGELOG.
`--blocks-base <commit>` (unreleased mode only) allows that and nothing else
about the blocks: the generated block of an unpublished notes file, and of its
CHANGELOG entry, passes when it equals the regeneration **or** is byte for byte
the block that file or entry has at the base commit. Each accepted stale block is
printed. A block edited in any other way fails.

The base commit gives no allowance, so both blocks must equal their
regeneration, unless it has both the notes file and the `## [<version>]`
CHANGELOG entry, each with exactly one marker pair with text in it. A new notes
file and a new or renamed entry must therefore be current. A value that is not a
full commit id, or is all zeros, is a usage error. A base that is unknown, is
`HEAD` itself, is not an ancestor of `HEAD`, or is read from a shallow clone is a
finding (exit 20 when no lower class fails). The README regions, the counts
file, the headings, labels, previous release, markers, prose and deny list are
checked as without the flag.

Between a pull request and the cut, the text of an accepted stale block is not
compared with the current data, and a new release's blocks are compared only
when they are new or changed. The knowledge gate admits the counts file in an
onboarding batch only as its regeneration, and does not admit the release notes
or the CHANGELOG in a batch.

CI takes the base from the event: the pull request base commit, the merge group
base commit, the commit before a push, and the first parent of `HEAD` for the
nightly run. A manual run uses the merge base of `HEAD` and `origin/main`; when
that is `HEAD` itself (the commit is already in the history of `main`), it uses
the first parent of `HEAD`. A manual run with no merge base or more than one
fails.

Stale blocks cannot be released: the `release` and `cut` modes refuse
`--blocks-base` and require every block to equal its regeneration, so a tag build
fails until the cut pull request has run `regen --release-blocks`. Run the
strict check before the tag push (step 5 of [Cutting a pre-release
tag](#cutting-a-pre-release-tag)).

### Regenerating what the check compares

`prufyx-maintainer release-docs regen --root <repo> --mode unreleased` writes
what every data change must keep current, so a change by a bot needs no hand
commit. `--release-blocks`, for the release cut only, also writes the generated
blocks of the release notes and the CHANGELOG.

```sh
cd cli
go run ./cmd/prufyx-maintainer release-docs regen --root .. --mode unreleased
go run ./cmd/prufyx-maintainer release-docs regen --root .. --mode unreleased --release-blocks   # release cut
```

It writes, in this order: the README generated regions and the preview rule
counts (the generators of `coverage readme` and `coverage preview`) and
`cli/docs/generated/coverage-counts.json` (the file `coverage readme --json-out`
writes). Without `--release-blocks` it stops there: no notes file and no
CHANGELOG is written. With it, it then writes, for every
`cli/docs/release-notes-<tag>.md` whose tag has no git tag yet, the block between
the markers of that notes file and of the `## [<version>]` CHANGELOG entry (the
output of `release-notes --omit-merged-prs`, at level 3 and level 4, rendered by
the same code the check uses). The previous tag is the one the existing notes
block names. The commit label in the block header is kept when it still names a
commit in the history of `HEAD`, otherwise it becomes the short `HEAD` commit, so
a second run changes nothing.

Nothing else is written: text outside the markers is byte-identical, each
rewritten file keeps its mode, and a link or special file (the file itself or a
parent directory) is refused. The root must be the top level of a git work tree
(with `--release-blocks`, one that has the previous tag); otherwise it stops with
a typed error, exit 19. There is no network access.

Fetch the tags before using `--release-blocks` (`git fetch --tags`). A release counts as
unpublished when the local repository has no tag of its name, so published notes
are protected only by the tags that are present. When a notes file has no local
tag, `regen --release-blocks` refuses (exit 19) a shallow clone, more than one such notes file,
and a version that is not higher than every local version tag (so it cannot
prepare a patch release of an older line). It cannot detect a checkout that
lacks only the newest tag while no later notes file exists: there it rewrites
the generated blocks of that published release.

Each file is replaced atomically, but the run as a whole is not atomic. When a
step returns an error, the files already written are restored and the exit code
is that of the failed class (the `check` codes above); if a restore fails too,
the message names the files that are not restored. A process that is killed
restores nothing and may leave some files updated and a `.regen-*` temporary
file.

Run `check` afterwards. `regen` fixes only findings about the generated content
it writes. Findings about anything else, such as
prose numbers, the deny list or hand-written labels, remain.

Not written by `regen`, because they are inputs of the blocks above and must
already be current: `cli/docs/generated/community-support-inventory.*`
(`support-inventory`), `docs-tables` output, the corpus attestation and every
`rules.json`. An automated data change regenerates these first and then runs
`regen`.

## What CI does

The workflow has the `release-docs-gate` job above, which every other job needs, and four more jobs. Third-party actions are pinned by commit SHA.

1. **Build** (one job per `linux`/`darwin` x `amd64`/`arm64`, on
   `ubuntu-24.04`, `CGO_ENABLED=0`). For each platform it builds two binaries
   with `-trimpath -buildvcs=false`: `prufyx` from `./cmd/prufyx-community` with
   the build identity linked in, and `prufyx-collector` from
   `./cmd/prufyx-collector`. Each is packed as
   `<name>_<tag>_<os>_<arch>.tar.gz` holding one directory
   `<name>_<tag>_<os>_<arch>/` with the single executable inside.
   The build identity records the tag, the full commit, the SHA-256 of
   `git archive` of that commit, the SHA-256 of
   `release/community-shipping-policy-v2.json`, the profile
   `community-<os>-<arch>`, the commit's own commit time as build epoch, and the
   Go version.
2. **Linux packages.** For `linux` x `amd64`/`arm64` it unpacks the `prufyx`
   binary from the built archive and packs it with a pinned `nfpm` release
   (exact version and SHA-256 digest in the workflow) into
   `prufyx_<tag>_linux_<arch>.deb` and `.rpm`: `/usr/bin/prufyx` plus the
   licence files (`LICENSE`, `NOTICE`, `THIRD-PARTY.md`, `DATA-LICENSE.md`, `LICENSES/`) under
   `/usr/share/doc/prufyx/`, no install scripts. The job then unpacks every
   package and fails unless `/usr/bin/prufyx` is byte-identical to the binary
   of the archive, so a package never holds another binary than the attested
   archive. File times are the tagged commit's commit time; building the same
   inputs twice, also on hosts with different names, gave byte-identical packages
   (checked for nfpm 2.48.0). The `.rpm` build host header field is fixed to
   `prufyx-release` (nfpm otherwise writes the hostname of the builder).
   Dry-run record (the packages step run verbatim in `ubuntu:24.04` with
   `--hostname hostA` and `--hostname hostB`, on synthetic archives, tag
   `v0.1.0-beta.0`, nfpm 2.48.0): all four packages were byte-identical across
   the two hosts. The `.rpm` digests of that run were
   `4050774d62c99b9c84eafea2cc3c081891f715095599857f736e230d155328e8` (amd64)
   and `178985a1d767588661cadf1879b1481de8760b492d822a8313c20238a359120a`
   (arm64). They depend on the synthetic input and are a record of the check,
   not of a release; compare the packages of a real run with `SHA256SUMS`.
   The step installs `rpm2cpio` and `cpio` unless both are already present.
3. **Checksums and provenance.** Downloads all archives and packages, writes
   `SHA256SUMS` (sha256sum format, one line per archive and package), and
   creates a GitHub build provenance attestation
   (`actions/attest-build-provenance`) for every `.tar.gz`, `.deb` and `.rpm` and for `SHA256SUMS` itself. This job runs in
   the protected GitHub environment `release`: it waits until the owner, the
   environment's only required reviewer, approves the run, and the
   environment admits only tags matching `v*` as deployment refs. The draft
   release job needs this job, so nothing is attested or drafted without that
   approval.
4. **Draft release.** Creates a draft release for the tag with the archives,
   packages and `SHA256SUMS` attached, using `cli/docs/release-notes-<tag>.md` as the text and
   marking hyphenated tags as pre-releases.

The workflow does not run the test suite, does not sign with any maintainer key
and does not publish. Maintainer-side signing with an offline key is a separate
tool, described in [Release provenance](signing-provenance.md).

## Verifying a release

Do all of this before executing anything from the archive. Use the tag you
intend to install, and take the expected commit from a source you trust
independently (for example `git rev-parse <tag>^{commit}` in your own clone of
the repository), not from the archive.

```sh
TAG=v0.0.1-alpha.1
ARCHIVE="prufyx_${TAG}_linux_amd64.tar.gz"
BASE="https://github.com/prufyx/prufyx/releases/download/$TAG"
curl -fsSLO "$BASE/SHA256SUMS" && curl -fsSLO "$BASE/$ARCHIVE"

# 1. The checksum file was produced by the release workflow, and the archive
#    matches it (detects changed bytes only).
gh attestation verify SHA256SUMS \
  --repo prufyx/prufyx \
  --signer-workflow prufyx/prufyx/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG" \
  --deny-self-hosted-runners
grep " $ARCHIVE\$" SHA256SUMS | sha256sum -c -

# 2. The archive was built by this repository's release workflow from this tag.
gh attestation verify "$ARCHIVE" \
  --repo prufyx/prufyx \
  --signer-workflow prufyx/prufyx/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG" \
  --deny-self-hosted-runners

# Optionally also pin the commit you reviewed:
#   --source-digest <40-character-commit>

# 3. Unpack, and compare what the binary reports with what you verified.
tar -xzf "$ARCHIVE"
"./prufyx_${TAG}_linux_amd64/prufyx" version
```

What each step establishes:

- The checksum proves only that the archive equals the one named in
  `SHA256SUMS`. `SHA256SUMS` is itself attested, so verifying it first ties
  the listed checksums to the release workflow; without that check the two
  files come from the same release and say nothing about who built them.
- The attestation is the origin check. `--repo` and `--signer-workflow` pin the
  repository and the workflow file that signed; `--source-ref` pins the tag.
  Verification needs network access to GitHub and the `gh` CLI.
- `prufyx version` prints the embedded build identity. Its `sourceRevision`
  should equal the commit you expect for the tag. It is self-reported by the
  binary, so treat it as a consistency check after steps 1 and 2, not as
  evidence on its own.

### Linux packages

The `.deb` and `.rpm` assets are verified the same way (steps 1 and 2), then
installed:

```sh
PKG="prufyx_${TAG}_linux_amd64.deb"        # or _arm64.deb, _amd64.rpm, _arm64.rpm
curl -fsSLO "$BASE/$PKG"
grep " $PKG\$" SHA256SUMS | sha256sum -c -
gh attestation verify "$PKG" --repo prufyx/prufyx \
  --signer-workflow prufyx/prufyx/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG" --deny-self-hosted-runners
sudo dpkg -i "$PKG"                         # Debian, Ubuntu
sudo rpm -U "$PKG"                          # Fedora, RHEL, openSUSE
```

The package installs `/usr/bin/prufyx` and the licence files under
`/usr/share/doc/prufyx/`; it has no install scripts and is not signed with a
package-manager key, so there is no repository to add and no automatic update.
The workflow checks that its `/usr/bin/prufyx` equals the binary in the
`.tar.gz`. The RPM `Release` field is `1` and a pre-release tag becomes
`0.1.0~beta.0` in both formats when the pre-release id has no hyphen
(as in `beta.0`); for an id containing `-`, nfpm's rpm maps it to `_` while
the deb keeps it.

The composite GitHub Action performs steps 1 and 2 itself
(`scripts/action/install.sh`) with `verify-attestation` defaulting to `auto`
(on), and refuses to install on any mismatch. Turning the attestation off is
accepted only together with an `archive-sha256` pin that the caller holds.

## What `candidateOnly` and `UNPINNED` mean

`prufyx version` reports these fields for every release build:

- `"candidateOnly": true`. The binary is a candidate build, not a
  maintainer-signed release. The release workflow does not run the offline
  release signing described in [Release provenance](signing-provenance.md), and
  the build profile is `community-<os>-<arch>`, which is deliberately distinct
  from the strict profile that signed releases require. The field does not
  change the verdicts a scan produces. It says the binary does not carry a
  signed compatibility claim, and that a report from it must not be presented as
  signed Prufyx compatibility evidence.
- `"trustRootDigest": "UNPINNED"`. The build identity does not bind a release
  signing trust root. The binary is built before any release statement that
  could name one exists, so this is expected for every CI build until the
  release signing flow is changed.

## The embedded knowledge trust-root pin

This is a different thing from `trustRootDigest` above. The package
`cli/internal/knowledgepin` holds, per knowledge profile, the SHA-256 of the
initial (version 1) TUF root of that profile's official knowledge feed. It is
compiled into the binary and is used by `prufyx db update` (see
[Knowledge updates](knowledge-updates.md)).

The only profile, `cncf-projects`, has a pin (`knowledgepin/pin.go`) and an
embedded root. `db update` with no flags trusts only that root. A profile with
an empty pin would require the operator to pass an explicit bootstrap root and
digest.

The pin is set by a reviewed source change that puts the digest of the
offline-created version 1 `root.json` into the `pins` table. That requires the
owner's key ceremony; an agent or CI job must not create it. A release built
after the pin lands will accept only a store rooted in that pin. Pins are part
of the source tree, so they are covered by the `sourceTreeDigest` in the build
identity; a release tag therefore fixes the pin for that version.

## Embedded knowledge freshness

A tag build fails unless the knowledge embedded in the binary is still valid
well after the release. The step "Check the embedded knowledge is fresh" runs
`prufyx-maintainer release-freshness --commit-date <tagged commit date>
--min-days 30`. It reads the end date (`validUntil`) of all active embedded
evidence with the same rules the binary applies at run time: CNCF rules, project
rules, line attestations, served-API lists, path policies, image identity
records and chart identity records. It takes the earliest date and fails when
that date is earlier than the tagged commit's date plus 30 days. A binary that
fails this rule would answer UNKNOWN, or report evidence as not current, soon
after it ships.

Check it before tagging, from `cli/`:

```sh
go run ./cmd/prufyx-maintainer release-freshness
```

It prints the earliest expiry as an RFC 3339 UTC time. Add
`--commit-date <RFC 3339 date of the commit you plan to tag>` to apply the
rule; any commit dated within 30 days of that expiry cannot be tagged until the
affected evidence is renewed.

Release checklist, in addition to the steps above:

- Renewals land first. Evidence that would expire inside the 30-day window is
  re-attested and merged to `main` before the tag, never after.
- The latest patch releases of the key projects are present in the data (the
  generated release notes list what was added; check the projects you
  announce).
- The embedded revision labels (`revision` at the top of
  `cli/internal/cncfcheck/data/rules.json` and
  `cli/internal/projectcheck/data/rules.json`) name the data being shipped. No
  command bumps them: they are edited by hand in the same pull request as the
  data change.
- The knowledge root pin is current. The tag build checks the pin only when the
  repository variable `KNOWLEDGE_ROOT_DIGEST` is set (see the section below);
  when it is set, confirm that the embedded root and the compiled-in pin match
  the root the publisher signs under at the time of the cut.

## Reproducibility

Binaries are built with `-trimpath -buildvcs=false` and the build epoch is the
tagged commit's own commit time, so rebuilding the same tag with the same Go
toolchain yields byte-identical binaries. The workflow pins the exact Go patch
release (`go-version: "1.26.10"`; the build identity records it) and packs the
archives deterministically (sorted members, the tagged commit's time as every
mtime, numeric root ownership, normalized modes, no gzip name or time). A
rebuild with the same Go release and GNU `tar` and `gzip` therefore yields
identical `.tar.gz` files: compare the `.tar.gz` digests with `SHA256SUMS`.
If a different `tar` or `gzip` implementation is used, compare the extracted
binaries instead.

## Pre-release checks that can run before tagging

`scripts/action/test.sh` (also run by `go test ./internal/actionscript`) checks
that `install.sh` and `release.yml` agree on the archive name, the binary path,
the checksum file name, the signer workflow and the platform matrix. A change
to either file that breaks that contract fails the test before a tag is pushed.

## Old local knowledge store (every release)

Run this before every release, on a Linux machine with network access, against
the candidate built as `release.yml` builds it:

```bash
scripts/old-store-move.sh CANDIDATE
```

For each released program and knowledge revision in
`scripts/old-store-move.fixtures`, the released program builds a local store and
the candidate then runs `scan`, `db update`, `db status` and `scan` on it,
follows every remedy the first scan prints, and must keep refusing a damaged or
changed store (exit 3) and an older package. It prints one PASS, FAIL or NA line
per case and exits non-zero on any FAIL. An NA rollback line means that case
proved only that the store did not change.

Signed metadata expires 14 days after a revision is published, so add the newer
revisions and released programs to the fixtures for each release. The packages
are fetched from the "Knowledge publish" workflow artifacts with `gh`
(`--fetch-packages DIR`, then `--packages DIR` on a machine without it).

## Release dry run (CI)

`.github/workflows/release-dry-run.yml` rehearses the release on every pull
request that touches `release.yml`, this document, the dry-run script or the
licence and policy files the packages carry, and on demand
(`workflow_dispatch`). It has a read-only token, uses no secret, creates no tag,
release, attestation or artifact, and uploads nothing. A tag build is still the
only place where the attestation, the environment approval and the draft release
can be tested.

`scripts/release-dry-run.sh` takes the `run:` bodies of the steps "Check the
tag", "Check the knowledge root pin", "Check the embedded knowledge is fresh",
"Build binaries", "Build packages" and "Generate SHA256SUMS" out of
`release.yml` itself (`cli/internal/tools/workflowrun`) and runs them verbatim
with the dry-run tag `v0.0.0-dryrun.0`, so the rehearsal cannot drift from the
workflow. It reports a table (check, PASS or FAIL) in the job summary:

- the tag grammar step and the knowledge root pin step pass;
- the freshness gate passes: the earliest embedded evidence expiry is at least
  30 days after the committer date of the checked commit (on a pull request that
  is the merge commit, so it uses the current date; on a pull request a failure
  is shown as WARN and does not fail the job, so expiring evidence does not block
  unrelated pull requests; on `workflow_dispatch` it is a FAIL, the pre-tag
  signal that blocks a tag);
- the release docs gate passes in unreleased mode: on a pull request an
  unchanged stale block of the base commit is accepted (`BLOCKS_BASE`); on
  `workflow_dispatch` every generated block must be current, so the run fails
  between releases until the blocks are regenerated;
- archives exist for the whole build matrix (`prufyx` and `prufyx-collector`
  for linux and darwin on amd64 and arm64), each holding one directory with one
  binary;
- rebuilding the same inputs in a second clean clone at another path gives
  byte-identical archives;
- the `.deb` and `.rpm` packages built under the host names `hostA` and `hostB`
  are byte-identical;
- `/usr/bin/prufyx` in every package equals the binary of the archive;
- `SHA256SUMS` has one line per archive and package in the sha256sum format and
  verifies.

To run it by hand on a Linux machine with the tools listed in the script header,
run `scripts/release-dry-run.sh [WORKDIR]` from a clean checkout of the commit.
`cli/internal/maintainer/releaseworkflow` pins the workflow's own properties
(triggers, permissions, action pins, the Go version equal to `release.yml`) and
that every step the script extracts exists in `release.yml`.
