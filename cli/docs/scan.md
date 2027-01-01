# `prufyx scan`

`prufyx scan` reads your rendered manifests and a target version and gives one
answer: can this upgrade go ahead, what must be fixed first (with the file and
object), and what was not checked. It never contacts a cluster or the network.

Today `scan` evaluates **Kubernetes**: API versions in your manifests that a
Kubernetes release on the way to the target stops serving. For the projects of the
custom-resource table it checks the custom-resource versions in your manifests against
published rules about versions the target release no longer serves (see
[custom-resources.md](custom-resources.md)); those projects are never reported
as covered. Other projects are reported as not covered, with the
`prufyx check cncf` command that covers them.

## Input limits

`scan` and `plan` refuse input that exceeds a fixed bound; none can be raised
by a flag. A refusal is a usage error (exit code unchanged) naming the limit.

| Limit | Value |
|---|---|
| Size of one file (or standard input) | 8 MiB |
| Size of all files together | 256 MiB |
| Files | 16384 |
| YAML documents | 65536 |
| YAML nodes over all files | 6000000 |
| Nesting depth | 64 |

A whole rendered apply set in one file (for example `helm template ... >
rendered.yaml` of a large monitoring stack, about 3.5 MB) is within the limits.
If a file is over 8 MiB, split it into several files in a directory and pass
the directory. If another limit is exceeded, run `scan` once per namespace or
per group of charts; the refusal names the limit that was reached.

The node limit is checked from the bytes before anything is decoded and bounds
memory: measured about 100 bytes per node kept and at most about 275 bytes per
node while one file is decoded, so the process stays under 2 GiB at the limit
(a 267 MiB, 9000-document set took about 25 s and 620 MB). The limits cover a
set of 100 or more rendered charts and a cluster export of about 30000 objects.

## Example

```sh
cat > applyset.yaml <<'YAML'
apiVersion: batch/v1beta1
kind: CronJob
metadata:
  name: nightly-report
  namespace: default
spec:
  schedule: "0 2 * * *"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: report-settings
  namespace: default
data:
  mode: nightly
YAML
chmod 600 applyset.yaml
prufyx scan applyset.yaml --from kubernetes=1.24.17 --to kubernetes=1.25.3 \
  --distribution official_upstream --resource-scope-complete --target-api-apply-required \
  --now 2026-12-29T00:00:00Z
```

```
BLOCKED: 1 problem must be fixed; 2 areas were not checked

kubernetes 1.24.17 -> 1.25.3: 1 hop (path policy sequential_minor)
  1.24.17 -> 1.25.3   Kubernetes 1.25 stops serving CronJob through batch/v1beta1
                      applyset.yaml:1  CronJob default/nightly-report
                      fix: Migrate the named CronJob manifests to batch/v1. Reassess the complete target apply set. Validate admission, CRDs, stored objects, runtime clients, and API-server configuration separately.

NOT CHECKED (2)
  kubernetes   1 manifest(s) use API versions not in the Kubernetes 1.25 served list, stable (GA) versions only - check those API versions against the Kubernetes 1.25 API reference by hand
  kubernetes 1.24.17 -> 1.25.3   the kubelet version skew of this step is not checked: the lowest kubelet version is not declared - add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true

Read 2 documents over 1 hop; 1 of 1 component has rules (partially evaluated). 6 checks passed (--show-passes).
Scope limits: node and kubelet version skew not evaluated; Kubernetes: only API versions in the supplied manifests are evaluated; live cluster objects, CRDs, stored versions, admission and component configuration are not.
Evidence: every finding cites pinned upstream source (--verbose). No network used.
evaluated at 2026-12-29T00:00:00Z; input sha256:706abd92d4968558d52e272d3f490af7280ce84a6011ae824a9fa9ae7b4c47f7; knowledge embedded cncf-2026-09-13.8 sha256:...
```

The exit code is `10`. The three dots at the end of the output stand for
the digest of the knowledge built into your program; it changes with that
knowledge.
The built-in knowledge attests the removed-API rules of
every Kubernetes line from 1.20 to 1.37 as complete. (Here and below,
`reviewed` names an evidence basis: the cited source was checked in our own
process, mostly by automated programs; it does not say that a person read it.)
Its reviewed lists of
served API versions name stable (GA) versions only, so the answer also names
`API_VERSION_NOT_REVIEWED`: it can be `BLOCKED` or "not every area checked",
but not a pass on that basis. The knowledge built into a binary has a first and
a last day: the pinned time must lie between the day its lists and rules were
last reviewed and the day the first of them ends (for the beta.4 build after
2026-12-24 and before 2027-01-26, see `prufyx db status`). At a pinned time
of 2026-12-24T00:00:00Z or earlier the same command answers `UNKNOWN` (exit
`11`, `PATH_POLICY_NOT_CURRENT` with `clock_before_review`); without `--now` the
time of the run is used.
`applyset.yaml:1` is the line of the CronJob's
`apiVersion`; for a document without a known line the location is
`file#document` (and `/item` for an object inside a `List`).

A resource whose kind ends in `List` is treated as a typed list when it has
a top-level `items` field; without that field it is read as a resource. A
`List` still requires valid, non-empty `items`.

## Command

```text
prufyx scan [PATH ...] [-] --to COMPONENT=VERSION [--from COMPONENT=VERSION ...]
    [--config FILE]
    [--distribution official_upstream|custom_build|eks|gke|aks|k3s]
    [--resource-scope-complete[=true|false]] [--target-api-apply-required[=true|false]]
    [--kubelet-version-min X.Y.Z [--kubelet-version-max X.Y.Z]]
    [--chart PROJECT=NAME[@SOURCE]] [--helm-values FILE ...] [--helm-set KEY=VALUE ...]
    [--helm-values-complete[=true|false]]
    [--format human|json|sarif|markdown|csv] [--show-passes] [--verbose] [--redact]
    [--only-blocked] [--fail-on blocked|unknown|none]
    [--input-permissions strict|refuse-writable] [--max-memory-profile default|small]
    [--require-basis LIST] [--knowledge auto|embedded]
    [--knowledge-db DIR | --now RFC3339]
```

| Flag | Meaning |
| --- | --- |
| `PATH` | Files or directories of rendered manifests. A directory is read recursively (`*.yaml`, `*.yml`, `*.json`; hidden directories are not entered. Hidden directories, files with another name and symlinks are reported as not read, so the verdict is UNKNOWN. Only `.git`, `*.md`, images (`.png .jpg .jpeg .gif .svg .ico`), `README`, `LICENSE`, `LICENCE`, `NOTICE`, `CHANGELOG` and `CODEOWNERS` files of any extension, and `.gitignore`, `.gitattributes`, `.helmignore`, `.dockerignore` are skipped without a gap and counted in `summary.documentsAllowlistSkipped`. To scan a skipped file or directory, name it; naming it in addition to its parent does not clear the omission, so then name the whole input set). `-` reads standard input. Without a path, the `inputs` of `prufyx.yaml` are used, else the current directory. Empty input (no documents read) is refused with exit 2. |
| `--to C=V` | Target version of component `C`, a project name from `prufyx catalog cncf`. Repeatable; at least one target is required (here or in `prufyx.yaml`). |
| `--from C=V` | Version of `C` in use now. Repeatable. `scan` never reads the Kubernetes version from manifests: without it the answer names the gap. |
| `--config FILE` | The [`prufyx.yaml`](scan-config.md) to read. Default: `prufyx.yaml` next to the first `PATH`. Flags override the file key by key. |
| `--distribution` | `official_upstream`, `custom_build`, or a provider: `eks`, `gke`, `aks`, `k3s`. Only `official_upstream` is evaluated as upstream Kubernetes; a provider is treated like `custom_build` by every rule (gap `DISTRIBUTION_NOT_COVERED`) and additionally gets the advisory provider facts below. |
| `--resource-scope-complete` | Declares that the inputs are every manifest you apply. |
| `--target-api-apply-required` | Declares that the inputs are applied to the target Kubernetes API. |
| `--kubelet-version-min X.Y.Z` | Declares the lowest kubelet version of any node as the nodes run now. A version on a newer minor than the `--from` Kubernetes version never passes. It feeds the Kubernetes version-skew rules. The version is declared by you and not observed: see "Declared kubelet versions". Each flag at most once. |
| `--kubelet-version-max X.Y.Z` | Declares the highest kubelet version, for a mixed fleet. Needs `--kubelet-version-min` and is not below it; without it the highest kubelet is taken to be the lowest. |
| `--chart P=NAME[@SOURCE]` | Declares that the `--from`/`--to` versions of project `P` are versions of the Helm chart `NAME`, not of the application. The chart is resolved through the reviewed [chart-source table](chart-identity.md): exactly one current row must tie `P` to `NAME` (name the repository as `@SOURCE` when there are several). See "Helm chart values". |
| `--project-image C=REPOSITORY` | Ties an image repository (no tag, no digest) to component `C`, for a mirror or a renamed build that `scan` cannot recognise by itself. Repeatable; one repository belongs to one component. It is your declaration, not an observation. |
| `--helm-values FILE` | A values file supplied for the declared chart. Repeatable, in Helm's order: a later file wins. Needs exactly one chart declaration. |
| `--helm-set KEY=VALUE` | A `--set` assignment applied after the files. Repeatable. `KEY` is a dotted path (`\.`, `\=`, `\,` and `\\` escape); list indexes, several assignments in one flag, a `VALUE` with an unescaped comma or a leading `{` are refused. `VALUE` `null` removes the key. |
| `--helm-values-complete` | Declares that the files and assignments are every values source of the release. Without it, no required values key is confirmed. |
| `--format` | `human` (default), `json`, `sarif`, `markdown` or `csv` (a header row, a summary row with the verdict and the headline, then one row per blocking finding location, one row per gap, one row per document that was not read in full (`NOT_READ` or `PARTLY_READ`), one row per custom resource (`CUSTOM_RESOURCE`) and, with passes shown, per pass; cells are escaped and guarded against spreadsheet formulas). The format changes only what is printed: the verdict and the exit code are the same. |
| `--show-passes` | Lists every passed check (human and Markdown output). |
| `--only-blocked` | Human and Markdown output list only BLOCKED findings and end with one line counting the hidden not-checked gaps and other items (notices, unsupported combinations, leads); the headline, verdict and exit code are unchanged. Gaps for API versions the target does not serve (the removed-API case) stay visible. Comparable to Pluto's `--only-show-removed`. Not applied to `csv`, `json` and `sarif`, which always stay complete. |
| `--fail-on` | `unknown` (default), `blocked` or `none`: which verdicts give a failing exit code; other than the default, an exit `0` can be a blocked or undecided scan (a note on standard error says so), except when manifests use an API version the target does not serve or something else it removed, and, under `blocked`, when nothing of the input was read or checked. See "Answers and exit codes". |
| `--verbose` | Shows the status of every hop and the pinned sources of each finding (human and Markdown output). |
| `--redact` | Prints `sha256:` digests instead of file paths, object names and namespaces, and in the notes about a detected version also instead of image repositories (the versions stay readable). Human and Markdown output show the first 12 hex characters; SARIF uses a name under `redacted/`. |
| `--input-permissions` | `refuse-writable` (default) or `strict`. See below. |
| `--max-memory-profile` | `default` or `small`. `small` lowers the input limits to 32 MiB in all, 2048 files, 8192 documents and 500000 YAML nodes (about 150 MB at the limit) so a machine with little memory refuses an input instead of being killed; it can never raise a limit. |
| `--require-basis` | The evidence bases whose rules are evaluated, a comma-separated subset of `reviewed`, `mechanical`, `empirical`, `consensus`, `lead`. Default: `reviewed,mechanical,empirical,consensus`, the same as `prufyx check cncf`. A rule left out that applies to a hop keeps the hop undecided (`RULE_NOT_DECIDED`) and the report says how many were left out. |
| `--knowledge-db` | Read the knowledge from this verified local knowledge database instead of the knowledge built into the binary. See "Knowledge database" below. |
| `--knowledge` | `auto` (default) or `embedded`. With `auto`, and without `--knowledge-db` and `--now`, `scan` uses the verified database that `prufyx db update` installed when there is one, and the built-in knowledge when there is none. `embedded` forces the built-in knowledge, and the report says it was forced; `--knowledge=embedded` together with `--knowledge-db` is refused. See "Knowledge database" below. |
| `--now` | The evaluation instant, canonical UTC with whole seconds (`2026-10-04T00:00:00Z`). Default: the current time, truncated to the second. It is printed in every report; pass it to replay a scan exactly. Not accepted with `--knowledge-db`. |

`--now` pins the evaluation time but never hides real-time expiry. When the
knowledge built into the binary has rules that ended after the pinned time and
before the real date, `prufyx scan` prints a warning on standard error naming the pinned
`--now`, today's date and the number of rules that expired. The report then holds an `EVIDENCE_EXPIRED` gap, so it cannot be a PASS (exit 11). A run
with `--knowledge-db` cannot pin `--now` and gets no warning.

Example commands in these docs pin `--now`. For the beta.4 build they answer as
printed with a pinned time after 2026-12-24 and before 2027-01-26. Outside that
window an answer may differ or be UNKNOWN. Without `--now` the time of the run
is used.

A component version is `X.Y.Z` with no prefix, suffix or leading zeros; for a
project other than Kubernetes a well-formed token of another scheme (for example
linkerd `edge-24.11.8`) is taken too, and the project is then set aside with a
`VERSION_SCHEME_UNSUPPORTED` gap while the other projects are evaluated.

### Component names

A component name that Prufyx lists but that `scan` has no knowledge for does
not refuse the call. Prufyx lists a name when it is in one of four lists that
are compiled in: the CNCF catalogue, the projects of the custom-resource table
(the ones that are not in the catalogue are its community projects), the
projects of `prufyx check project`, and the other projects of the README
coverage table (a list generated from the coverage data of that table). Such a
component is reported UNKNOWN with a
`COMPONENT_NOT_COVERED` gap that says nothing about its upgrade was checked and
names its release notes as the next step; the inventory shows it as not
covered. Every other component is evaluated exactly as without it, no finding
and no pass ever comes from the name, and the call is never a PASS as a whole:
the exit code is 11 unless another component is BLOCKED (10), in every output
format, with the usual `--fail-on` rules. Such a call used to be refused; it is
now UNKNOWN (exit 11). `--fail-on none` turns it into exit 0 like any other
gap; `--fail-on blocked` does so only when something else of the input was
checked (see [exit-codes.md](exit-codes.md#scan---fail-on)). The standard error
note says which happened, and the verdict stays UNKNOWN. A listed name given only with `--from` and no
target at all is still refused, because no target was asked for. For a project that also has a
`prufyx check project` route (for example `loki` or `grafana`), the next step
names `prufyx check project --project NAME --help` as a separate check; it does
not say that the check covers this upgrade.

A name in none of these lists (a typing error such as `cillium`, or a project
Prufyx does not list) is refused with exit 2, the whole call, and the known
names near it are listed, at most three and within an edit distance of
max(2, (len+1)/3) of its length; when none is that near, the refusal says to
list the known projects with `prufyx catalog cncf` instead. A chart name such
as `kube-prometheus-stack` is not a project name and is refused the same way.

A custom resource whose owner is such a project says that `scan` has no
knowledge about it; it does not ask you to pass versions that would end in the
same gap.

### Kubernetes pre-releases

For `kubernetes` only, a version may also be an upstream pre-release
`X.Y.0-alpha.N`, `X.Y.0-beta.N` or `X.Y.0-rc.N`, with `N` written without a
leading zero (`--to kubernetes=1.38.0-rc.1`). Anything else with a `-` or `+`
suffix is refused (`1.38.0-alpha`, `1.38.0-alpha.01`, `1.38.1-alpha.1`,
`1.38-alpha.1`, `1.38.0-rc.1+x`, a `v` prefix, a distribution suffix); every
other component takes `X.Y.Z`, or a well-formed token of another scheme (as
linkerd `edge-24.11.8`) that is set aside with a `VERSION_SCHEME_UNSUPPORTED`
gap and not compared.

A pre-release orders below its release (`1.38.0-alpha.2 < 1.38.0-beta.0 <
1.38.0-rc.1 < 1.38.0`) and belongs to its own line, `1.38`. Upgrading from
`1.37.x` to `1.38.0-alpha.2` therefore enters line 1.38, and a reviewed rule
that blocks that step still blocks it. A scan that names a pre-release can
never pass: the answer is `BLOCKED` when a reviewed rule blocks, `UNKNOWN`
otherwise, also for a hop inside one line such as `1.38.0-alpha.2 -> 1.38.0`.
The report says so: the inventory entry carries `versionStage: "prerelease"`,
the notes carry "Kubernetes 1.38.0-alpha.2 is a pre-release; findings are
provisional until the GA release", and a gap with reason `LINE_NOT_ATTESTED`
explains the undecided hops. SARIF carries the component names under the run
property `preRelease`. Run the scan again against the GA release.

A reviewed rule written for a whole release line applies to a pre-release of
that line as if it were the line's first release (`X.Y.0`): a rule that blocks
`1.37.5 -> 1.38.0` also blocks `1.37.5 -> 1.38.0-alpha.1`, and a dependency
bound such as "Kubernetes gte 1.38.0" is met by `1.38.0-alpha.2`. This errs
towards reporting a blocker, never towards a pass. `prepare cncf` refuses a
pre-release, and `check cncf` never exits 0 for a report decided on one.

## Knowledge database

Without `--knowledge-db`, `scan` uses the knowledge built into the binary, and
its rules expire with that binary's reviews. The exception is an automatic scan
(no `--now`, no `--knowledge`): when a verified database that `prufyx db update`
installed is present in the default store, `scan` uses it, and the report's
`knowledgeSelection` says which knowledge it chose. A default store that is
present but cannot be used (not a directory private to its owner, not a
knowledge database, a rollback, nothing selected, a pin mismatch) stops the scan
with exit `3`: nothing is evaluated and the built-in knowledge is not used
instead. `--knowledge=embedded`
ignores the store. With `--knowledge-db DIR`, `scan`
reads the rules from a local CNCF knowledge database that
`prufyx db update` or `prufyx db import` filled, in either layout: `cncf` (one
target) or `cncf-projects` (one target per project). A renewed or withdrawn
rule therefore reaches `scan` without a new binary. See
[Explicit knowledge downloads](knowledge-updates.md) and
[Per-project CNCF knowledge targets](cncf-knowledge-per-project.md).

The database is verified exactly as for `prufyx check cncf --knowledge-db`:
the TUF metadata is checked again at the current time, rollback and clock
floors apply, the selection's trust receipt must match, and in the
per-project layout the index and the target of every targeted project are
checked against the signed metadata. Every project named with `--to` must
verify, including one `scan` does not evaluate yet: a damaged target for any
of them stops the scan. The scan is evaluated at that same instant, so
`--now` is refused; the instant is printed in the report.

`scan` never writes to the directory. Before the database is opened, the path
must be an existing directory, not a symbolic link, with mode `0700` (as
`db update` and `db import` create it), holding the database's profile or
selection file. Otherwise the scan stops with exit `3` and names the reason:
no directory at that path; the directory must be private to its owner (mode
0700) and not a symbolic link; or the directory is not a knowledge database.

- Any verification failure (a changed target, a missing project target, a
  rolled-back selection or clock, a layout that does not match the store, a
  database with nothing selected, or a path that fails the checks above) stops
  the scan with exit
  `3` and `KNOWLEDGE INTEGRITY FAILURE`, and nothing is printed on standard
  output. The built-in knowledge is never used instead.
- A database that is validly signed but that this prufyx cannot read (one made
  for a later build) stops the scan with exit `15` and `KNOWLEDGE TOO NEW FOR
  THIS PRUFYX`, and nothing is evaluated. Upgrade prufyx, or drop
  `--knowledge-db`.
- A targeted project that the selected per-project index has no target for is
  not checked: it is reported with the gap `PROJECT_NOT_IN_KNOWLEDGE` and the
  answer cannot pass.
- A project whose target in the database holds rules that need facts this
  prufyx does not know (a database built from a later release) is reported
  with the gap `PROJECT_NOT_IN_KNOWLEDGE` (variant `rules-deferred`) and the
  answer cannot pass. Independently supported rules, including applicable
  embedded removal-crossing blockers, still run; their BLOCKED findings remain.
  The report's `knowledgeStore.compat` is true and `unreadableProjects` lists
  the projects of the database this prufyx does not know.
- Expired, not yet valid and withdrawn rules in the database behave exactly
  like built-in ones (`EVIDENCE_EXPIRED`). `--require-basis` applies to the
  database's rules and records as it does to the built-in ones.
- Line reviews, upgrade-path policies and reviewed served-API lists come only
  from the database's own records (see
  [line-attestations.md](line-attestations.md)); the built-in ones are not
  added. Where the database has none, the related gaps (`LINE_NOT_ATTESTED`,
  `NO_REVIEWED_PATH_POLICY`, `API_VERSION_NOT_REVIEWED`) are named.
- A line review that this prufyx has withdrawn is not used from a database
  either, unless the database's review is dated after the withdrawal: the line
  answers UNKNOWN.

The report's provenance names the database: `knowledgeOrigin` is
`external_signed_local`, `knowledgeRevision` and `knowledgeDigest` identify
the selected target (the index in the per-project layout), and
`knowledgeStore` gives the database path, its layout, the target path, the
trust receipt digest, the purpose, when the revision was imported and, in the
per-project layout, the revision and digest of each targeted project's target.
An automatic scan (no `--knowledge-db`, no `--now`) also carries `knowledgeSelection`:
`chosen` (`embedded` or `local-db`), `reason` (`store-newer`, `store-corrected`, `store-older`,
`identical`, `no-store`, `forced`, `store-expired`, `store-too-new`, `store-trust-advanced`) and, when the store was compared
with the embedded knowledge, `embeddedEvidenceAt` and `storeEvidenceAt`.
SARIF output carries the same `knowledgeStore` object in its run properties,
and Markdown output lists the same lines as the human output in its
provenance block. With `--redact` the database path is replaced by its
`sha256:` digest in every format. Like the other redacted values, this is a
plain digest: a common path such as `~/.prufyx/db` can be recovered by
guessing. The human output ends with, for example:

```
evaluated at 2026-10-04T06:46:52Z; input sha256:706abd92d4968558d52e272d3f490af7280ce84a6011ae824a9fa9ae7b4c47f7; knowledge external_signed_local 5 sha256:8ee7da3043a69c79c8b75484444c996986abdad70f1f2157c9149a2807c9cf05
knowledge database knowledge-db; layout cncf-projects; target knowledge/cncf/index.v1.json; trust receipt sha256:7d92352be22ec77c9ceebe8c46a29bfd92dc53c9a5f8a33f690ba4e4b598be93
knowledge for kubernetes: target knowledge/cncf/projects/kubernetes.v1.json revision 5 digest sha256:f52033c5f46cb594b8a6d4fcb057cc3284df7b92f5c1702aeb950f6b4f937cad
```

(That database holds a test-signed copy of the built-in knowledge, not the
official feed. `prufyx db update` fetches the official feed.)

## Provider facts (advisory)

With `--distribution eks|gke|aks|k3s` (or `declarations.kubernetes.distribution` in `prufyx.yaml`), a scan with a Kubernetes `--from` or `--to` adds a `PROVIDER FACTS` section (`provider` in the JSON report; human and Markdown output; not in SARIF or CSV). It shows what the provider announces about the declared line, for the current line, the target line and each line between them. The line is the `major.minor` of the declared Kubernetes version.

State of this feature: **the evaluation is present, provider data is not yet published.** No shipped knowledge pack carries provider lifecycle rows, so today every provider line reads `UNKNOWN provider_record_absent`. A knowledge database selected with `--knowledge-db` holds no provider records either. Nothing is read from your cluster.

What it states, always attributed to the provider's own source with the knowledge revision and the source reference:

- `provider_support_ended` / `provider_support_ending` (WARN): the standard support end has passed, or falls within 90 days of the evaluation time. The deadline is the **standard** support end. Extended support is shown as `extended (paid)` with its opt-in requirement, is never assumed, and is never recommended as a path; no flag declares it yet.
- `provider_support_current` (INFO): the standard support end is still ahead. This is what the provider announces globally; availability in your region or channel is UNKNOWN.
- `provider_forced_upgrade`: the date the provider upgrades a line itself, only when an official sentence is recorded (WARN when passed or within 90 days). Otherwise the date is UNKNOWN, never "none".
- Typed `UNKNOWN` rows with a next action: `provider_record_absent` (no record, a withdrawn record, or one dated after `--now`), `provider_lifecycle_stale` (the evidence window ended), `provider_source_unavailable` (a record without lifecycle rows), `provider_version_unknown` (the line is not in the attested rows, or the version cannot be read), `provider_version_prerelease`, `provider_date_imprecise` (a month, quarter or undated row gives no day-level deadline), `provider_mapping_conflict` (the version identifies as another distribution, or maps to another upstream minor than the one declared), `provider_unrecognized`, `provider_now_missing` (no evaluation time was supplied).

Provider facts are advisory only: they never produce `SAFE` or a pass, never change a finding, gap, verdict or exit code, and a provider declaration is never evaluated as upstream. Dates are compared with `--now` (or the real time), so a report replays.

Not implemented yet: provider upgrade-path rules, provider deprecations, release channels, component pins, the source-drift state, declaring extended support, and OpenShift, Talos and other mapped distributions (their versions are not yet mapped to a provider line).

## Knowledge age note

When the knowledge a scan used is close to the end of its review window,
`scan` prints one line on standard error, after the report:

```text
prufyx: note: 166 knowledge rules expire within 30 days, the earliest on 2026-12-07 (in 17 days). Run `prufyx db update` to fetch newer knowledge, or build from newer source before they expire.
```

The line appears when any active rule of the knowledge in use ends no later
than 30 days after the evaluation instant (exactly 30 days counts), and when a
rule has already ended, in which case it says so:

```text
prufyx: note: 50 knowledge rules have expired, the earliest on 2026-12-07 (2 days ago). Run `prufyx db update` to fetch newer knowledge, or build from newer source. Expired rules answer UNKNOWN.
```

The knowledge in use is the knowledge built into the binary, or, with
`--knowledge-db`, the targets opened from the database. The advice is fixed
text: it names `prufyx db update` (official signed feed) and a newer source
build. It does not check the feed and does not claim a newer package exists. A rule that has expired answers `UNKNOWN`. The count
covers the active rules of that knowledge; withdrawn rules do not count. The
evaluation instant is the one printed in the report, so the line is the same
for the same `--now` and the same knowledge.

The line is a note, not a result. Standard output, the JSON, SARIF and
Markdown formats, the exit status and `--redact` are exactly what they are
without it. It names no path and no input, so `--redact` has nothing to hide
in it. `scan` has no option to silence it; redirect standard error if you do
not want it. It is not printed when the scan stops with an error.

## Answers and exit codes

See [exit-codes.md](exit-codes.md) for the one table covering `scan` and
`check`. Exit `0` here means the declared scope is complete; `check` exit `0`
means the checked rules passed and the whole upgrade is still `UNKNOWN` (in CI
use `check --strict-exit` to tell them apart).

| Exit | Headline | Meaning |
| --- | --- | --- |
| `10` | `BLOCKED: N problems must be fixed before this upgrade`, or `BLOCKED: N problems must be fixed; M areas were not checked` when gaps remain | At least one reviewed rule matched an object in your manifests. Gaps may remain; they are still listed. |
| `11` | `UNKNOWN: no blocker in the checks that ran; M areas were not checked (see NOT CHECKED)` | Nothing blocked in what was checked, and `M` named gaps remain. The answer is `UNKNOWN`, not a pass. |
| `11` | `UNKNOWN: manifests use API versions the target does not serve; migrate them before upgrading (M other areas were not checked)` | A manifest uses an API version the target line does not serve, and no reviewed rule decided it (gap `API_VERSION_NOT_SERVED`). It fails on the target whatever else was checked; never read this as "no blockers". |
| `11` | `UNKNOWN: manifests use things the target release removed; fix them before upgrading (M other areas were not checked)` | See [removed things](#removed-things-other-than-api-versions) (gap `REMOVED_IN_TARGET`). Never read this as "no blockers". |
| `0` | `PASS FOR THE DECLARED SCOPE` | Every hop is covered and nothing is missing (see below). |
| `2` | `prufyx: ...` on standard error | The command line or an input is not accepted. |
| `3` | `prufyx: KNOWLEDGE INTEGRITY FAILURE` | The built-in knowledge, or the `--knowledge-db` database, failed verification. |
| `15` | `prufyx: KNOWLEDGE TOO NEW FOR THIS PRUFYX` | The `--knowledge-db` database is validly signed but this build cannot read it. Upgrade prufyx. |

`--fail-on` changes only the exit code, never the report. `unknown` (default)
keeps the table above. `blocked` exits `0` for an undecided scan (`11`) and
still exits `10` for BLOCKED, but it keeps `11` when nothing of the input was
read or checked: nothing read is never a green check. `none` exits `0` for both.
Exit `2` and `3` are
never suppressed, and a report with an `API_VERSION_NOT_SERVED` gap (manifests
use an API version the target does not serve) or a `REMOVED_IN_TARGET` gap keeps
its `10` or `11` under every value. So does a block on a removed option or
feature gate that a component was seen to refuse. When the flag changes a non-zero code, `scan` prints a note on standard
error: that `0` is not a pass. See [exit-codes.md](exit-codes.md#scan---fail-on).

The answers rank `BLOCKED` (`10`) over not checked (`11`) over `PASS` (`0`).
A blocker is reported whenever the documents that were read establish it,
even when other inputs could not be read or other areas could not be
checked: those still appear as gaps and omitted documents, and the findings
are always listed. A gap never hides a blocker, and it always prevents a pass.

**PASS is scoped and rare by design.** It requires all of the following:

- the resource scope is declared complete, the target apply is declared
  required, and the distribution is `official_upstream`;
- every input document was read: none is templated, unparseable, a nested or
  unresolved list, an object of a kind other than `List` that holds a
  top-level `items` array, a non-Kubernetes document, or a skipped symlink or
  special file;
- either the upgrade enters at most one new minor release line, or a current
  reviewed upgrade-path policy splits it so that every release line on the way
  is a hop;
- every object of a Kubernetes API group is at an API version the target
  serves. A Kubernetes API group is the core group, any group without a dot
  (`apps`, `batch`, but also misspellings such as `core` or `rbac`) and any
  `*.k8s.io` group. No object may be at a version removed on a line at or
  below the target that no reviewed rule decided (for example a
  `batch/v1beta1` CronJob when you are already on 1.25), and each must be named, with its kind, by a reviewed list
  of what the target line serves that is current and is for that line.
  Objects of custom resource groups (a group with a dot, not `*.k8s.io`) are
  not checked;
- for a Kubernetes upgrade, the input holds at least one object of a
  Kubernetes API group. An input of custom resources only was not evaluated
  for Kubernetes and is `11`, with the next step "no object of the Kubernetes
  API groups in the input; add the manifests of your workloads". With a blocker
  elsewhere in the same scan the exit is `10`. Its hops read `PARTIAL` (or
  `BLOCKED`) and no Kubernetes rule is listed as passed. Other targeted
  components keep their own results. `check cncf --project kubernetes
  --native-resource` follows the same rule (see
  [verdicts.md](verdicts.md));
- for every hop, every rule that applies to any release of the hop covers the
  whole hop and reached a verdict, and a current review of the target line says
  these are all the rules for removed API versions on that line;
- no gap of any kind, including other targeted components.

Absence of evidence is never a pass: anything that could not be decided is a
named gap and the answer stays `11`.

## How an upgrade is planned and checked

Kubernetes upgrades one minor release line at a time. When the knowledge holds
a current, reviewed upgrade-path policy for Kubernetes, `scan` splits
`1.24.17 -> 1.30.4` into hops `1.24.17 -> 1.25`, `1.25 -> 1.26`, ...,
`1.29 -> 1.30.4`. An intermediate end such as `1.25` stands for every release
of that line, because you may stop at any of them. A rule decides such a hop
only if its reviewed version range covers the whole line on that side; a rule
reviewed for one exact pair of versions cannot. Without a reviewed policy the
upgrade is one direct hop, and an upgrade that skips release lines stays
unchecked (gap `NO_REVIEWED_PATH_POLICY`).

The same planning applies to a custom-resource project and to a declared Helm
chart: when the knowledge holds a current, reviewed upgrade-path policy for the
project, `scan` follows it hop by hop, and a rule reviewed for the whole
`from -> to` pair is judged once, at the whole upgrade. Without a policy the
upgrade stays one direct hop, and a policy whose review is not current is the
gap `PATH_POLICY_NOT_CURRENT`; no hop with an intermediate end is ever a pass
of the component.

A hop that skips release lines still reports every blocker a reviewed rule
establishes on a line it enters. For each line with known API removals between
the hop's ends, `scan` evaluates the step of the hop that enters that line (for
`1.24.17 -> 1.30.4`: `1.24.17 -> 1.25`, `1.28 -> 1.29`, ...; a bare line
stands for every release of it). Every upgrade over the hop takes such a step,
because Kubernetes upgrades one minor line at a time. A rule whose reviewed
range (or removal crossing) covers the whole step and blocks it blocks the hop;
the finding names the step in its fix and in JSON and SARIF as `crossedLine`
(`line`, `from`, `to`, and the `inputDigest` and `engineContractDigest` of the
engine input evaluated for the step; a bare line stands for `M.m.0` in that
input). On such a finding `match` and the rule's range or crossing describe
the step, not the hop the finding is attached to. Such a step only ever adds blockers: the hop is never
passed this way, and its gaps stay.

Each hop is evaluated with the same engine input that
`prufyx check cncf --project kubernetes --native-resource` builds for one
file holding the same documents. The whole upgrade is also evaluated as one
transition, so a rule reviewed for the exact end-to-end pair is never lost.

A blocker is reported once, at the first hop where it blocks; later hops where
it also blocks are listed in JSON as `alsoAt`.

Each hop has a status in JSON (`paths[].hops[].status`, and with `--verbose`):
`BLOCKED`, `COVERED`, `PARTIAL` (some rule or review is missing) or `NO_DATA`
(no rule and no current review). Every hop that is not `COVERED` or `BLOCKED`
lists the gap reasons that explain it.

## Upgrades through several minor lines (jump)

An upgrade of a custom-resource project across more than one minor line (for
example 1.14.5 to 1.16.0) is answered from the hops of the stepwise path, one
hop per minor line, not as one direct hop that no rule covers. Scan does this
when the component has no reviewed path policy, or the policy is
`sequential_minor`. A policy that allows a direct hop, a policy by major
line, and an upgrade of one line or of adjacent lines are not decomposed.

An upgrade across a major line is split into the minor hops of the old major
(the lines the knowledge reviews, from the current line on), ONE hop that
changes the major (for example 2.14 to 3.0), and the minor hops of the new
major up to the target. The major hop is decided only by a reviewed rule scoped
to that transition; otherwise it is `UNDECIDED` with `MAJOR_HOP_NOT_COVERED`
and the next action, and with `LINES_NOT_LISTED`. It is never a pass by the absence of rules, so a jump
across a major is never `STEPWISE_PASS`. A wider-range rule (not scoped to the major hop) that blocks makes the jump
`BLOCKED`, and a notice of one makes it `ATTENTION`, both labelled "wider-range rule, not scoped to this hop"
(`widerRuleIds`, `widerNoticeIds` of the hop, which stays undecided). The first line of a major (X.0) has no
review of its own, so the hops next to it keep a whole line end and are not
decided.

A project that scan does not evaluate at all (`COMPONENT_NOT_COVERED`) still
lists the requested path: the minor lines between two versions of one major, or
the one hop from the current to the target version. Every hop is `UNDECIDED`
with that reason and its next action; no rule is consulted, so none can be
blocked or pass, and the verdict and exit code are the ones without the list.

Every intermediate end is the highest final release that the review of its
line and the review of the next line both read, pinned to the same commit; it
is named in the answer with that commit. A line without such a release stays a
whole line: it still finds a blocker (a rule covers the whole previous line),
but its hop is not decided.

The jump (`paths[].jump` in JSON) lists every hop with its own status, never
one bare answer:

For change-list components, a source-bound minor suffix after an unresolved
major prefix has explicitly partial scope; see [cited major-upgrade suffixes](change-list-major.md).

| Hop status | Meaning |
| --- | --- |
| `BLOCKED` | A rule that blocks the hop, with its sources (as a finding). |
| `PASS` | The review of the hop's line decided the custom-resource versions family for it, and no notice or lead rule overlaps the hop; within that scope only. |
| `ATTENTION` | A notice rule that applies to the hop, cited by rule id; never a pass. |
| `UNDECIDED` | A named gap (`LINE_NOT_ATTESTED`, or `RULE_NOT_DECIDED` for a lead rule that overlaps the hop) and the next action. |

The jump status is `BLOCKED` when any hop is `BLOCKED` (the answer says that it
holds for the stepwise path through that hop, and that a direct skip was not
evaluated); else `ATTENTION` when a hop has entries; else `STEPWISE_PASS` only
when every hop is `PASS`, in an unbroken chain, on one object set (every hop
carries the same `objectSetDigest`, which covers the member names, the content of every object that carries one, and the CustomResourceDefinition artifacts of the input); else `UNKNOWN`, with the table, the hops
that are not decided and what each lacks. Undecided hops are listed beside a
`BLOCKED` or `ATTENTION` jump.

`STEPWISE_PASS` means: no listed custom-resource version removal affects the
manifests, as they are today, on any hop of the stepwise upgrade through the
named releases. It is never a statement that a direct jump is safe, and it
does not cover stored versions and conversion, hooks and data migrations,
other patch releases of an intermediate line, or a release that was retagged
or withdrawn (not detectable offline). The jump never changes the report's
verdict or exit code: a scan with `STEPWISE_PASS` stays `UNKNOWN` (exit 11)
because the project is never covered; a `BLOCKED` jump is a blocked report
(exit 10) because its rule is a finding.

When upstream does not allow the asked upgrade in one step (for example
Longhorn, Crossplane or Velero across two minor releases), the jump is never
`STEPWISE_PASS`: the answer says first that the direct step is not allowed, the
report names the source, and the jump carries the sentence in `stepNotAllowed`.
A `BLOCKED` or `ATTENTION` jump keeps its status. The hops stay listed with
their own status.

A way to go through is named only where a pinned upstream page supports it.
Velero goes one minor at a time; a way is named into 1.17, 1.18 and 1.19, from
1.15 or later. For any other Velero target or source that skips a minor, and
for a change of major that no pinned page describes, the answer says only that
the step could not be confirmed and to read the upgrade notes. Into Crossplane
2 only 1.20 goes.

`scan` also names the upgrade order limit of a project it has no
custom-resource table for, such as etcd and Harbor.

When no reviewed path policy covers the steps, the jump line ends with
`custom-resource versions only; the upgrade itself is not decided`, and in JSON the same
words open `jump.scope`. The family result lines, and the hops of the jump that
read `PASS`, say the same. A jump across a major line under a policy of minor
steps says it on the jump line and on those hops, not on the family result
lines. A step that an upstream limit on the order of versions checks, and that
meets it, does not say it.

### Kubernetes routes

A Kubernetes route of several hops carries the same jump, composed by the same
rules from its own hops: a hop is `BLOCKED` by a finding of a reviewed rule at
that hop (cited), `ATTENTION` by a one-way notice at it (cited), `PASS` only
when the hop is `COVERED`, and `UNDECIDED` otherwise, with its gap reasons.
`STEPWISE_PASS` needs every hop `PASS` on one object content digest and one
install profile (the declarations that select the facts), and no gap outside
the hops (for example an API version the target does not serve). A blocker of
the whole upgrade that no hop owns is cited on the last hop. Its scope text
names the reviewed removed-API rules, line reviews and notices; behaviour
changes without a removed API are not covered. Kubelet version skew is covered only when a kubelet version is declared
(`--kubelet-version-min`, `--kubelet-version-max`); the scope text of the
jump says which of the two holds, and without a declaration it says kubelet
skew was not checked. A hop that enters a line the declared kubelet versions are too old for is
`ATTENTION` with the action `before this hop (<from> -> <to>), upgrade kubelets to a
version between <minimum for the target> and <from>` (the stepwise path rolls
the nodes between its hops; a kubelet is never newer than the control plane), and
a summary names the kubelet version the path needs by its end, never a pass; the
finding of the direct upgrade stays `BLOCKED`, and the exit code does not change. Scan also computes the skew window from the
declared kubelet versions for every hop: a hop outside it with no signed rule is
`ATTENTION` with a line labelled `computed`, never a pass. The jump never
changes the verdict or the exit code.

## Gaps

Every gap has a reason, a detail and an action.

| Reason | When | What to do |
| --- | --- | --- |
| `LINE_NOT_ATTESTED` | The target line of a hop has no current review of its removed APIs, the review is inconsistent with the rules, the hop does not enter one line from the line before it, the hop stays within one line, a removal on the way has no reviewed rule, or an end of the hop is a Kubernetes pre-release. | Check that line's release notes by hand, or request coverage. |
| `INTERMEDIATE_LINE_NOT_COVERED_BY_RANGE` | A rule applies to some releases of a hop's line and not to others. Its result is not used. | Scan the hop with exact versions, or request a rule that covers whole lines. |
| `NO_REVIEWED_PATH_POLICY` | No reviewed upgrade-path policy, and the upgrade skips release lines. | Upgrade one minor line at a time and scan each hop. |
| `PATH_POLICY_NOT_CURRENT` | A path policy exists but its review is expired or withdrawn. | Use knowledge with a current policy; until then scan one line at a time. |
| `PATH_NOT_PLANNABLE` | The versions cannot be planned (equal versions, too many hops, a major change). | Check the versions, or scan each step. |
| `MAJOR_HOP_NOT_COVERED` | A jump crosses a major version. The change of major line is its own hop and no reviewed rule scoped to that transition decides it. It is never a pass by the absence of rules. | Read the project's upgrade guide for that major change, or request coverage. |
| `LINES_NOT_LISTED` | A jump crosses a major and the client holds no list of the release lines after the last reviewed line of the old major. Each such line needs its own review; none is assumed. | Look up those release lines and request their review, or check their upgrade notes by hand. |
| `DOWNGRADE_NOT_REVIEWED` | The target is older than the current version. | Prufyx checks upgrades only: see the project's docs on downgrades (the Kubernetes control plane has none), or swap `--from` and `--to`. |
| `COMPONENT_NOT_COVERED` | A targeted project is not evaluated by `scan` yet, or `scan` has no knowledge about a name Prufyx lists (see Component names: nothing about the upgrade was checked), or (the projects of the custom-resource table) only its custom-resource versions are, with the one-way notices and leads that overlap the hops of a jump and the steps upstream does not allow, or it is a declared chart hop, where only the chart's values rules are. Also when a rule of the project that reads no fact requires an intermediate version and the planned route does not stop on that line: `scan` does not judge the rule, and the gap names it. | Run `prufyx check cncf --project NAME`, or verify the rest of its upgrade notes by hand. For the intermediate rule, plan the upgrade through that line first. |
| `VERSION_SCHEME_UNSUPPORTED` | A version of a non-Kubernetes project is a well-formed token that is not `X.Y.Z` (for example linkerd `edge-24.11.8`). It is never compared; the project is not evaluated and the other projects are. | Name the stable `X.Y.Z` if you run one, or check the project by hand. |
| `PROJECT_NOT_IN_KNOWLEDGE` | With `--knowledge-db`, the selected per-project index has no target for a targeted project, so nothing about it was checked. | Update the knowledge database to a revision that covers it, or check by hand. |
| `VERSION_NOT_DETECTED` | No current version was declared and none was [detected in the manifests](#detected-versions). | Pass `--from kubernetes=VERSION` or set `current:` in `prufyx.yaml`. |
| `VERSION_CONFLICT` | The manifests give different versions for one project, or a usable version beside an unusable signal (`latest`, a pre-release, a label no container image confirms, a chart label the chart table cannot translate unless the same label value sits on a workload confirmed by its image), or a label that the container image of the same workload contradicts, or an image of the project in another workload at another version (a note names both versions), or one with no readable version (a note names the image, no image version). No version was detected. | Declare the version with `--from PROJECT=VERSION`. |
| `DECLARATION_MISSING` | Scope completeness, target apply or the distribution is not declared, the Helm values of a chart hop are not declared complete, or a Kubernetes hop has no declared lowest kubelet version. | Declare it with the flag or in `prufyx.yaml`, if it is true. |
| `DECLARATION_MISMATCH` | A declared kubelet version cannot be compared with the hop target (another major version) or with the distribution (not `official_upstream`), so the kubelet skew rule cannot decide; a declared kubelet is on a newer minor than `--from`, which never passes; it is exactly three minors behind a hop target (1.25 or newer), where the version-skew policy says two things; or it is too old for the target and the distribution is not declared as `official_upstream`. | Declare kubelet versions on the target's major version, or check the kubelet skew by hand. For a kubelet newer than `--from`, declare what runs now; if a node really runs it, check it by hand before the upgrade. |
| `DISTRIBUTION_NOT_COVERED` | The distribution is not `official_upstream` (`custom_build` or a provider: `eks`, `gke`, `aks`, `k3s`). | Check your distribution's release notes by hand. |
| `DOCUMENTS_TEMPLATED` | Documents with `{{ ... }}` or `${...}`. | Render them (`helm template`, `kustomize build`) and scan the output. |
| `DOCUMENTS_NOT_EVALUATED` | Nested or unresolved lists, paginated lists, objects of a kind other than `List` that hold a top-level `items` array, documents that are not Kubernetes objects, skipped symlinks or special files, hidden directories and files without a `.yaml`, `.yml` or `.json` name found in a scanned directory, or Helm values that set a key to `null`; for a project with custom-resource versions, also objects of custom-resource groups that no reviewed project owns; for a Kubernetes upgrade, also an input with no object of a Kubernetes API group, and an input that holds a [deployer object](#deployer-objects). | Pass only rendered Kubernetes objects; check unowned custom resources by hand. |
| `UNSUPPORTED_COMBINATION` | A support-range rule finds the planned combination outside its documented support range (see "Unsupported combinations"). | Follow the rule's next action, or accept the risk knowingly; the answer cannot pass. |
| `API_VERSION_NOT_SERVED` | A manifest uses an API version that was removed on a release line at or below the target (every removal Prufyx has reviewed, including those before 1.22 such as `extensions/v1beta1` workloads), and no reviewed rule decided it: it was removed at or before your current line, or on a line the upgrade enters where the rule is missing, left out by `--require-basis`, or could not decide (for example a missing declaration). The headline then says so instead of "no blockers". | Migrate it to a served version before upgrading and scan again; the `RULE_NOT_DECIDED` gaps for the step that enters the line say why no rule decided it (no rule for the line, a rule left out by `--require-basis`, a rule that covers only part of the step, or a rule that could not decide). |
| `NOT_ONE_STEP` | A Kubernetes upgrade goes over several minor versions. | Upgrade one minor version at a time. |
| `REMOVED_IN_TARGET` | The manifests use something other than an API version that the target release removed. See [removed things](#removed-things-other-than-api-versions). | Take it out before upgrading, then scan again. |
| `API_VERSION_NOT_REVIEWED` | A manifest uses a version of a reviewed kind that the reviewed removals do not name, or a version and kind of a Kubernetes API group that the reviewed list of the target line does not name as served; or that list is missing, not current, for another line or component, or rests on a basis `--require-basis` leaves out. The built-in lists name stable (GA) versions only (see "Served-API lists"), so a manifest whose pair is absent from the list of the target line is named here and never passes on that basis. | Check those versions against the target's API reference by hand, or request coverage. |
| `ALPHA_API_NOT_COVERED` | A manifest uses an alpha version of a Kubernetes API group (core, `apps`, `batch`, `autoscaling`, `policy`, `extensions` or `*.k8s.io`); removed-API reviews cover beta and stable versions only. | Check alpha APIs by hand for every line. |
| `EVIDENCE_EXPIRED` | The review of a rule is stale, withdrawn or not yet valid at `--now`. | Use a release with current knowledge, or check by hand. |
| `RULE_NOT_DECIDED` | A rule that applies could not reach a verdict, needs evidence `scan` does not collect, rests on consensus evidence that found nothing, or was left out by `--require-basis`; for a chart hop, also a Kubernetes version that was not declared, or values rules that name more keys than a set can hold. | Run the matching `prufyx check cncf` route, or check by hand. |

### Deployer objects

`scan` renders nothing. These objects say what is applied without being it: a
kustomize `Kustomization` or `Component`, a Flux `Kustomization` or
`HelmRelease`, a k3s `HelmChart` or `HelmChartConfig`, an Argo CD
`Application` or `ApplicationSet`, a Crossplane `Composition` or provider
`Object`, an Open Cluster Management `ManifestWork` or
`ManifestWorkReplicaSet` or `AddOnTemplate`, a Fleet `Bundle` and an OpenShift `Template`. Their
charts, patches, values and embedded objects are not followed. A Kubernetes
upgrade over an input that holds one is never a pass. The list is closed: a
carrier of another kind is not recognised. The `DOCUMENTS_NOT_EVALUATED` gap names the
files; render them (`helm template`, `kustomize build` or the like) and scan
the output. An output that still holds such an object, for example a
`HelmRelease` that `kustomize build` writes, stays `UNKNOWN`. Removed API
versions in the other manifests still block. As with any `UNKNOWN`, `--fail-on
blocked` exits `0` here unless something else fails the run.

One thing is taken from a kustomization: a `$patch: delete` file that it names
as a patch with no target is not applied and is left out, and so is the object
of that name in a file it names as a resource. An object another kustomization
of the input takes without deleting it still blocks, as does one deleted through
a directory or by a patch written inside the kustomization. Nothing is left out
when the input holds a link, or a kustomization file that was not read.

A document with template syntax (`{{` or `${` in a string) is not read in full,
nor is a file searched as text that holds a mark of a template.
Every such document is named in the report with its file and line, and with its
`apiVersion` and `kind` when both are literal. The answer is never a pass: it
is `UNKNOWN` unless something blocks. Under `--fail-on blocked`, a partly read
document does not change the exit code (it stays `0` unless something else
fails the run), and a document or file that is not read makes it `11`. So exit
`0` under `--fail-on blocked` does not mean that a partly read document was
checked: the other checks read documents of every kind at any depth, and none of
them read it. A partly read document is not counted as checked either: a scan
that read or checked nothing else of the input keeps exit `11`. Render the
manifests and scan the output.

- **`partly read: removed-API check only`**: `apiVersion` and `kind` are
  literal (for a `List`, those of every item), and the Kubernetes upgrade was
  checked. Only the removed-API check reads it: a removed version in it blocks
  or is reported like one in any other document. Finding none says nothing
  about the document.
- **`not read`**: `apiVersion` or `kind` is not literal, the file does not
  parse, the document may never be rendered (see below, and any file with a
  template action in a comment), or no Kubernetes upgrade was checked.

When an input document cannot be read as part of the apply set (for example a
templated document next to rendered ones), a removed API version used by a
document that was read is still a blocker, as long as that document is applied
as written whatever the unread documents hold. A document that may not be
rendered at all is not used as evidence:

- a document in a file where an unread document opens or closes a template
  action (`if`, `range`, `with`, `define`, `block`, `else`, `end`) that it does
  not close within one value, because the action can enclose the other
  documents of the file;
- in a raw Helm chart (a directory with a `Chart.yaml`), a document under
  `templates/tests/`, or under `charts/` in a subchart that `Chart.yaml` does
  not list as a dependency without a `condition`, `tags` or an `alias`;
- a Helm test hook (`helm.sh/hook: test...`), which only `helm test` applies.

A mark of a template in a YAML comment is not seen in a document that was
read; pass rendered output to be sure. A mark is what can add, remove or
repeat lines when a renderer runs: an action, a block or a section of an
engine of templates (Go and Helm, Mustache, Handlebars, Jinja, ERB, a
directive of Terraform). A shell variable or length, `$VAR`, `${VAR}` or
`${#VAR}`, and a format string such as `%{http_code}` are no marks: they fill
in a value and cannot switch lines on or off (in a comment, after a space, as
in `# $VAR`; written directly after `#` it is a mark by its form); where one
stands as the value of a key the scan reads, the gap that names the key applies. In a manifest or a
node file a comment is also a mark by its form: the sign directly after `#` is
not a space, a tab, the end of the line, a letter, a digit, `#`, `-`, `!`, `=` or a
quote (as in `#@` of ytt), or it is `#if`, `#elseif`, `#else`, `#end`,
`#foreach`, `#set` or `#macro` (Velocity). The scan reads rendered files:
conditions that look like ordinary words in a comment, such as line statements
of Jinja with a prefix of their own or delimiters of your own such as `[[ ]]`,
are not recognised.
Absence is never concluded from a partial set, so every other
removed-API fact stays undecided, a rule that also depends on what the
unreadable documents contain stays undecided, the unreadable documents are
listed as omitted with their gap, and the answer is never a pass. This is the
same as for one file in `prufyx check cncf`. Fix the named documents and scan
again: a blocker may also be hidden inside them.

A patch upgrade within one minor line (for example `1.30.4 -> 1.30.5`) is
never covered by a line review and always names `LINE_NOT_ATTESTED`; check the
patch release notes by hand. For a project of the custom-resource table, a
patch upgrade can instead get a [patch step](custom-resources.md#patch-step-inside-one-line),
which says only that no served custom-resource version is lost between the two
releases and does not judge your manifests.

A Kubernetes upgrade over several minor versions (1.29 to 1.32) is not one
step: the control plane moves one minor version at a time. `scan` judges each
step, and the answer is never a pass: it is `UNKNOWN` (exit `11`, gap
`NOT_ONE_STEP`) with the first line naming the versions to go through (`not one
step, go through 1.30, 1.31, 1.32; each step is judged below`), or `BLOCKED`
(`10`) when a step breaks. The words `each step is judged below` are left out
when a step is not decided, and other unchecked areas are counted on the same
line. The `stepwise` answer speaks of the steps, not of
the span. `check cncf --project kubernetes` answers `BLOCKED` for a pair its
version-skew rules name.

When the plan has more than one hop, the whole upgrade is also evaluated as one
transition. For an upgrade across several lines that transition carries only
the flow-control fact, so a rule reviewed for that exact pair but reading
another removal fact cannot be decided there; it is reported as a gap, never
as a pass, and a blocker is never lost.

A rule that reads no fact and requires an intermediate version (a mandatory
intermediate, for example "go through 1.34 first") is evaluated on every hop and
on the whole upgrade whenever the transition matches it. It blocks a direct skip
over that line and is satisfied by a plan that stops on the intermediate line.
It never gives a pass, and a transition it does not match gets no claim from it.

## Removed things other than API versions

A Kubernetes scan also names uses of things that a release removed. No rule
decides them: each is a gap, so the answer is never a pass, except an option or
a feature gate that its component was
[seen to refuse](#options-a-component-was-seen-to-refuse), which blocks. What
was removed, from which release and where it can stand is in
one data file, with the upstream source of every row:
[kubernetes-removed.json](../internal/scanrun/data/kubernetes-removed.json).
A thing is read only from its carrier:

- volume types in PersistentVolumes and in every `volumes` list at any depth
  (every workload kind with a pod template, List items, custom resources), and
  the in-tree drivers also in a StorageClass `provisioner`;
- host paths to the Docker or dockershim socket (and their Windows pipes);
- options and feature gates in the `command` or `args` of a Kubernetes
  component (known by its program, image name or container name) and in the
  options kubeadm passes on (also inside Cluster API `KubeadmControlPlane` and
  `KubeadmConfig` objects and their templates); removed admission plugin names
  are read from the admission plugin list of any container;
- fields, API versions, scheduler plugins and feature gates of component
  configuration documents, also when a ConfigMap holds one as text;
- Kubernetes annotation keys, and kubeconfig credential plugins.

| Gap | When |
| --- | --- |
| `REMOVED_IN_TARGET` | The target release is at or past the row's release. It keeps its exit code under every `--fail-on` value and fails the GitHub Action step, like `API_VERSION_NOT_SERVED`. A Docker socket path is named only on an upgrade that crosses 1.24. |
| `RULE_NOT_DECIDED` (redirected in-tree driver) | The upgrade crosses the release that removed the in-tree driver: a CSI driver the scan cannot see has to serve the volume. |
| `RULE_NOT_DECIDED` (feature gates) | A Kubernetes component sets any feature gate and the upgrade crosses a release line. Only the gates a component was [seen not to start with](#feature-gates-a-component-was-seen-not-to-start-with) are judged. |
| `RULE_NOT_DECIDED` (unread configuration) | A ConfigMap names a component configuration that cannot be decoded, and the upgrade crosses a release line. |
| `RULE_NOT_DECIDED` (configuration that is not read) | Node or component configuration is written where it is not read, and the upgrade crosses a release line. |
| `RULE_NOT_DECIDED` (argument variable) | A whole argument of a Kubernetes component is a variable, and the upgrade crosses a release line. |

These layouts are not read. They keep the answer open and never block:

- a component configuration held as text outside the `data` of a ConfigMap (the
  `stringData` of a ConfigMap, a file of a Cluster API object, a value of a
  custom resource);
- the keys or paths of a k3s or RKE2 configuration, or a component
  configuration, in Terraform (`.tf`, `.tfvars`, `.hcl`), Nix (`.nix`),
  cloud-init, a script or a template file, or inside another object;
- the text of a patch: a removed option in it is named, also in the inline
  patch of a `kustomization.yaml` without a `kind`, and in a JSON patch of a
  Cluster API `KubeadmConfig` whose last path segment or value names it;
- a container of a patch with no image and no command: a removed option in it
  is named, whatever program it is for;
- an argument that is one variable (a `$(NAME)` after an option that is known
  to take a value, written without `=`, is that value and is not).

In a directory, the files ending in `.tf`, `.tfvars`, `.hcl`, `.cfg`, `.sh` or
`.nix`, template files and files named `user-data`, `userdata`, `cloud-config`
or `cloud-init` are not read as manifests, but their text is searched for those
keys and paths. None of their text is printed; a gap names the file. What is
searched is part of the input digest. Such a file never refuses the scan: one
that the permission check of manifests would refuse, one that cannot be read,
and one past 1024 such files or 32 MiB of them is not used and is taken to
carry such settings. A file whose text holds a mark of a template anywhere, a
comment included, is not read whole either: it is taken to carry such
settings, a gap names it, and the exit stays `11` under `--fail-on blocked`.

A block is also left out, and the gap says why (for a feature gate the
component was seen to refuse as for an option), when the file of the object
holds a mark of a template anywhere, a comment included, by one rule for the
marks of Go, Jinja, ERB, Terraform, Mustache and Handlebars, and by the form of
a comment as above, ytt and Velocity among them (every document of
the file, and only for the removed options, gates and settings: an object at a
removed API version in it still blocks on that version), when a kubeadm setting is written beside a `null` for
the same name, and when a templated cluster configuration may name another
image registry.

Below a row's release nothing changes. The gap names the kind, the field, the
file and the line the object starts on, the release and the upstream source,
never a value from the manifests.

Not found: kubelet options set in systemd units or environment files, the node
operating system and container runtime (cgroup v1, CRI v1alpha2), CI scripts,
a host path that mounts a whole directory holding the socket (such as
`/var/run`), anything set only by a Helm value or a tool and not rendered into
the manifests, static Pods that reference API objects (1.34), the kube-proxy
iptables wait-interval option (1.34, its name is not in the release note),
kubeadm's flex-volume support (1.36), and the kubelet's run-once mode: the 1.32
release note says it was removed, but the `--runonce` option is still accepted
by later kubelets, so it is not listed. Also not read: the component settings of
a kops `Cluster` or of other installer formats, files and commands that a
Cluster API object writes on a node, a component run under another image and
container name than its own, and a wrapper other than a shell, `env`, `tini` or
`dumb-init`.

### Options a component was seen to refuse

For some command-line options of the Kubernetes components, the component
itself was run at both releases: one accepted the option and the next refused
it. Such a row of the table has a `seen` entry per component and option, with
the refusal message word for word, the release that accepted the option, the
release that refused it and the date. The scan is then `BLOCKED` (exit `10`,
rule id `kubernetes.removed-flag.<component>.<option>`, evidence basis
`empirical`) only when all of these hold:

- the upgrade goes from below the release in the table to it or past it, and
  neither end is a pre-release;
- the distribution is declared `official_upstream`, and `--require-basis`, when
  given, includes `empirical`;
- the option is in the `command` or `args` of a container whose first word is
  that component, spelled as it was seen (`--name` or `--name=value`, before any
  `--`);
- the container image is named after the component (an architecture suffix is
  allowed) and tagged `v1.N.P`, with `N` not below the `--from` minor version.

The same options also block in kubeadm `extraArgs`: `apiServer`,
`controllerManager` and `scheduler` of a `ClusterConfiguration`, and
`nodeRegistration.kubeletExtraArgs` of an `InitConfiguration` or
`JoinConfiguration` (also when a ConfigMap holds the document). The conditions
on the command line and the image are then replaced by these:

- the `apiVersion` is `kubeadm.k8s.io/v1beta1` to `v1beta3` with a map, or
  `v1beta4` with a list of `name` and `value`, and every entry of the section
  can be read;
- the option name is spelled as it was seen, without leading dashes;
- no `ClusterConfiguration` among the inputs (also inside Cluster API objects)
  names another `imageRepository` than `registry.k8s.io` or `k8s.gcr.io`, a
  `kubernetesVersion` that is not `v1.N.P` or `stable`, or one below the `--from`
  minor version, and none is held in a ConfigMap that cannot be decoded;
- kubeadm does not take the option out of the kubelet's options itself. It
  removes `container-runtime` during the upgrade to
  [1.26](https://github.com/kubernetes/kubernetes/blob/v1.26.0/cmd/kubeadm/app/phases/upgrade/postupgrade.go)
  and `pod-infra-container-image` during the upgrade to
  [1.35](https://github.com/kubernetes/kubernetes/blob/v1.35.0/cmd/kubeadm/app/cmd/phases/upgrade/postupgrade.go),
  so these two never block from `kubeletExtraArgs` and stay a gap. A node that
  joined with such a configuration afterwards may still have the option.

The fix of a kubelet finding from `kubeletExtraArgs` also names
`/var/lib/kubelet/kubeadm-flags.env`: kubeadm reads the configuration when a
node is initialised or joins, so an existing node keeps the option in that file.

kubeadm configuration embedded in Cluster API objects does not block. Images
replaced by kubeadm `patches`, and a templated or unsupplied
`ClusterConfiguration`, are not seen.

Anything else stays the `REMOVED_IN_TARGET` gap described above: configuration
files, a shell or another wrapper, an `args` list that does not start with the
program, an underscore spelling, another image, an image without a release tag
or pinned behind the cluster, a provider distribution (except as said under
[k3s and RKE2 configuration files](#k3s-and-rke2-configuration-files)), and every
option without a `seen` entry. An option that was seen accepted and without effect gets no
`seen` entry and stays a gap. The entry says what the two releases named in it
did; other releases are decided by the release in the table.

To repeat an entry yourself, see
[Check a removed-setting row](check-a-row.md).

A finding of a removed option cites no pinned source lines: it quotes the
refusal and links the upstream changelog. It keeps exit code `10` under every
`--fail-on` value of the command line.

### Feature gates a component was seen not to start with

The same holds for feature gates that `kube-apiserver`,
`kube-controller-manager`, `kube-scheduler`, `kubelet` or `kube-proxy` took at
one release and did not start with at a later one. The rows of the table with
carrier `feature-gate` list the gates; their `seen` entry per component has the
refusal message (`NAME` and `VALUE` stand for the gate and its value), both
releases and the date. The scan is then `BLOCKED` (rule id
`kubernetes.removed-feature-gate.<component>.<gate>`) under the conditions
above, where the release is the one the refusal was seen in, which can be
earlier or later than the one upstream documents. The gate is read from
`--feature-gates`, with the list attached or in the next word, from every
occurrence, as `Name=true` or `Name=false`.

Gates in the `feature-gates` entry of kubeadm `extraArgs` block under the
kubeadm conditions of the section above.

A gate set in `featureGates` of a `KubeletConfiguration` or
`KubeProxyConfiguration` (also inside a ConfigMap) that the table lists as
removed is named in a `REMOVED_IN_TARGET` gap. It blocks only when the table
records, in `configSeen`, that the component was seen twice not to start with it
from a configuration file. The table records no such sighting today, so these
stay `UNKNOWN`.

Everything else stays the feature gates gap (`UNKNOWN`): a `kube-proxy` with
`--config`, any other gate or value, an empty or missing value, and a list with
an entry the component cannot parse. That gap is also kept beside a finding,
because the other gates are not judged.

### k3s and RKE2 configuration files

Of a document without `apiVersion` and `kind` in a file that is a k3s or RKE2
configuration file by its name and place (`config.yaml`, or a `.yaml` or `.yml`
file of a `config.yaml.d` directory), `scan` reads the keys
`kube-apiserver-arg`, `kube-controller-manager-arg`, `kube-scheduler-arg`,
`kubelet-arg` and `kube-proxy-arg` (also with a `+` suffix), whether
`disable-apiserver`, `disable-controller-manager`, `disable-scheduler`,
`disable-kube-proxy` or `disable-agent` is set to anything but `false`, and
nothing else. Any other document without `apiVersion` and `kind` that carries
these keys, a file of values of a chart for example, is not read as one: it is
named as configuration that is not read and holds a block, as an unread file
does. A configuration read from the standard input (`-`) is never one for
certain, because an input without a name has no known name and place: the
answer is `UNKNOWN` and the gap names the input. Removed options and feature
gates in a configuration file are named in `REMOVED_IN_TARGET` gaps; the
document is still reported as not a Kubernetes object, or as templated when a
value of it holds template syntax. They block
(exit `10`) only when the table records, in `distributionSeen`, that the declared
distribution refused that option or gate of that component. The other conditions
of a block stay: the upgrade crosses the release, neither end is a pre-release,
and `--require-basis`, when given, includes `empirical`. No file of the input may
set the same key (without `+`) without that option or gate, because the order in
which files are read is not known. A gate blocks only when it is set to `true`,
the list has one `feature-gates` entry whose every gate can be read, and no other
list of the component gives feature gates without setting it to `true`.

With `--distribution k3s`, these block today, and nothing else in these files
does:

| Upgrade crosses | `kube-apiserver-arg` | `kube-controller-manager-arg` | `kubelet-arg` |
| --- | --- | --- | --- |
| 1.24 | `insecure-port`, gate `NamespaceDefaultLabelName` | `port`, gate `NamespaceDefaultLabelName` | none |
| 1.26 | `logtostderr`, gate `DefaultPodTopologySpread` | `logtostderr`, gate `DefaultPodTopologySpread` | `logtostderr`, gate `DefaultPodTopologySpread` |
| 1.27 | gate `CSIMigration` | `pod-eviction-timeout`, gate `CSIMigration` | `container-runtime`, gate `CSIMigration` |

Each was seen on k3s: one release took it from the configuration file and the
next refused to start with it. Nothing of a component's list blocks, and the gap
says why, when any file of the input disables that component
(`disable-agent` disables the kubelet and kube-proxy), because k3s then does not
pass the list to it; or when a list of that component has template syntax and so
cannot be read: a gap then names the key and the file, and the answer stays
`11` also under `--fail-on blocked`. No setting of any component blocks, and
the gap names the file, when an input may be a k3s configuration file and is
not read as one: a file that does not parse because of template syntax, a file
encrypted with SOPS that names no `apiVersion` or `kind`, a document that is
not a mapping, a mapping that names no `apiVersion` or `kind` and has a
templated key, a mapping that holds these
keys beside an `apiVersion` or `kind`, a file that holds these keys and has
several documents or an empty document first (k3s reads one document), a
symlink, a special file, a file with `.yaml` or `.yml` inside another name, a
file whose name ends in `.j2`, `.jinja`, `.jinja2`, `.tmpl`, `.tpl`, `.gotmpl`,
`.tftpl`, `.erb`, `.ctmpl`, `.envsubst`, `.mustache`, `.template`, `.hbs`,
`.liquid` or `.njk`, a file with `{{`, `}}`, `{%`, `%}`, `<%` or `%>` after a
`#` on a line (a shell variable after a space in a comment is no mark), a file
with a comment that is a mark by its form (see above), a file with `{%`,
`<%`, a `%{` directive of Terraform (`if`, `else`, `endif`, `for`, `endfor`),
`{#` not after a `$`, `#}`, a Go template comment (`{{/*`), a Mustache section tag
(`{{#`, `{{^`, `{{/`), a Mustache or Handlebars comment (`{{!`), any of these
tags with Handlebars whitespace control (`{{~#`, `{{~^`, `{{~/`, `{{~!`) or a
`{{` `if`, `range`, `with`, `define`, `block`, `else` or `end` action anywhere
(neither when every document of the file names an `apiVersion` or `kind`), or
a hidden directory. Such an entry need not belong to k3s: a chart template, or
values that carries these keys, in the same input does this too. The hidden
directories `.git`, `.github`, `.gitlab`, `.circleci`, `.vscode` and `.idea`
belong to other tools and do not do this; files with other names do not
either. A file that certainly is no input by its name holds nothing, whatever
it holds: `.yamllint`, `.yamlfmt`, a backup (a name ending in `~`, `.bak` or
`.orig`) or the swap file of an editor (`.swp`, `.swo`). A file that cannot be
decoded otherwise, or exceeds a bound, refuses the whole scan. RKE2 cannot be
declared as a distribution, so an RKE2 file never blocks. Talos machine
configuration and Kubespray variables are not read.

## One-way changes

Some reviewed transitions cannot be rolled back. When such a notice applies to
a hop, the human output lists it after the gaps under `ONE-WAY CHANGES (N)` as
`cannot be rolled back: <rule>` with `before you upgrade: <reviewed text>`, and
JSON lists it in `notices`. A notice that applies but could not be established
(for example its review expired) is listed as not established, with the
reason. Notices never change the headline, the exit code, the gaps or the
findings, and the absence of a notice never means a rollback is possible.

## Evidence bases

Each finding names its evidence basis. A `consensus` rule (two independent
model readings with verified citations) may block, and the human output says
how many findings rely on model consensus; where a consensus rule finds
nothing, its hop is not decided (`RULE_NOT_DECIDED`), because consensus never
establishes a pass. A `lead` rule (one unverified model reading) never blocks
and never passes: when you add `lead` to `--require-basis`, a lead that would
block is listed under `UNVERIFIED LEADS (N)` (`leads` in JSON) as
`unverified lead (does not block)` with what is worth checking, and it never
changes the answer. Without `lead` in the list, leads are left out and only
counted. When the trust policy leaves out a rule that applies, the first lines
after the headline and `trustPolicy` in JSON say so.

The trust policy also selects the evidence that completeness rests on. A line
review, an upgrade-path policy or a served list whose evidence basis is not in
`--require-basis` is not used: the hop names `LINE_NOT_ATTESTED`, the path
names `NO_REVIEWED_PATH_POLICY`, and the manifests name
`API_VERSION_NOT_REVIEWED`, each saying that `--require-basis` left the
record out.

## Unsupported combinations

A support-range rule says that a combination is outside a documented support
range, which is not the same as broken. When one applies to a hop, the human
output lists it under `UNSUPPORTED COMBINATIONS (N)` with the rule, its reason
and its next action (`unsupported` in JSON). It is never a blocker and never a
pass: the hop names `UNSUPPORTED_COMBINATION`, so the answer cannot pass while
it stands.

## What is not checked

- Node and kubelet version skew, unless you declare the kubelet versions (see
  "Declared kubelet versions"): even then only the versions you declared are
  evaluated, never the nodes.
- Live cluster objects, CRDs, stored versions, admission behaviour, and
  component configuration beyond what is said below.
- Besides API versions, `scan` looks in the supplied manifests for
  [things a release removed](#removed-things-other-than-api-versions): volume
  types and in-tree provisioners, Docker socket paths, options, admission and
  scheduler plugins, configuration formats and fields, annotations, credential
  plugins and feature gates. It does not judge them: the answer for such a use
  is `UNKNOWN`, never `BLOCKED` (another rule may still block the scan), except
  an option or a feature gate that its component was
  [seen to refuse](#options-a-component-was-seen-to-refuse). The list was made from the upstream changelogs by keyword and can miss one, so
  no gap does not mean nothing was removed.
- Projects other than Kubernetes (reported as `COMPONENT_NOT_COVERED`); for
  the projects of the custom-resource table only custom-resource versions are
  checked, with the one-way notices and leads that overlap the hops of a
  [jump](#upgrades-through-several-minor-lines-jump) and the steps upstream does
  not allow. Prometheus stays `COMPONENT_NOT_COVERED`, but its reviewed
  configuration-key rules are decided from the `prometheus.yml` of a ConfigMap
  that the one upstream Prometheus container (image tag equal to the current
  version) mounts and names with `--config.file`; anything that cannot be
  followed, or candidates that answer differently, stays `UNKNOWN` with the
  reason. Anything that may run another Prometheus and is not followed, and any
  kustomize, Helm release or Argo document, stops a pass. A note names the
  workloads the answer is about and the containers no known project accounts
  for. A server with a renamed image and no Prometheus argument, name or label
  is not recognised.
- For a declared chart hop, anything but the chart's values rules and the
  Kubernetes version it needs.

## Declared kubelet versions

The Kubernetes version-skew policy needs the kubelet versions, which a manifest
does not hold. Without them every hop has a `DECLARATION_MISSING` gap, whatever
its target, with the action to add `--kubelet-version-min X.Y.Z` (and
`--kubelet-version-max` for a mixed fleet) or `minimumKubeletVersion` in
`prufyx.yaml`.

The policy applies to every hop, with or without a published rule:

| Lowest kubelet against the hop's target | Answer |
|---|---|
| more than three minors behind (two for a kubelet below 1.25) | `BLOCKED` |
| exactly three minors behind (kubelet 1.25 or newer) | `UNKNOWN`: the policy says "up to three minor versions older" and, before upgrading `kube-apiserver`, "within 2 minor versions of the new API server version" |
| at most two minors behind | no gap from this check |

On a distribution other than `official_upstream` a kubelet that is too old is a
gap, not a block.

```sh
prufyx scan manifests/ --from kubernetes=1.35.2 --to kubernetes=1.37.0 \
  --distribution official_upstream --resource-scope-complete --target-api-apply-required \
  --kubelet-version-min 1.33.0
```

- The versions are evaluated by the same predicate as
  `check cncf --component-config` (`declarations.minimumKubeletVersion`): the
  lowest kubelet is too old when it is more than three minor versions behind
  the target (two when it is older than 1.25), and the highest (the maximum,
  else the minimum) is too new when its minor is above the target's. Patch
  levels are ignored.
- Published skew rules exist for targets 1.33 and later only. On every other
  hop (an earlier target, or a patch step) a block comes from the same policy
  page and is listed as `kubernetes.kubelet-version-skew.policy.<line>`.
- Declare the versions the nodes run now, not the versions you plan to roll out.
  A kubelet must never be newer than the control plane, before an upgrade as
  well as after it. When the highest declared version is on a newer minor than
  the `--from` Kubernetes version, the scan is never `PASS`: it reports a
  `DECLARATION_MISMATCH` gap that names both versions (exit 11), or `BLOCKED`
  when a skew rule blocks the target.
- A value is exactly `x.y.z`: no `v`, no build suffix, no leading zeros, no
  minor-only form. A maximum needs a minimum and is not below it. Anything else
  is a usage error (exit 2): it is never ignored and never read as a pass. A
  version on another major than the hop target cannot be compared and leaves
  the rule `UNKNOWN` with a `DECLARATION_MISMATCH` gap that names the declared
  and the target version.
- Only `--distribution official_upstream` is evaluated, as for the check route.
  The fact does not need `--resource-scope-complete` or
  `--target-api-apply-required` (they describe manifests), but a hop cannot be
  covered without them, so these flags alone never produce a pass.
- The declared versions are applied unchanged to every hop of the plan.
  Upgrading nodes between hops is not modelled. With 1.35.2 to 1.37.0 and a
  minimum of 1.33.0, hop 1.36 is three minors behind and stays `UNKNOWN`, and
  hop 1.37 is `BLOCKED`.
- Everything that rests on the declaration says so: the finding and the
  `--show-passes` entries carry "declared kubelet versions, not observed" (a
  skew finding has no manifest location), the report ends with `kubelet
  versions: declared min X (max Y) via flag; declared by you, not observed`,
  and the JSON has `provenance.kubeletVersions` (`minimum`, `maximum`,
  `source` as `flag`, `file` or `mixed`, and `observed: false`). The standing
  scope limit reads "kubelet version skew evaluated from declared versions
  only, nodes not observed". Without a maximum, the report says the maximum is
  taken as the minimum.
- A declaration that is too high turns a real violation into a pass of this one
  rule. Declare only what is true. The declaration changes nothing else: not
  the manifests' facts, the line reviews or the served lists.

## Locations and `--redact`

In the human and Markdown output a finding lists at most five of the objects
that matched, then `... and N more`; the JSON report lists every one. Each
location names: file (as you passed it), document index, item index inside a
`List` (`-1` otherwise), the line of its `apiVersion` when known, kind,
namespace and name. Values are never printed,
and Secret payloads are dropped when the input is read. With `--redact`, the
file, namespace and name are replaced by `sha256:` digests of their text, and
error messages leave out paths. These are plain digests, not anonymisation:
the same name always gives the same digest, so a short or common name (such as
the namespace `default`) can be recovered by guessing. Under `--redact`,
locations are ordered again by their digests, so that their order does not
show how the original paths sort.

## Input permissions

By default (`refuse-writable`) a file that other users can write is refused,
and a file that other users can read is accepted with one note:
`note: N input files are readable by other users; use --input-permissions strict to refuse them`.
`--input-permissions strict` refuses any group or other permission, a file
owned by another user and a file with several hard links. Standard input has no
mode, so the policy does not apply to it. `prufyx.yaml` is read under the same
policy.

## Removed flags in container args (Cortex, Thanos)

For Cortex and Thanos `scan` reads the rules about removed command-line flags
from your manifests, with the same readers as `prufyx check cncf`. Pass the
manifests rendered for the target version and declare `--from` and `--to`. A
container is recognised as the project by its image repository or its name, or
because you tie its image with `--project-image thanos=REPOSITORY`; the image
must carry the target version. Every answer is about the recognised workloads,
which it names, and it counts and names the containers of no known project.

A `--project-image` declaration can be wrong, so it only adds to the answer
(this holds for the Prometheus configuration rules too). The manifests are read
without your declarations and with them: a finding of either reading stands,
and a rule passes only when both readings pass it. No rule passes on an image
that is the project's on your word alone; a finding read from such an image
says that it rests on your declaration. A repository that another project is
known to publish is refused with exit `2`.

A rule passes only when every recognised workload was read and none holds the
flag, and it blocks when any one holds it. It stays undecided, with the reason,
when nothing is recognised; when the project also runs in an init container or
a workload kind that is not read; when the manifests hold a custom resource that
may create workloads (every one except `cert-manager.io` certificates and
issuers and the Prometheus operator's monitors, probes, rules and servers);
when a document could not be read; when the removed flag is written anywhere
else in the manifests; or when any container has a command or args that cannot
be followed: a shell or a script, `-c`, a program from a mounted file, an
argument file, or a variable that may become a whole flag. The rules about flags
you run now stay undecided: `scan` takes no render of the current installation.
Nothing else about these upgrades is checked, so the answer is never `PASS`.

As with `prufyx check cncf`, arguments built into an image or generated at run
time are not read.

## Helm chart values

**`scan` has no chart values rule yet.** The reviewed chart-source table ties
some charts to their projects, and the mechanism below is in the program, but
the knowledge that `scan` reads holds no rule about a chart's values or the
Kubernetes version a chart needs. A declared chart hop therefore answers
`UNKNOWN` (exit `11`, `COMPONENT_NOT_COVERED`) today. This section describes
what the mechanism does once such a rule exists.

One narrow chart values check is shipped outside `scan`:
`check cert-manager-values --from 1.20.3 --to 1.21.1 --values values.json`.
It looks for three values keys that the 1.21.1 chart removed and answers
`BLOCKED` (exit `10`) when one is present. It answers for that step of that
chart only, and it is not a full check of the values file or of the upgrade.
`scan --chart cert-manager=cert-manager` over the same step and the same values
answers `UNKNOWN`.

A project installed with a Helm chart can be scanned as a chart upgrade:
`--chart keda=keda --from keda=2.15.0 --to keda=2.16.0` reads the two
versions as versions of the chart `keda`, and the hop is shown as
`chart keda 2.15.0 -> 2.16.0`. Nothing is inferred from manifests,
`Chart.yaml` files or GitOps objects: without `--chart` (or
`declarations.helm` in [`prufyx.yaml`](scan-config.md)) the same versions are
application versions, evaluated exactly as before.

The chart must be tied to the project by one current row of the reviewed
[chart-source table](chart-identity.md). A chart with no row, a withdrawn or
expired row, several rows without `@SOURCE`, a source that is not reviewed,
or a chart declared for a project without a target version is refused with
exit `2`.

A declared chart hop is checked only against rules about the chart: rules
about which values keys the chart requires or no longer accepts, and the
Kubernetes version the chart needs. Application rules are never selected for
a chart hop, and chart rules are never selected for an application hop. The
hop is always one direct step between the two chart versions, even across
several release lines or a major version change; a chart rule for a
transition inside a longer step is reported as not decided
(`INTERMEDIATE_LINE_NOT_COVERED_BY_RANGE`), never as a pass. The rest of the
chart upgrade and the application upgrade are named as a
`COMPONENT_NOT_COVERED` gap, so the answer for that project is never a pass
on its own. A rule about the Kubernetes version needs `--to kubernetes=X.Y.Z`
(and `--from kubernetes=` for the current side); without it the rule is
undecided (`RULE_NOT_DECIDED`) and the gap says which flag to add.

The values are merged as Helm merges user values: the files in order, then
the `--helm-set` assignments. Each file must be one strict YAML document
whose top level is a mapping, with text keys, no anchors, aliases, merge keys
or custom tags, no duplicate keys and no keys that YAML 1.1 reads as a
boolean or null (`on`, `yes`, `null`, ...); anything else is refused with
exit `2`. Values files are read under the input permission policy, never
from standard input and never through a symbolic link.

From the merged values `scan` builds the set of values keys that are set:
every key with a value other than `null`, through mappings (a key holding a
mapping counts, and so do the keys inside it; a list is one value). Only
the keys some rule of the project names are kept, so the evaluation input
does not depend on unrelated values. A required key is confirmed only when:

- `--helm-values-complete` is given (otherwise `DECLARATION_MISSING`), and
- no key is left set to `null` after the merge: a null removes the chart's
  default at that key, so the set is not known completely
  (`DOCUMENTS_NOT_EVALUATED`).

A forbidden key that is present blocks whether or not the set is complete. If
the rules name more keys than one set can hold (256), or a rule reads the set
other than as a set of keys, the chart's values rules are undecided
(`RULE_NOT_DECIDED`). A finding of a chart rule lists the values keys it is
about under `keys:` and has no manifest location.

Values are never printed, not even in an error: a refused `--helm-set` is
named by its position. Key names are printed: a chart finding lists the
values keys it is about, and the null gap names the key set to `null`.
`--redact` does not hide key names; it replaces the values file names as it
does for manifest paths. The report names each values file with its digest,
the number of assignments, whether the values were declared complete, and one
digest over all of them (`provenance.helmValues` in JSON); assignments are
identified by digest only. A `--helm-set` whose key passes through a value
that is not a mapping (`a: 1` with `--helm-set a.b=2`) is refused, as Helm
refuses it.

## Detected versions

You do not have to declare `--from PROJECT=VERSION` for every project. For a
target project with no declared current version, scan reads it from the labels
of the manifests it already holds. It reads no other input and uses no network.

Signals, in order of trust (both are exact matches, never guesses):

1. `helm.sh/chart: CHART-VERSION`, where CHART is a reviewed chart of the
   project and the reviewed chart table gives the application version that
   chart version installs. The chart version alone is never used as the
   application version.
2. `app.kubernetes.io/name` equal to the project name, with
   `app.kubernetes.io/version` a strict `X.Y.Z` (one leading `v` is dropped).

Labels on a workload's pod template are read too. A label is only what whoever
rendered the manifests wrote down. A Helm chart often keeps its old
`app.kubernetes.io/version` when you set another image tag, so a label counts
only when the container images of the same workload agree with it:

- `app.kubernetes.io/version` counts if the regular containers whose image the
  reviewed image table recognises as this project all carry exactly that
  version. A project the image table has rows for (in any state) is confirmed by
  a recognised image only: the same name can belong to another product (a
  `dragonfly` workload on `ghcr.io/dragonflydb/dragonfly` is not the project
  whose rows list `dragonflyoss/*` images), and a mirrored image is not
  recognised, so for such a project scan asks you for `--from`. For a project
  the image table has no row for, the name label is trusted to name the
  project, and the label counts if no image is recognised and every regular
  container of the pod template has that version as its tag.
- `helm.sh/chart` counts only if a regular container of the same pod template
  is an image the image table recognises as this project, at exactly the
  application version the chart table gives. A project with no image row never
  gets a version from this label.
- Labels on the workload object and on its pod template are both checked
  against that workload's own pod template.
- Init containers are never read. A digest without a tag, no tag, `latest`, a
  tag that is not a plain version (a pre-release such as `2.12.0-rc1`, or `v`
  where the image row's tag scheme has none), a tag beside a digest that the
  image row does not trust, an unknown repository (for the chart label) and a
  workload with no container give no evidence, so nothing is detected from that
  label. A version is never taken from an image alone.
- When no image is recognised, an image that the image table lists for another
  project, an image whose row has expired or been withdrawn, and a provider
  build (for example a `gke.gcr.io` image) are no evidence either; they never
  confirm a label by their tag.
- If the image names another version than the label (the label says 1.20.0, the
  image runs 2.0.0), nothing is detected and a `VERSION_CONFLICT` gap is added;
  a note names both versions. The current version stays unknown until you
  declare it, so the label alone never produces a BLOCKED or a pass.
- A confirmed label is then held against every document in the manifests,
  labelled or not, whatever its kind (Deployment, StatefulSet, DaemonSet,
  ReplicaSet, Job, CronJob, Pod, Argo Rollout, ReplicationController, a Knative
  Service, an item of a `List`, a custom resource). Only these fields are read:
  the containers at `spec.template.spec.containers`,
  `spec.jobTemplate.spec.template.spec.containers` and `spec.containers`, and a
  string at `spec.image`; init containers and every other field never. The
  registry host is first spelled one way (lower case, without `:443` or `:80`).
  An image counts as the project's when the image table recognises it, when its
  repository (the reference without tag and digest) is listed for the project
  in the table whatever the row's state, when it is the repository of a
  container that confirmed the label by its tag, or when it has the same last
  two path segments as one of these (so `reg.corp/prometheus/alertmanager`
  counts as `quay.io/prometheus/alertmanager`). An image the table assigns to
  another project, or a provider build, never counts. Such an image at another
  version, or with no readable version (a digest, `latest`, no tag, a tag that
  is not a plain version), detects nothing: a `VERSION_CONFLICT` gap and a note
  that names the label's version and the image (and its version, when it has
  one). A container beside the confirming one that merely carries the same tag
  links its repository in the same way, so this can only make scan ask you,
  never decide.
- Limits. A mirror is not compared when its last two path segments differ
  from the original's, by a single segment (`mirror.local/keda:2.16.0`) or by
  a renamed path (`reg.corp/infra/alertmanager`). An installation written
  without one of the image fields above is not compared (an operator resource
  that gives only `spec.version`, `spec.tag` or `spec.baseImage`; an OLM
  ClusterServiceVersion). In these cases the detected version is that of the
  workload it came from; declare the version with `--from` when the manifests
  hold more than one installation.
- When a version is detected, two notes follow the detection note: where it
  was read (`the PROJECT version was read from KIND NAMESPACE/NAME in FILE` for
  one workload with a confirmed label; for several, which may be in different
  files, `... read from N workloads, the first is KIND NAMESPACE/NAME in FILE`,
  the first in document order), and that the answer speaks of the installation
  that version was read from only, so another installation scan
  does not recognise in the input is not compared. Both are in the human, JSON
  and Markdown output (SARIF and CSV carry no notes); with `--redact` the file,
  namespace and name are the same short digests the locations show. A declared
  version, and a conflict, get neither note.
- When a label names a usable version that no image confirms or contradicts, a
  note says that the label gives that version and that the container images of
  the workload do not confirm it, and names `--from PROJECT=VERSION`; the
  version stays undeclared (`VERSION_NOT_DETECTED`).

Rules:

- A version you declare (`--from`, or `current:` in `prufyx.yaml`) always wins;
  nothing is detected for that project.
- Kubernetes is never detected, and a project declared as a Helm chart hop
  keeps its chart versions.
- Two different versions, or a usable version beside an unusable signal
  (`latest`, a pre-release such as `1.2.0-rc1`, a two-part or non-version
  tag, a label no image confirms), detect nothing and add a
  `VERSION_CONFLICT` gap. Only unusable signals leave the version undeclared
  (`VERSION_NOT_DETECTED`).
- A `helm.sh/chart` label of a chart of the project whose version the reviewed
  chart table cannot translate into an application version never confirms a
  version. It is silent only when the same label value (the whole
  `helm.sh/chart` string) also sits on a workload in which a label was
  confirmed by its image: the webhook or a bundled component of one
  installation carries the chart label of its main workload, so an ordinary
  installation is not a conflict. Every other untranslated chart label (alone,
  on a workload beside a confirmed one that does not carry the same value, or
  with another chart version) is an unusable signal, as above. The order of the
  documents does not matter. A chart label that is translated is judged as
  above, and an image or label that disagrees is still a conflict.
- A detected version is shown with `currentSource: "detected"` in the
  inventory, and a note names the signal that produced it, so you can check it
  by hand. It is never stronger than that evidence.

Not detected yet: a version from an image alone (an image only confirms or
contradicts a label), custom resource group names, and GitOps objects (Argo CD
`Application`, Flux `HelmRelease`).

## `prufyx.yaml`

See [scan-config.md](scan-config.md). A `ScanConfig` document found among the
inputs (for example `prufyx.yaml` inside the scanned directory) is listed as
omitted with reason `CONFIG_DOCUMENT` and never evaluated as a manifest. A
document with other top-level keys, or one that is a List item, is not omitted
but read like any other. In both cases, if it is not the file the scan reads (by
content), a `DOCUMENTS_NOT_EVALUATED` gap names it and its settings are not
applied. So `scan .` with a second `ScanConfig` in the input, or `--config`
naming one file while another is in the input, exits non-zero (11 by default).

## Served-API lists

A served-API list is a record in the rule pack's `servedAPIs` member. For one
Kubernetes release line it names every `apiVersion kind` pair the line serves
(`apps/v1 Deployment`, `v1 ConfigMap`), and carries the same evidence basis,
`reviewedAt` and `validUntil` as a line attestation. Scan relies on it only when
it is for the target line, current and admitted by `--require-basis`; an object
of a Kubernetes API group that it does not name is `API_VERSION_NOT_REVIEWED`.
A pack that holds the member uses the schema
`prufyx.io/cncf-source-rule-pack/v1alpha10` (see
[upgrade-paths.md](upgrade-paths.md#in-a-knowledge-pack)); a pack without it is
byte-for-byte what it was before. The built-in knowledge carries one such list
for each of a range of Kubernetes release lines (the `servedAPIs` member of
`cli/internal/cncfcheck/data/rules.json`); each is partial, see below.

The loader refuses the whole pack when a list for line L names an API that the
removal table marks as removed on a line at or below L. The table covers the
removals from 1.22 on; the loader also checks a separate list of the 1.16
removals (`apps/v1beta1`, `apps/v1beta2`, `extensions/v1beta1`), taken from the
upstream deprecation guide. A removal that is in neither list is not caught by
the loader and rests on the list's review until the GATE-SERVED cross-check
exists. A list is checked only on the target line: on a multi-hop path an
object must also be served on the lines in between, which holds because the
served set of an API only shrinks; the scan itself reports a removal from 1.22
on that no hop crosses, and any removal Prufyx has reviewed (also before 1.22),
as `API_VERSION_NOT_SERVED`.

When a `SCOPE_COMPLETE_PASS` rests on a list, the report's `paths[].servedList`
names it: `line`, `basis`, `freshness`, `validUntil` and `digest`
(`sha256:` over the list's sorted pairs, one per line). The member is not
present in a report with another verdict.

The external knowledge target format carries served lists in the kubernetes
project target (a records envelope; see
[Records in project targets](cncf-knowledge-per-project.md#records-in-project-targets)),
and a scan with `--knowledge-db` reads them from the database exactly as it
reads them from the embedded pack. `evidence repin` and `evidence reattest`
read them as records, and the support inventory refuses a pack with the member.
The knowledge gate admits a list only when it re-derives it from the line's
OpenAPI specification (see [knowledge-gate.md](knowledge-gate.md#served-api-lists)).

The derived list names stable (GA) versions only, so it is marked
`PARTIAL_STABLE_SERVED_API_LIST_FOR_LINE`: the specification lists beta and
alpha versions that a default build does not serve. A built-in object whose
pair is absent from a partial list is `API_VERSION_NOT_REVIEWED` (never
`BLOCKED` or a pass), and the gap says the list holds stable (GA) versions only.
`paths[].servedList.partial` is `true` for such a list.

## JSON

`--format json` prints one object with schema `prufyx.io/scan-report/v1alpha1`,
described by [`generated/schemas/scan-report-v1alpha1.json`](generated/schemas/scan-report-v1alpha1.json):
`verdict` (`BLOCKED`, `UNKNOWN` or `SCOPE_COMPLETE_PASS`), `headline`,
`summary` (`componentsWithRules` counts the components scan has rules for;
`componentsCovered` is its old name, kept for one release; neither means the
component was fully evaluated), `inventory`, `paths` (with every hop, its status, its engine input
digest, the engine contract it was evaluated under and the line review it
used, and, in a pass, the [served-API list](#served-api-lists) it relied on), `findings`, `gaps`, `passes`, `omitted`
(every document or file that was not evaluated, with the reason), `notices`
(one-way changes; never part of the verdict), `leads` (unverified leads;
never part of the verdict), `trustPolicy` (only when the trust policy left out
a rule that applies), `unsupported` (combinations outside a documented support
range), `omissions`, `notes` and `provenance` (evaluation instant, input digest, configuration
digest, knowledge origin, revision and digest, the engine contract digest of
the first evaluated transition, build identity, `networkUsed: false`, and
`knowledgeStore` when `--knowledge-db` was used, `helmValues` for
declared Helm values, and `kubeletVersions` for declared kubelet versions,
which also puts `declaredEvidence` on the findings and passes they decided). A declared chart hop adds `chart` to its inventory
entry, its path (chart name, source and counts of the values keys read) and
its hop references, and a chart finding lists its values `keys`; these fields
are absent otherwise. The engine contract
depends on the features of the rules a transition selects: when a one-way
notice, a lead or a support-range rule is selected, it differs from a hop
without one, with no change to the answer.

## SARIF

`--format sarif` prints a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
log that GitHub code scanning accepts. Redirect it to a file:

```sh
prufyx scan manifests/ --from kubernetes=1.24.17 --to kubernetes=1.25.3 \
  --distribution official_upstream --resource-scope-complete --target-api-apply-required \
  --format sarif > prufyx.sarif
```

The exit code is the same as for any other format (`10` for a blocker, `11`
for unchecked areas), so a workflow step that uploads the file should run even
when the scan fails:

```yaml
- name: Scan upgrade
  run: prufyx scan manifests/ --from kubernetes=1.24.17 --to kubernetes=1.25.3 --distribution official_upstream --resource-scope-complete --target-api-apply-required --format sarif > prufyx.sarif
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: prufyx.sarif
```

What the log holds:

- `tool.driver` is `prufyx` with the build version; `rules` has one rule per
  rule id in the report (`helpUri` is the first cited source at its pinned
  revision, `properties.basis` the evidence basis).
- One `results` entry per finding and location, with `level: "error"`, the
  message `<title> — fix: <fix>`, `physicalLocation.artifactLocation.uri`
  (the path relative to the repository root, forward slashes, percent-encoded)
  and `region.startLine` when the line of the `apiVersion` is known. Run
  `prufyx scan` from the repository root with relative paths so the paths match
  the repository; an absolute path or a path outside the working directory is
  written without its leading `/` or `..`. A stable `partialFingerprints`
  entry depends on the rule, the path and the position of the object in its
  file, not on the line.
- One `results` entry per not-checked area, with `level: "warning"`, the
  rule id `prufyx/gap/<REASON>` (for example `prufyx/gap/LINE_NOT_ATTESTED`),
  the message `<what was not checked> - <what to do>`, and a location at the
  first input file (line 1; the `--config` file, or `prufyx.yaml`, when only
  standard input was read).
  Code scanning does not show tool notifications, so without these results an
  `UNKNOWN` scan would read as "no alerts". A warning is not a blocker. With
  GitHub's default check-failure setting (errors only) it does not fail a
  check; a repository that is set to fail on warnings will. It is there so
  that "not decided" is visible.
- One `results` entry per custom resource: a `note` for one that was not
  evaluated (rule id `prufyx/custom-resource/<REASON>`) and an `error` for a
  blocked one whose finding has no result at its own location (rule id
  `prufyx/custom-resource/blocked`).
- At most 25000 `results` entries: above that the errors are kept first, then
  the warnings, then the notes, and a notification says how many more are in
  the JSON report.
- One `toolExecutionNotifications` entry per not-checked area (`warning`), per
  combination outside a documented support range (`warning`), per one-way
  change (`note`), per unverified lead (`note`) and per document that was not
  read in full (`warning`). Besides a finding, only a blocked custom resource
  without a result of its own is an `error`; nothing that is not a blocker is.
- `runs[0].properties` holds the verdict, the headline, the summary counts, the
  evaluation instant, the digests needed to replay the scan, the trust policy
  when it left rules out, and `networkUsed: false`. The invocation carries the
  exit code.

Code scanning shows the results: every blocker as an error and every
not-checked area as a warning. Whether a warning on line 1 of a file the
pull request did not change shows on the pull request, or only in the
Security tab, is a GitHub behaviour this repository has not verified. Unsupported combinations, one-way changes and leads are in the uploaded
file as notifications, not in the alerts list; use the Markdown or human
output to read them in a job log. With `--redact`, every path becomes `redacted/<12 hex>` and every
name and namespace a digest, so the alerts cannot be placed in the repository.

## Markdown

`--format markdown` prints GitHub-flavoured Markdown for a pull request
comment or a change ticket: the headline, a table of problems per path (hop,
problem, where, fix), the not-checked areas, one-way changes, unsupported
combinations and unverified leads, a table of the cited sources (pinned
revision and lines), the scope limits and a `<details>` block with the
provenance. File paths and object names are in code spans; any other text from
rules or manifests is escaped, so a `|` or a backtick cannot break a table. It
accepts `--show-passes` and `--verbose` like the human output.

## Determinism

The same inputs, configuration, knowledge and `--now` give byte-identical
human, JSON, SARIF and Markdown output. With `--knowledge-db` the instant is the time of the
run; scanning the same inputs with the built-in knowledge and `--now` set to
the printed instant gives the same answer when the database holds the same
rules. The order of the paths on the command line does not
matter. Findings are ordered by hop, then rule id; locations by file, document
and item; gaps by component, hop and reason.
