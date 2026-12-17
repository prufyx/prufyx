# KIND-VAL: checking the knowledge against real API servers

Prufyx's Kubernetes knowledge is a set of claims: a release line stops
serving these API versions and still serves those; a project's release no
longer serves a custom-resource version. KIND-VAL checks such claims against
real API servers: it creates one [kind](https://kind.sigs.k8s.io/) cluster
per release line, reads what each serves, applies manifests with a server
dry run, scans the same manifests with `prufyx`, installs the upstream CRDs
of consecutive project releases, and answers every claim with one outcome.

It is a maintainer tool. Nothing here runs in the normal test suite, which
needs no network and no cluster; the tool's own tests use fakes and a
synthetic project.

## The claims contract

The input is a list of claims; the output gives one outcome per claim. Both
are JSON with a `schema` member and are decoded strictly: an unknown member
is refused, so the shape only changes with the schema name; the one exception
is that `manifests` and `controlManifests` (see
[Manifest pins](#manifest-pins)) are additive in every results schema: a
reader treats a decided custom-resource claim without them as unverified. The `v1` shapes
follow; `v2` adds verdicts, reason codes and control claims (see
[Verdicts, reasons and controls](#verdicts-reasons-and-controls)); `v4` adds
the add-on upgrade hop claims (see
[Add-on upgrade hop claims](#add-on-upgrade-hop-claims-claims-v4)). A `v3`
claims or results file is refused whole: that name belonged to a draft that
was never published.

### Input: `prufyx.io/kind-val-claims/v1`

```json
{
  "schema": "prufyx.io/kind-val-claims/v1",
  "claims": [
    {"id": "k8s.1.32.flowcontrol.apiserver.k8s.io_v1beta3_FlowSchema.not_served",
     "kind": "k8s-served-api",
     "subject": {"line": "1.32", "group": "flowcontrol.apiserver.k8s.io", "version": "v1beta3", "kind": "FlowSchema"},
     "expect": "not_served",
     "evidence": {"source": "k8sremovals:component.kubernetes.flowcontrol_v1beta3_removed_gvk_present"}},
    {"id": "k8s.1.31-to-1.32.flowcontrol.apiserver.k8s.io_v1beta3_FlowSchema.removal",
     "kind": "k8s-removal",
     "subject": {"from": "1.31", "to": "1.32", "group": "flowcontrol.apiserver.k8s.io", "version": "v1beta3",
                 "kind": "FlowSchema", "ruleId": "kubernetes.served-api-removal.flowcontrol-apiserver-k8s-io-v1beta3.1-31-0-to-1-32-0"}},
    {"id": "example.v2.0.0.gadgets.example.io.v1beta1",
     "kind": "crd-version",
     "subject": {"project": "example", "repo": "github.com/example/example",
                 "release": {"tag": "v2.0.0", "commit": "<40 hex>", "files": ["config/crd/gadgets.yaml"]},
                 "crd": "gadgets.example.io", "group": "example.io", "version": "v1beta1", "kind": "Gadget",
                 "served": false, "storage": false}},
    {"id": "example.crd-version-removal.gadgets-example-io.1-9-0-to-2-0-0",
     "kind": "crd-removal",
     "subject": {"project": "example", "repo": "github.com/example/example",
                 "from": {"tag": "v1.9.0", "commit": "<40 hex>", "files": ["config/crd/gadgets.yaml"]},
                 "to":   {"tag": "v2.0.0", "commit": "<40 hex>", "files": ["config/crd/gadgets.yaml"]},
                 "group": "example.io", "version": "v1beta1", "kind": "Gadget",
                 "ruleId": "example.crd-version-removal.gadgets-example-io.1-9-0-to-2-0-0"}},
    {"id": "example.v2.0.0-to-v2.1.0.quiet",
     "kind": "crd-pair",
     "subject": {"project": "example", "repo": "github.com/example/example",
                 "from": {"tag": "v2.0.0", "commit": "<40 hex>", "files": ["config/crd/gadgets.yaml"]},
                 "to":   {"tag": "v2.1.0", "commit": "<40 hex>", "files": ["config/crd/gadgets.yaml"]}}},
    {"id": "some-rule", "kind": "addon-rule", "subject": {"project": "example", "ruleId": "example.rule"}}
  ]
}
```

| `kind` | `subject` | What is checked |
| --- | --- | --- |
| `k8s-served-api` | `line`, `group` (empty for the core group), `version`, `kind`; `expect` is `served` or `not_served` | Discovery of the cluster of `line` lists `group/version Kind`, or does not. |
| `k8s-removal` | `from`, `to` (release lines), `group`, `version`, `kind`, optional `ruleId` | The `from` cluster serves the API and the `to` cluster does not (discovery and a server dry run of a manifest agree), and `prufyx scan --from <from> --to <to>` on that manifest is `BLOCKED` (exit 10) naming `API_VERSION_NOT_SERVED`. With `ruleId`, that rule must be among the matched rules. |
| `crd-version` | `project`, `repo`, `release` (`tag`, `commit`, `files`), `crd`, `group`, `version`, `kind`, `served`, `storage` | After the release's files are installed, the cluster's definition declares the version with these flags, and a dry-run object of the version is accepted or rejected for another reason (served) or answered "no matches" (not served). |
| `crd-removal` | `project`, `repo`, `from`, `to` (releases), `group`, `version`, `kind`, optional `ruleId` | The version is served after installing `from` and not served after installing `to`. The result also records whether applying `to` over `from` in place was refused (`status.storedVersions`) and whether `to` no longer defines the CRD at all (a plain apply leaves it in the cluster). |
| `crd-pair` | `project`, `repo`, `from`, `to` (releases) | Every version served after `from` is still served after `to`; the versions that disappeared are named otherwise. |
| `crd-field` | `project`, `repo`, `from`, `to` (releases), `crd`, `group`, `version`, `kind`, `path`, `change`, optional `value` | An object that sets only `path` is accepted by the `from` schema and refused by the `to` schema for the reason `change` names, as the API server's strict field validation reports it. See [crd-field](#crd-field). |
| `addon-rule` | free (`project`, `ruleId`, `from`, `to`, ...) | Not evaluated here: outcome `undetermined`. Reserved so a ledger can carry every claim through one file. |

`evidence` is free-form JSON, passed through to the output, except on the
custom-resource kinds (`crd-version`, `crd-removal`, `crd-pair`, `crd-field`),
where it must be the manifest pins (below). Releases of one
project with the same `tag` must have the same `commit` and `files` across
claims. Files are repository paths, fetched from
`https://raw.githubusercontent.com/<owner>/<name>/<commit>/<path>`; only
`kind: CustomResourceDefinition` documents are installed. The examples above
leave the pins out for brevity; a custom-resource claim without them is
refused.

### Manifest pins

Every custom-resource claim pins the manifest files of the releases it names:

```json
"evidence": {"manifestPins": [
  {"tag": "v2.0.0", "path": "config/crd/gadgets.yaml", "sha256": "sha256:<64 lowercase hex>"}
]}
```

The pins are read strictly, from the bytes of the file, before any cluster
exists (`kindval claims --crd` and `kindval crd` both do it):

- `evidence` has the one member `manifestPins`, an array of objects with exactly
  `tag`, `path` and `sha256`, all non-empty strings, `sha256` as
  `sha256:` and 64 lowercase hex digits;
- a member written twice anywhere in the file, or a claim, evidence or pin member
  whose name is not in exact case, refuses the file (names are compared as
  decoded, so an escaped spelling counts); the same holds for the members of a
  release object (`from`, `to`, `release`): exactly `tag`, `commit` and `files`,
  none repeated, none in another case;
- a fetch path is a clean relative path of letters, digits and `.`, `_`, `/`,
  `-` only (no `..`, `?`, `#` or `%`);
- a claim has one pin for every file of every release it names: none missing,
  none extra, none twice; a claim without pins refuses the whole file;
- one `(tag, path)` has one digest across claims, whatever the project or
  repository (pins and manifests carry no repository, so two projects with one
  tag and path must share a digest and a commit or the run is refused); at most
  400 distinct pins.

The reviewed controls (`controls.json`) pin their own files in its top-level
`manifestPins`, with the same rules; a claims file does not carry them.

At run time (`kindval crd`) every fetched file is digested over the very bytes
the definitions are then read from, in the same process (the manifest applied to
the cluster is those definitions, re-encoded). A file with no pin, a digest that
differs from its pin, or the same `(tag, path)` fetched twice with another
digest or commit is an error with the reason `manifest-pin-mismatch`: the release
is not installed, nothing of it is read, and the claims that depend on it are
`error`. The run records each file it fetched and found equal to its pin (not
necessarily applied: a later file of the release may have failed) in its crd
run file, and `evaluate` writes them to the results (one entry per `(tag,
path)`; a run file whose list is malformed, or two run files that disagree on a
file, refuses the evaluation). The files pinned by the claims' own evidence go
in `manifests`, so a reader can compare that list with exactly those pins; the
files of the reviewed controls (a run of a `--v2` or `--schema v4` claims file)
go in `controlManifests`, and a file both pin is in both lists.

`evaluate` binds the run files to the pins, offline, from the bytes of the
claims file: a listed manifest that is not equal to the pin of its list is
refused, and a release state whose files, or whose claim's files, are not all
in the lists with the digest the state reports is an `error` with the reason
`manifest-pin-mismatch`. A run file of an older tool or of an earlier run,
which lists no manifests, therefore decides nothing. `scripts/kind-val.sh`
needs a fresh `--out`: it refuses a non-empty `runs` or `corpus` directory.
With custom-resource claims it passes `--require-manifests`, with which
`evaluate` writes the results and exits 3 when no manifest is listed; every
other failure exits 1. Exit 3 means only that the results were written and the
list of the claims' own manifests is empty. It is not a signal of one cause:
a run whose fetches all failed, a `--crd-line` that names no line of the image
list, a run in which every own file was fetched and differs from its pin (a
wrong pin or changed upstream), and a run in which every pair was voided by the
binding above all end in 3. A reader decides from the results (the reason of
each claim), never from the exit code alone. A pin run that fails on a fetch
lists no file of the project: its results differ from the pins and a reader
treats them as a mismatch, not as absent. When the script has no `--kindval`
and no `kindval` executable beside it, it compiles the tool once into a
private temporary directory (mode 0700, removed when the run ends) and runs that
file, so the exit code of the tool, 3 included, reaches the caller. It refuses
an `--out` that already holds a `.kindval` or a link of that name.

The binding follows the claims, not the run file. A pair or a release that has
no error must report files; an entry whose id is not built from its project and
releases is refused; a fields entry decides only through its pair, of the same
run file, for the pair its claim names; and a listed manifest must be at the
commit its claim names: a manifest at the commit of the claims' own claims, a
control manifest at the commit of the reviewed control claims. A fields entry
whose pair has an error of its own (a failed fetch or install) keeps its own
error or skip; one that carries answers is refused. Entry ids are checked
against the pairs and releases the claims build, and one file at two commits in
the claims is refused before the cluster run.

What this is not: it does not show that a pinned digest is the right file of the
upstream project, only that the run used exactly the pinned bytes; and the
results are a statement of the tool that wrote them, not proof for a reader who
does not trust it. A run limited with `--pair` lists only the files it fetched.

`kindval claims --lines ...` derives the `k8s-served-api` and `k8s-removal`
claims from the removal table built into the binary
(`internal/k8sremovals`): a version removed at line L is not served by L or
any later line, was served by L-1, the versions the table names as still
served at L are served there, and, when both lines are in the matrix, the
hop L-1 -> L is a removal claim. Nothing is claimed about a removed version
below L-1, since the table does not record when a version was introduced.
`--crd FILE` merges the claims of another file, for example custom-resource
claims written from the `crd.version-removal` extractor's proof.

### crd-field

A `crd-field` claim says that an object the `from` release's CRD schema
accepts is refused by the `to` release's schema, for one reason:

```json
{"id": "example.v2.0.0-to-v3.0.0.gadgets.spec.size",
 "kind": "crd-field",
 "subject": {"project": "example", "repo": "github.com/example/example",
             "from": {"tag": "v2.0.0", "commit": "<40 hex>", "files": ["config/crd/gadgets.yaml"]},
             "to":   {"tag": "v3.0.0", "commit": "<40 hex>", "files": ["config/crd/gadgets.yaml"]},
             "crd": "gadgets.example.io", "group": "example.io", "version": "v1", "kind": "Gadget",
             "path": "spec.size", "change": "field-type-changed", "value": "large"},
 "evidence": {"manifestPins": [
   {"tag": "v2.0.0", "path": "config/crd/gadgets.yaml", "sha256": "sha256:<64 lowercase hex>"},
   {"tag": "v3.0.0", "path": "config/crd/gadgets.yaml", "sha256": "sha256:<64 lowercase hex>"}]}}
```

`path` is dot-separated property names (an array is crossed through its
items, which the object fills with one element: `spec.ports.name` is
`spec.ports[0].name`; a map value is named by its key: `spec.labels.team`);
it may not start with `apiVersion`, `kind` or `metadata`. The API server
spells an array element two ways: strict decoding and
`x-kubernetes-validations` rules write `spec.ports[0].name`, the schema
validation causes write `spec.ports.0.name`; a map value is
`spec.labels.team`, except in an `x-kubernetes-validations` cause, which
writes `spec.labels[team]`. Both sides of every comparison are written one
way (a bracketed index or key as a dot segment) before they are compared;
the match stays exact (no prefix or suffix, and `spec.ports.1.name` never
matches `spec.ports[0].name`). `change` is one of `field-removed`, `field-required-added`,
`field-type-changed`, `enum-value-removed`, `validation-tightened`. `value` is
the value that `from` accepts and `to` should refuse; it is required for
`field-type-changed`, `enum-value-removed` and `validation-tightened`. The
claim's id is the caller's.

The claim is decided within the run of its release pair (the same install
and cleanup as `crd-removal` and `crd-pair` claims; the pair's definitions
are deleted afterwards):

1. After `from` is installed, the definition is read back from the cluster
   (`kubectl get crd -o json`) and the path is walked in the version's
   `openAPIV3Schema`. A schema that preserves unknown fields at the root, an
   ancestor or the field, a version without a schema, a field without a type,
   or a `status` field of a version with the status subresource (status is
   dropped on create): `undetermined`, `schema-permissive`. The definition,
   the version or the path absent (a map key reached through
   `additionalProperties` counts as absent for `field-removed` and
   `field-required-added`), or, for `enum-value-removed`, a `from` enum that
   does not list the value: `path-not-in-from`.
2. A minimal object of the group, version and kind (`metadata.name:
   kindval-field`, `namespace: default` unless the scope is `Cluster`) sets
   only the path, with the intermediate objects and one-element arrays the
   schema asks for: for `field-removed` a placeholder of the field's type,
   for `field-required-added` the parent without the field, otherwise the
   claim's `value` (absent or `null`: `value-missing`). Required siblings at
   every level (and the first branch of a `oneOf`/`anyOf` that only lists
   required names) get placeholders from the `from` schema (first enum value,
   `"x"` padded to `minLength`, `1` or `minimum`, `true`, `{}`, `[]`); when a
   placeholder cannot be made: `object-not-buildable`. Placeholders do not
   follow `pattern`, `format`, a `maximum` below 1 or `nullable`; a schema
   that needs them refuses the object at `from`, and the claim is
   `from-rejected` (never refuted).
3. `kubectl create --dry-run=server --validate=strict -f -` must be accepted.
   A refusal: `from-rejected` (never refuted). No answer from the API server
   (kubectl did not run, transport failure, a client-side validation error,
   or a server that could not handle the request: `ServiceUnavailable`,
   `Timeout`, `TooManyRequests`, `InternalError` or an etcd failure that names
   no webhook): `error`, `server-no-answer`. Any other `Error from server
   (...)` is an answer.
4. `to` is applied in place over `from` and the object is sent again; then the
   pair's definitions are deleted, `to` is installed fresh, and the object is
   sent a third time. The fresh install decides: right after an in-place
   update the server may still validate against the `from` schema. The
   in-place answer is a cross-check: if it refuses where the fresh install
   accepts, or refuses differently: `other-rejection`. When the in-place
   apply itself is refused, or the in-place dry run gets no answer from the
   API server, the detail says so and the fresh install alone decides.
5. The fresh answer is matched against a closed set of messages, on the exact
   server path:

| `change` | `confirmed` when `to` refuses with | `refuted` when |
| --- | --- | --- |
| `field-removed` | the strict decoding error `unknown field "<path>"`, and `to`'s schema no longer has the path | `to` accepts the object and its schema declares the path |
| `field-required-added` | `<path>: Required value` | `to` accepts the object and its schema declares the path |
| `field-type-changed` | `<path>: Invalid value: ...` naming the type (`in body must be of type`) | `to` accepts the object and its schema declares the path |
| `enum-value-removed` | `<path>: Unsupported value` | `to` accepts the object and its schema declares the path |
| `validation-tightened` | `<path>: Invalid value` (not a type error; a `x-kubernetes-validations` rule reports this way), `Too long` or `Too many` | `to` accepts the object and its schema declares the path |

Everything else is `undetermined` with `other-rejection`, the server's message
in `detail`: a refusal for another reason, on another path (also a parent: a
removed ancestor is a wider change than claimed, claim the ancestor), a path
absent from `to`'s schema for a change other than `field-removed`, a `to`
release that no longer defines the CRD, an answer from a webhook. When `to` refuses on the path as claimed and also for
other causes on other paths, the claim is confirmed and an `INFO` finding
`<id>.also` lists the other causes. `to` accepting while its schema preserves
unknown fields at the path is `schema-permissive`, never refuted; `to`
accepting the object while the path is absent from its schema is
`other-rejection`, never refuted: for an object that sets the path, strict
field validation would have refused an undeclared field, so it did not
decide; for `field-required-added`, the field is gone, a wider change than
claimed. A refuted claim raises a
`MEDIUM` finding.

The crd run records each claim in `fields` (additive): the claim id, the
pair, the server path, the digest of the object sent, the answers at `from`,
after the in-place update and after the fresh install, whether the in-place
apply was refused, the state of `to`'s schema at the path (`present`,
`absent`, `permissive`), the matched pattern, or the skip reason or error.

Limits:

- `refuted` means "the CRD schema at `to` accepts the object", not "the
  project accepts it": validation by admission webhooks or by the project's
  controllers is out of reach of a dry run on a cluster without them.
- A field under `x-kubernetes-preserve-unknown-fields` is never decided.
- An `x-kubernetes-validations` rule is reported on the schema node that
  carries it: the claim's path must be that node. Rules that compare with the
  old object (`oldSelf`) do not run on create, and rules that need cluster
  state are not exercised.
- A field `to` gives a `default` is filled in before validation: a
  `field-required-added` claim on it is refuted.
- When `to` also drops a required sibling the object fills, the strict
  decoding error is all the server says: `other-rejection`.

### Output: `prufyx.io/kind-val-results/v1`

```json
{
  "schema": "prufyx.io/kind-val-results/v1",
  "generatedAt": "2026-10-10T07:30:00Z",
  "prufyx": {"commit": "<40 hex>", "sha256": "sha256:..."},
  "logDigest": "sha256:...",
  "lines": [{"line": "1.37", "serverVersion": "v1.37.0", "image": "kindest/node:v1.37.0@sha256:...", "served": 72}],
  "claims": [{"id": "...", "kind": "k8s-served-api", "outcome": "confirmed", "detail": "not served by v1.37.0",
              "prufyxCommit": "<40 hex>", "nodeImageDigest": "sha256:...", "logDigest": "sha256:...", "evidence": {}}],
  "diffs": [{"from": "1.36", "to": "1.37", "removed": [], "added": [], "unknownRemovals": []}],
  "findings": [{"severity": "HIGH", "id": "...", "message": "..."}],
  "totals": {"claims": 0, "confirmed": 0, "refuted": 0, "undetermined": 0, "error": 0, "high": 0, "medium": 0, "info": 0},
  "manifests": [{"tag": "v2.0.0", "commit": "<40 hex>", "path": "config/crd/gadgets.yaml", "sha256": "sha256:<64 hex>"}]
}
```

`manifests` (present when a custom-resource run fetched a file, in every
results schema) lists each manifest file the run fetched and checked against
its pin: one entry per `(tag, path)`, ordered by `tag` then `path`, with the
commit it was fetched at and the sha256 of the fetched bytes. See
[Manifest pins](#manifest-pins).

Outcomes: `confirmed` (the API server agrees), `refuted` (it disagrees),
`undetermined` (no cluster or run covers the claim, or the kind is not
evaluated), `error` (the run for the claim failed: a fetch, an apply, or a
scan that gave no report, or a kubectl call that did not reach the API server: missing binary, connection refused, timeout, TLS or kubeconfig failure, which is never read as "served"). Only `confirmed` counts as agreement.
`nodeImageDigest` is the digest of the node image of the cluster the claim
was decided on (the `to` line of a removal, the CRD line for CRD claims, the
first fresh result of an `addon-hop` claim, none when every result of it
was stale or in the future);
`prufyxCommit` comes from `evaluate --prufyx-commit` (a development build
reports its revision as unbound); `logDigest` is the digest of the run log
at evaluation time.

Findings come from refuted claims and from the served-API difference
between consecutive lines (an API that disappears with no claim about it).
`HIGH`: a claim whose failure would let a false pass through (the scan
passes a removed API, a release still serves a version a claim removes, a
release dropped a version the claims keep). `MEDIUM`: a block or removal
claim the server contradicts, a scan that stays `UNKNOWN` on a removed API,
a removed beta or stable API no claim names, a definition whose versions or
flags differ from the claim, a custom resource whose whole definition the
later release no longer ships with no claim about it (a plain apply keeps
the old definition, so its objects stay accepted until it is deleted). `INFO`: an alpha API that disappeared, a scan
that gave no report, a refused in-place CRD update, a definition a release
no longer defines.

## Verdicts, reasons and controls

A claims file of schema `prufyx.io/kind-val-claims/v2` asks for results of
schema `prufyx.io/kind-val-results/v2`. A `v1` claims file gives the `v1`
results described above, with the additive `manifests` member of a run with
custom-resource claims and nothing else new; `evaluate` reads both.
`kind-val.sh` writes `v1` claims (and so `v1` results, exactly as before)
unless it is given `--v2`; `kindval claims` writes `v1` unless it is given
`--schema v2` or `--schema v4`.

### What v2 adds

The v2 claims file has two more members: `lines`, the cluster matrix of the
run, and, among `claims`, the control claims of the run (`"control": "true"`
or `"false"`, ids starting with `control.`). Both come from `kindval claims`:
a claims file merged with `--crd` may not carry them, and every subcommand
refuses a v2 file whose controls are not exactly the reviewed controls of its
lines and of the kinds of its other claims (none missing, none added, none
changed). A control is an ordinary claim of an ordinary kind; the snapshots,
verdicts and custom-resource runs decide it on the same clusters as the
claims.

Every claim result gains:

- `verdict`: `confirmed-by-execution` (outcome `confirmed`), `refuted`,
  `undetermined` or `error`. The verdict is never stronger than what the API
  server showed in this run.
- `reason`: one code of the closed list below; empty only for
  `confirmed-by-execution`. `detail` stays the human explanation.

The results gain `controls` (one entry per control: `id`, `kind`, `line`,
`expected` (`true` or `false`), `outcome`, `ok`, `reason`, `detail`; omitted
when the run has no control), `totals.verdicts` (claims by verdict) and
`totals.controls` (one entry per kind and line: `state` `ok`, `failed`,
`incomplete` or `absent`, the number of `true` and `false` controls, the `failed` control
ids). Controls are never in `claims` and never in the claim totals. The
summary gains a `Controls` section with one line per `totals.controls`
entry.

| `reason` | Outcome | Meaning |
| --- | --- | --- |
| `not-evaluated` | undetermined | The kind is not evaluated here (`addon-rule`). |
| `no-snapshot` | undetermined | No snapshot of the line (or of a line of the hop). |
| `no-run` | undetermined | No run of the release pair, or no run installed the release; for `addon-hop`, no hop result of the claim in any run. |
| `no-corpus-case` | undetermined | No dry run of the API on both lines of the hop, or no scan for it. |
| `not-probed` | undetermined | The custom-resource member was not probed on both releases. |
| `release-unavailable` | undetermined | The release cannot be installed from the claim's own evidence (its files hold no definitions or cannot be read). |
| `release-not-installed` | undetermined or error | A run that should have installed the release did not reach it. |
| `server-no-answer` | error | A kubectl call got no answer from the API server. |
| `scan-no-report` | error | `prufyx scan` gave no report. |
| `install-failed` | error | A fetch, apply, wait or cleanup of a release failed (including an apply that did not reach a healthy API server). |
| `manifest-pin-mismatch` | error | A fetched manifest file has no pin, its sha256 differs from its pin, or the same file (tag and path) came back with another digest or commit within the run. The release is not installed and nothing of it is read. See [Manifest pins](#manifest-pins). |
| `install-rejected` | error | The API server refused the server-side apply of a release's definitions (a deterministic answer, not a transient failure). The result carries `install_error`: `{"phase":"apply","exit":1,"lines":[the first stderr lines, at most 50],"crds":[definitions the lines name]}`. For an unknown-field rejection (`field not declared in schema`, `unknown field`) it also carries `apply_ladder`: server dry runs (`kubectl create --dry-run=server`, since a client-side apply of a large definition fails on the annotation size) of the same manifests with `--validate=strict` then `--validate=warn`, each `{"method","exit","accepted","lines","dropped"}` (`dropped` are the unknown field paths; `accepted` ignores AlreadyExists). The ladder installs nothing and never changes the verdict. |
| `crd-missing` | refuted | The cluster holds no such definition after the install. |
| `version-not-declared` | refuted | The definition does not declare the version. |
| `disagreement` | refuted | The API server (or the scan) contradicts the claim; for `addon-hop`, the claim names a blocker and the release came `ready`. |
| `image-digest-mismatch` | error | The node is not proven to run the configured image digest. |
| `canary-failed` | error | A control of the kind on this line did not come out as expected. |
| `controls-absent` | undetermined | The controls file has controls for the kind, but none ran for a group the claim depends on (for a removal, also the served-API group of either line), or all that ran have the same expectation. |
| `schema-permissive` | undetermined | `crd-field`: the schema preserves unknown fields at the path (or has no schema, or no type there): nothing can be refused. |
| `path-not-in-from` | undetermined | `crd-field`: the definition, version or path is absent after installing `from`, or its enum does not list the claimed value. |
| `value-missing` | undetermined | `crd-field`: the change needs a `value` and the claim has none. |
| `object-not-buildable` | undetermined | `crd-field`: no object satisfying the `from` schema's required fields could be built. |
| `from-rejected` | undetermined | `crd-field`: the `from` schema refuses the object. |
| `other-rejection` | undetermined | `crd-field`: `to` refuses the object, but not for the claimed change on the claimed path. |
| `claim-mismatch` | error | `addon-hop`: the hop result is not this claim's run: another claim digest, values, seed or probes digest, release, namespace, profile, or another chart repository or name. A result of another scenario never decides the claim. |
| `run-digest-mismatch` | error | `addon-hop`: the digest of the run file, or of the observation in it, does not match the bytes. |
| `run-stale` | error | `addon-hop`: the run was taken more than 30 days before the evaluation, or its `takenAt` is not a time. Stale runs are dropped first; this reason is returned only when no fresh result of the claim is left. |
| `run-in-future` | error | `addon-hop`: the run's `takenAt` lies in the future beyond a clock skew of 5 minutes. Such runs are dropped first; this reason is returned only when no fresh result of the claim is left. |
| `repository-refused` | error | `addon-hop`: the chart repository did not resolve to public addresses only. |
| `tool-failed` | error | `addon-hop`: a stage or a probe gave no answer; the run skipped the upgrade and still reports the release or a probe at `to`; or a chart it read is not recorded whole (repository, name, version, `appVersion` or digest). |
| `unclassified-failure` | error | `addon-hop`: the run failed for no named reason. |
| `image-pull-failed` | error | `addon-hop`: the run failed on an image pull. |
| `unschedulable` | error | `addon-hop`: the run failed on a workload that could not be scheduled. |
| `oom-killed` | error | `addon-hop`: the run failed on a container the kernel killed for memory. |
| `chart-digest-mismatch` | error | `addon-hop`: a pinned chart version or digest differs from what the run read. |
| `chart-appversion-mismatch` | error | `addon-hop`: the `appVersion` the run read differs from the claim's, after normalization. |
| `cleanup-failed` | error | `addon-hop`: the cleanup after the hop failed. |
| `from-not-installed` | undetermined | `addon-hop`: the from chart was not installed. |
| `from-not-ready` | undetermined | `addon-hop`: the from release did not become ready. |
| `from-seed-rejected` | undetermined | `addon-hop`: the before-seeds were not accepted. |
| `from-probe-failed` | undetermined | `addon-hop`: a probe run before the upgrade was not `ok`. |
| `unverified-clean` | undetermined | `addon-hop`: the run did not prove the cluster clean before the hop. |
| `possible-timing` | undetermined | `addon-hop`: a slow, not-ready or transiently refused release on one cluster, or results of one line that do not agree. Never a blocker on one run. |
| `lines-disagree` | undetermined | `addon-hop`: the results agree within each line but not across the lines. Never a blocker. |
| `repeated` | refuted | `addon-hop`: a timing class seen on two clusters with one observation, on a claim that expected `ready`. |
| `other-blocker` | undetermined | `addon-hop`: the upgrade stopped at another blocker than the one the claim names. |
| `no-to-probe` | undetermined | `addon-hop`: the release is ready, but no probe at `to` ran and was `ok`, so `ready` decides nothing. |
| `helm-rejected` | refuted | `addon-hop`: helm refused the upgrade; the claim expected `ready`. |
| `apply-rejected` | refuted | `addon-hop`: the server refused the release's manifests for a deterministic reason; the claim expected `ready`. |
| `crash-loop` | refuted | `addon-hop`: a container was restarted with one exit code over at least three terminations; the claim expected `ready`. |
| `probe-rejected` | refuted | `addon-hop`: the server refused an object at `to` for a deterministic reason; the claim expected `ready`. |

### The void rule

Controls are grouped like the claims they guard: a `k8s-served-api` claim by
its `line`, a `k8s-removal` claim by its `to` line, and the custom-resource
kinds by kind (they are decided on the one custom-resource line of the run).
A `k8s-removal` claim reads the served APIs and dry runs of both its lines,
so it depends on three groups: the removal group of its `to` line and the
served-API groups of its `from` and `to` lines (a run with removal claims
therefore always carries the served-API controls of its lines). For each
claim:

- Every control of the group came out as expected (`true`: confirmed;
  `false`: refuted): the claims are reported as without controls, plus
  `verdict` and `reason`.
- Any control of a group it depends on did not (the other outcome,
  `undetermined` or `error`): the claim becomes `outcome: error`,
  `verdict: error`, `reason: canary-failed`; `detail` names the failed
  controls and keeps the former detail after `was:`. A claim that would have
  been refuted is reported as error too: nothing from a void group is
  evidence either way, so the findings those claims raised (and, for a void
  `crd-removal` group, the missed-removal findings of the pairs) are dropped.
  One `HIGH` finding `canary-failed/<kind>/<line>` (`canary-failed/<kind>`
  for the custom-resource kinds) names each failed control with its outcome,
  reason and detail, and the findings it dropped. A control that repeats a
  claim (the documented removals are both) therefore turns a knowledge defect
  on that line into `canary-failed`: read the failed control's detail.
- The group has no control although the controls file has entries for the
  kind (a claim about a line outside the matrix, a hop between lines that are
  not one minor apart), or every control of the group came out as expected
  but all have the same expectation (`state: incomplete`): a confirmed or
  refuted claim becomes `undetermined` with `reason: controls-absent`, and its
  findings are dropped; `totals.controls` has the entry with `state: absent`
  or `incomplete`. One expectation cannot tell a working harness from one
  that gives the same answer to everything.
- The controls file has no entry for the kind (`addon-rule`): the claims are
  unchanged and `totals.controls` has `{kind, state: "absent"}`. No control is
  ever made up at run time.

Controls failing on one line void that kind's claims on that line only (and
the removal claims of the hops into and out of it); the other lines and
kinds are unaffected. Controls add no other finding and take no part in the
missed-removal check. The served-API difference between two lines is kept
only when the served-API groups of both lines are `ok`: otherwise its
`diffs` entry and its `diff.<line>.*` findings are dropped (and listed in the
`canary-failed` finding when a group failed). A v2 run without served-API or
removal claims has no served-API controls and so reports no differences.

`k8s-removal` controls are decided on the API servers only: the `from` line
serves the API (discovery and dry run) and the `to` line does not. The scan
verdict is not part of a control, so a scan or knowledge regression on a hop
refutes the affected removal claims (which still require the scan to block)
instead of voiding the hop. The scan stage itself therefore has no canary.

The hops whose removals the upstream deprecation guide does not document
(1.33, 1.34 in the current table) have only `false` removal controls,
so their `k8s-removal` groups are `incomplete` and their removal claims stay
`undetermined` until a reviewed `true` control is added for the hop. The hop
1.36 to 1.37 has `true` controls from the Kubernetes OpenAPI spec instead
(`evidence.source` is the spec at the `v1.36.0` commit, which serves the
`v1beta1` path; `evidence.absentAt` is the spec at the `v1.37.0` commit, which
has none): `IPAddress` and `ServiceCIDR` of `networking.k8s.io/v1beta1`, and
`VolumeAttributesClass` of `storage.k8s.io/v1beta1`.

A control that cannot be decided is not as expected: a line without a
snapshot, or a custom-resource run limited with `kindval crd --pair` (or
missing), voids the groups whose controls it would have decided.

### The controls file

`internal/tools/kindval/controls.json` (`prufyx.io/kind-val-controls/v1`) is
embedded in the binary. Each entry is a claim of the claims contract plus
`control`, and, for the Kubernetes kinds, an optional `lines` range
(`{"from": "1.32"}`; empty bounds are open). An entry with `lines` names no
line of its own: `kindval claims` expands it for every line of the matrix in
range (a `k8s-served-api` entry gets the line, id suffixed `.<line>`; a
`k8s-removal` entry gets the hop from the line one minor below when the
matrix has it, id suffixed `.<from>-to-<to>`). An entry without `lines` is
used when the matrix has its line or both lines of its hop. Custom-resource
controls name a project of their own (`control.<project>`), so they never
share a release with the claims; they are added whenever the claims have their
kind. A line named twice in `--lines` counts once; a v2 claims file that
names a line twice is refused.

To add or change a control: open a reviewed pull request that edits
`controls.json` and cites, for every value, the upstream file at a commit
(for Kubernetes, the deprecation guide in `kubernetes/website`; for a
project, the CRD manifest at the release's commit), in the entry's
`evidence` and in the pull request. Keep at least two `true` and two `false`
controls per kind.

## Add-on upgrade hop claims (claims v4)

A claims file of schema `prufyx.io/kind-val-claims/v4` is a v2 file that may
also hold claims of the kind `addon-hop`: one add-on chart upgraded in place
from one version to another, under named values. It asks for results of
schema `prufyx.io/kind-val-results/v4`: the v2 results, plus `observed` on
the result of a hop claim (`ready`, a blocker, or a timing class) and one
summary line for the hop claims. A v1 or v2 file is read exactly as before
and may not hold this kind. `kindval claims --schema v4` writes v4.

A project's hop claims live in their own file, which `kindval claims --crd
FILE` merges. Such a scenario file declares v4, has no `lines` and no
control member, and holds `addon-hop` claims:

```json
{
  "schema": "prufyx.io/kind-val-claims/v4",
  "claims": [{
    "id": "example.hop.1.0.0-to-2.0.0.default",
    "kind": "addon-hop",
    "subject": {
      "project": "example", "repo": "github.com/example/example", "component": "pkg:github/example/example", "profile": "default",
      "from": {"chart": {"repository": "https://charts.example.io", "name": "example"}, "appVersion": "1.0.0"},
      "to": {"chart": {"repository": "https://charts.example.io", "name": "example", "sha256": "sha256:<64 hex>"}, "appVersion": "2.0.0"},
      "release": "example", "namespace": "hop", "timeoutSeconds": 600,
      "values": {"replicaCount": 1},
      "predicates": [{"pointer": "/replicaCount", "value": 1}],
      "seed": [
        {"apiVersion": "example.io/v1", "kind": "Gadget", "metadata": {"name": "hop-gadget"}, "spec": {"size": "small"}},
        {"apiVersion": "example.io/v1", "kind": "Gadget", "metadata": {"name": "hop-gadget-after"}, "after": true, "spec": {"size": "small"}}
      ],
      "probes": [
        {"probe": "condition", "when": "from", "apiVersion": "example.io/v1", "kind": "Gadget", "name": "hop-gadget", "condition": {"type": "Ready", "status": "True", "timeoutSeconds": 180}},
        {"probe": "writable", "apiVersion": "example.io/v1", "kind": "Gadget", "name": "hop-gadget"},
        {"probe": "condition", "apiVersion": "example.io/v1", "kind": "Gadget", "name": "hop-gadget-after", "condition": {"type": "Ready", "status": "True", "timeoutSeconds": 180}}
      ]
    },
    "expect": "ready",
    "ruleId": "example.rule",
    "evidence": {"line": "2.0", "attestation": "crd.custom_resource_versions"}
  }]
}
```

| Member | Rule |
| --- | --- |
| `id` | A file name: `[A-Za-z0-9][A-Za-z0-9._-]*`, no slash, since the record of a decided claim is written as `<id>.json`. Ids starting with `control.` are reserved. |
| `project`, `repo`, `component` | Slug; `github.com/<owner>/<name>`; `pkg:github/<owner>/<name>` with the same owner and name. |
| `profile` | Slug: the named configuration, such as `crds-enabled` or `chart-defaults`. A scenario states a hop under each profile it names in its own claim; nothing counts them. |
| `chart.repository` | An `https://` chart repository URL or an `oci://` reference on a public host: a lower-case DNS name with at least one dot, and none of these: an IP address; a name whose labels all parse as numbers in decimal, hexadecimal or octal form (`0x7f.0.0.1`); a wildcard-DNS form, that is a name whose leading labels, read with dashes as dots, form an IP address (`10.0.0.1.nip.io`, `10-0-0-1.sslip.io`), or a name under a wildcard-DNS service (`nip.io`, `sslip.io`, `traefik.me`, `localtest.me`, `lvh.me`, `vcap.me`, `local.gd`, `ip.oh.dev`, `ip6.name`); `localhost`; a name ending in `.local`, `.internal`, `.lan`, `.home`, `.localhost`, `.corp`, `.intranet`, `.home.arpa` or `.private`. No user name, query or fragment. Only the controls may name `embedded://kindval/control`. |
| `chart.name`, `chart.version`, `chart.sha256` | `name` is the chart name. `version` is optional: the chart version; empty means the run resolves it from `appVersion`. `sha256` is optional: `sha256:<64 hex>` of the chart package, a pin for a rerun. |
| `appVersion` | Required. `from.appVersion` and `to.appVersion` differ. Equality is judged on the normalized form: surrounding space removed and one leading `v` or `V` removed on both sides. A run records the chart's own string. |
| `release`, `namespace` | DNS-1123 labels. |
| `values` | One JSON object, possibly empty, that can be digested. The same for both releases. |
| `timeoutSeconds` | Optional, 60 to 1800, default 300: the rollout wait budget of the install and of the upgrade. |
| `predicates` | Optional array of `{"pointer", "value"}`. Each pointer names a member or an element of `values` (JSON pointer, RFC 6901, no `-`) whose value is JSON-equal to `value`; `value` is not `null`. They are the configuration predicates a record is scoped to. |
| `sourceCommit` | Optional `{"from", "to"}`, each 40 lower-case hex. Declared by the author; the run does not verify it and the record labels it so. |
| `seed` | Optional array of at most 32 objects, each with `apiVersion`, `kind` and `metadata.name`; the rest of the manifest is free. `metadata.namespace` defaults to `namespace`. No two of them are alike in apiVersion, kind, namespace and name. `List`, `Secret` and an empty name are refused, and so is any object that holds a member named `data` or `stringData` anywhere in it: a seed carries no data that could be a credential. `after: true` (boolean, default false) marks an object created only after the upgrade succeeded. An object that names a member twice, or names `apiVersion`, `kind`, `metadata`, `after`, `metadata.name` or `metadata.namespace` in another case (`Kind`), is refused. |
| `probes` | Optional array. `probe` is `readable`, `writable` or `condition`. `when` is `from` (run before the upgrade, after the before-seeds) or `after` (the default). Each names its object with `apiVersion`, `kind`, `name` and an optional `namespace` (the claim's unless set). A `condition` probe carries `condition: {type, status ("True" or "False"), timeoutSeconds (1 to 600)}`. A `writable` probe must name a before-seed, apiVersion, kind, name and namespace alike: the dry run starts from the declared seed manifest, never from the live object. |
| `expect`, `blocker`, `ruleId` | `expect` is `ready` or `blocked`. `blocker` is required exactly when `expect` is `blocked`: one of `helm-rejected`, `apply-rejected`, `crash-loop`, `probe-rejected`. `ruleId` is optional: the shipped rule the claim reproduces. |

Decoding is strict: an unknown member is refused, in whatever case it is
written. A claim of another kind may not carry a member of this kind, and an
`addon-hop` claim may not carry a member of another kind. The id is at most
100 characters.

The digest of a JSON value here and in a record is the digest of the form
RFC 8785, the JSON Canonicalization Scheme, defines: properties sorted by
the code units of their UTF-16 names, strings as a JavaScript engine writes
them, every number as the shortest form that reads back as the same IEEE
754 double. Four inputs are refused instead of digested: text that is not
valid UTF-8, a string that holds a lone surrogate, a number that is an
integer with an absolute value above 2^53 (`9007199254740993.0` and `1e17`
among them), and an object with a repeated member name. The third refusal
is narrower than the scheme, which canonicalizes such a number: here it is
refused, because a double cannot hold it exactly. The implementation is
checked against the published vectors of the scheme's reference repository,
with their largest number (`1E30`) left out for that reason.

### The hop run: `prufyx.io/kind-val-hop-run/v2`

One file per cluster under the runs directory, read by its schema whatever
its name. It is the raw observation; the evaluation reads it and nothing
else. A file that breaks the contract is refused whole.

```json
{
  "schema": "prufyx.io/kind-val-hop-run/v2",
  "line": "1.34", "image": "kindest/node:v1.34.11@sha256:<64 hex>",
  "observedImageDigests": ["kindest/node@sha256:<64 hex>"], "serverVersion": "v1.34.11",
  "helmVersion": "v3.18.0", "takenAt": "2026-12-05T13:00:00Z",
  "architecture": "amd64", "containerRuntimeVersion": "containerd://1.7.27",
  "clusterConfigDigest": "sha256:<64 hex>",
  "nodes": [{"name": "control-plane-0", "roles": ["control-plane"]}],
  "clusterUID": "<UID of the kube-system namespace>",
  "runDigest": "sha256:<digest of the file with this member removed>",
  "hops": [{
    "id": "example.hop.1.0.0-to-2.0.0.default",
    "claimDigest": "sha256:<64 hex>",
    "project": "example", "profile": "default",
    "release": "example", "namespace": "hop",
    "valuesDigest": "sha256:<64 hex>", "seedDigest": "sha256:<64 hex>", "probesDigest": "sha256:<64 hex>",
    "timeoutSeconds": 600,
    "cleanBefore": "fresh", "repositoryCheck": "public",
    "fromChart": {"repository": "https://charts.example.io", "name": "example", "version": "1.0.0", "appVersion": "1.0.0", "sha256": "sha256:<64 hex>"},
    "toChart": {"repository": "https://charts.example.io", "name": "example", "version": "2.0.0", "appVersion": "2.0.0", "sha256": "sha256:<64 hex>"},
    "stages": {"install": "installed", "ready": "ready", "seed": "accepted", "upgrade": "upgraded", "after": "ready"},
    "seedObjects": [{"api": "example.io/v1 Gadget", "name": "hop-gadget", "outcome": "created"}],
    "probes": [{"kind": "condition", "when": "from", "target": "example.io/v1 Gadget hop-gadget", "outcome": "ok"}],
    "rejections": [], "unready": [],
    "observationDigest": "sha256:<64 hex>",
    "images": {"from": [{"image": "example:1.0.0", "imageID": "sha256:<64 hex>"}], "to": [{"image": "example:2.0.0", "imageID": "sha256:<64 hex>"}]},
    "crds": {"from": [{"name": "gadgets.example.io", "versions": ["v1"]}], "to": [{"name": "gadgets.example.io", "versions": ["v1"]}], "removed": [], "leftover": []}
  }]
}
```

Run members: `takenAt` is when the run started; `architecture` and
`containerRuntimeVersion` come from the node objects, the architecture 1 to
32 lower-case letters, digits and `_` (`amd64`), the runtime
`<scheme>://<version>` (`containerd://2.1.1`), a version of at most 64
letters, digits, `.`, `_`, `+` and `-` that holds no IPv4 address, in the run and in every record
written from it; `clusterConfigDigest`
is the digest of the bytes of the cluster configuration the cluster was
created from; `nodes` names each node by its role and an ordinal
(`control-plane-0`, `worker-0`), in name order, never by a cluster or host
name. `clusterUID` is the identity of the cluster, the UID of its
`kube-system` namespace. `runDigest` binds the file: the evaluation
recomputes the digest of the file with this member removed and refuses a run
whose digest differs.

Freshness is one rule, and time counts from `takenAt` in both its places. A
run is evaluated only while it is at most 30 days old, and never when its
`takenAt` lies in the future beyond a clock skew of 5 minutes. A record
written from it is valid until exactly 90 days after `takenAt`, so every
record has at least 60 days of life when it is written. When a claim has
results from several runs, the stale and the future runs are dropped first;
their reason is returned only when no fresh result is left. Such a run
contributes no control either: the controls are judged on fresh runs only.

| Stage | Values | Meaning |
| --- | --- | --- |
| `install` | `installed`, `helm-rejected`, `failed`, `error`, `skipped` | The install of the from chart. `helm-rejected`: helm refused before it sent anything to the cluster. `failed`: the release did not become ready in the budget. `error`: no answer. `skipped`: not attempted. |
| `ready` | `ready`, `not-ready`, `error`, `skipped` | The workloads of the release at from. |
| `seed` | `accepted`, `rejected`, `error`, `skipped` | The before-seeds. |
| `upgrade` | `upgraded`, `helm-rejected`, `apply-rejected`, `failed`, `error`, `skipped` | The in-place upgrade with the same values. `apply-rejected`: the server refused the release's manifests. |
| `after` | `ready`, `not-ready`, `error`, `skipped` | The workloads at to. |

The other members of a hop result:

- `claimDigest`, `valuesDigest`, `seedDigest`, `probesDigest`: what the run
  took the claim to be. `claimDigest` is the digest of the claim as this
  tool encodes it; a claims file whose bytes are not in that form is refused
  when it is read, so the digest of the bytes and the digest of the decoded
  claim are one number.
- `cleanBefore`: `fresh` (the first hop on a new cluster), `verified` (the
  cluster was checked clean after the previous hop), or `unverified`.
- `repositoryCheck`: `public`, `private` or `unresolved`, from resolving the
  repository host.
- `fromChart`, `toChart`: the repository, the name, the chart version the
  run used, the `appVersion` the chart declares and the digest of the chart
  package. `sha256` is required once the chart was installed or upgraded to.
- `seedObjects[]`: `api` (`<apiVersion> <kind>`), `name`, `outcome`
  (`created`, `rejected`, `error`, `skipped`), `message`. `api` is at most
  300 characters and `name` at most 253; both hold no path, address or host
  name (a value redaction would change is refused), and the writer's
  redaction cleans them before the run is written.
- `probes[]`: `kind` (`readable`, `writable`, `condition`, `create-after`),
  `when`, `target`, `outcome` (`ok`, `rejected`, `unmet`, `skipped`,
  `error`), `detail`. One entry per probe of the claim, and one
  `create-after` entry per after-seed. The target of a probe is
  `<apiVersion> <kind> <name>`, the namespace put before the name as
  `<namespace>/<name>` when the probe names one other than the claim's.
- `rejections[]`: what the server refused: `stage` (`upgrade`, or the target
  of the probe refused), `reason` (the reason the server gave), `object`
  (the object it named, bounded), and `deterministic`, true only when the
  reason is `Invalid`, `Forbidden`, `BadRequest` or `AlreadyExists` and an
  object is named. `stage` has the shape of a probe target; `reason` is at
  most 128 characters and holds no path, address or host name (a value
  redaction would change is refused); the writer's redaction cleans it
  before the run is written.
- `unready[]`: at most 20 of `workload`, `container`, `reason`, `exitCode`,
  `terminations` (how many terminations of that container the run saw),
  `restartsAgree` (every termination had the same exit code, and at least
  three), `message` (at most 500 characters). `workload` and `container`
  are names from the release; no pod name is kept. `workload` is at most 300
  characters, `container` at most 253 and `reason` at most 128; all three
  hold no path, address or host name (a value redaction would change is
  refused), and the writer's redaction cleans them before the run is
  written.
- `failure`: empty, or `tool-failed`, `unclassified-failure`,
  `image-pull-failed`, `unschedulable`, `oom-killed`,
  `chart-digest-mismatch`, `chart-appversion-mismatch`, `cleanup-failed`. An
  environment or tool failure never counts as a blocker.
- `images`, `crds`: the images the release ran at from and at to; the served
  versions of every definition at from and at to, with `removed` (served at
  from and not at to) and `leftover` (definitions from had and to no longer
  has). Each `removed` entry is `<definition> <version>` and each `leftover`
  entry a definition name, of the shapes of the definitions and their
  versions. An image reference and an image ID pass a dedicated validator, not
  the text redaction: at most 500 characters, a closed character set, a
  host that passes the repository host rules when one is named, and a
  `sha256:` digest in every image ID. (The redaction of free text would
  change a numeric tag, `pause:3.10`, which reads as a host and a port.)
- `observationDigest`: the digest of what the run observed: the stages, the
  failure code, each not-ready entry's workload, container, reason, exit
  code and terminations, each rejection's reason and object, and each
  probe's kind, `when`, target and outcome. No time, no pod name and no
  message enters it, so two runs of one failure agree.
- `detail`, `error`, `cleanupError`: bounded text.

Free text. Only `seedObjects[].message`, `unready[].message`,
`rejections[].object` and `probes[].detail` (at most 500 characters each),
`detail` (at most 1000), `error` and `cleanupError` (at most 500 each) may
carry text that did not come from the claim. Before a run file or a record
is written, each is redacted by one function that replaces with
`<redacted>`: an absolute path, an IPv4 or IPv6 address, a user at a host, a
host name where a host is named as such (after a scheme, or before a colon
and a port), and the name of a build or gate box wherever it stands, in any
case. A dotted object name such as `certificates.cert-manager.io` is kept.
The strict reader of a record refuses a value that the function would still
change.

### How an addon-hop claim is decided

Applied in order to the results with the claim's id in the hop runs under
evaluation:

1. No result: `undetermined`, `no-run`. The node image digest not among the
   observed digests: `error`, `image-digest-mismatch`.
2. The run itself: a `runDigest` or `observationDigest` that does not match
   the bytes gives `error`, `run-digest-mismatch`. A result of a run more
   than 30 days old, or of a run whose `takenAt` lies in the future beyond
   the 5 minute skew, is dropped first; `run-stale` or `run-in-future` is
   returned only when no fresh result of the claim is left.
3. Claim mismatch: the result must be this claim's result. A `claimDigest`
   that is not the digest of the claim, or a `valuesDigest`, `seedDigest`
   or `probesDigest` that differs from the claim's, or a `release`,
   `namespace` or `profile` that differs, or a chart read from another
   repository or under another name, or `seedObjects` that are not one entry
   per before-seed, or `probes` that are not one entry per after-seed and
   per probe of the claim (kind, `when` and target alike): `error`,
   `claim-mismatch`. A result of another scenario never decides this claim.
4. `repositoryCheck` not `public`: `error`, `repository-refused`. `failure`
   set, or a stage or a probe that gave no answer: `error` with that reason,
   or `tool-failed`. A chart the run read whose repository, name, version,
   `appVersion` or `sha256` is empty: `error`, `tool-failed`. A chart was
   read when the run recorded anything of it, or when it was installed,
   upgraded to, refused by the server, refused by helm or failed; a chart
   that was none of these and has nothing recorded was not read, and
   nothing of it is compared. A result whose upgrade was skipped and that
   still reports the release or a probe at `to` is `error`, `tool-failed`:
   an inconsistent run decides nothing.
5. A pinned `version` or `sha256` that differs from what the run read:
   `error`, `chart-digest-mismatch`. An `appVersion` the run read that
   differs after normalization: `error`, `chart-appversion-mismatch`.
6. From side not established: `install` not `installed` is `undetermined`
   `from-not-installed`; `ready` not `ready` is `from-not-ready`; `seed` not
   `accepted` is `from-seed-rejected`; a probe at `from` not `ok` is
   `from-probe-failed`. Nothing about the upgrade counts while the from side
   is not ready with its seed in place and working.
7. `cleanBefore` not `fresh` or `verified`: `undetermined`, `unverified-clean`.

Then each result has one **observed** value. The first match in this order
wins: `helm-rejected`, `apply-rejected`, `crash-loop`, `probe-rejected`,
`ready`, `rejected-transient`, `not-ready`, `probe-unmet`.

| Observed | When | Class |
| --- | --- | --- |
| `helm-rejected` | `upgrade` is `helm-rejected` | deterministic blocker |
| `apply-rejected` | `upgrade` is `apply-rejected` and `rejections` names the upgrade with `deterministic: true` | deterministic blocker |
| `crash-loop` | the release is not ready at `to` and an `unready` entry has `restartsAgree: true` | deterministic blocker |
| `probe-rejected` | a `create-after` or `writable` probe at `to` is `rejected` with a `deterministic` rejection naming it | deterministic blocker |
| `ready` | `upgrade` is `upgraded`, `after` is `ready`, and every probe at `to` is `ok` | pass |
| `rejected-transient` | the server refused and the refusal is not deterministic: a 5xx reason, a webhook it could not reach, no endpoints, a timeout | timing |
| `not-ready` | the release is not ready at `to` for any other reason, in the budget | timing |
| `probe-unmet` | a `condition` probe at `to` is `unmet`, or a `readable` probe found no object | timing |

A timing class never blocks on one run. With one result, or with results
that do not agree, the claim is `undetermined` with reason `possible-timing`.
It becomes decisive only by repetition: two results of the claim, from two
distinct clusters (two run files with different `runDigest` and two
different `clusterUID`, their `takenAt` at least 10 minutes apart), each
with `cleanBefore` `fresh` or `verified`, with the same `observationDigest`.
Then the claim is decided on them with reason `repeated`. Results that do
not agree on one observed value leave the claim `undetermined`, however
many there are: with reason `possible-timing` when two results of one line
disagree, and with reason `lines-disagree` when the results agree within
each line but not across the lines.

A decision on `ready` needs a probe at `to`. `ready` decides a claim, in
either direction, only when at least one probe at `to` ran and was `ok`;
otherwise the claim is `undetermined`, `no-to-probe`.

| Claim | Observed | Verdict and reason |
| --- | --- | --- |
| `expect: ready` | `ready` | `confirmed` |
| `expect: ready` | a deterministic blocker, or a timing class decided by `repeated` | `refuted`, reason the blocker or `repeated` |
| `expect: blocked` | the named blocker | `confirmed` |
| `expect: blocked` | `ready` | `refuted`, `disagreement` |
| `expect: blocked` | another deterministic blocker, or a timing class decided by `repeated` | `undetermined`, `other-blocker` |

A hop blocked by execution under its profile with no claim naming it gives a
`MEDIUM` finding `hop-blocked/<id>`; a claimed blocker that did not
reproduce gives a `MEDIUM` finding `hop-not-blocked/<id>`; `crds.removed` or
`crds.leftover` not empty gives `INFO` findings `hop-version-removed/<id>`
and `hop-leftover/<id>`.

Controls. Eight controls of this kind join every v4 run that holds an
`addon-hop` claim. They are made in code, not read from `controls.json`,
and all name the chart `kindval-control` of the repository
`embedded://kindval/control`, from chart version 0.1.0. A control of this
kind expects its verdict: `true` (confirmed), `false` (refuted), or
`undetermined` (undetermined, with reason `possible-timing`).

| Id | Expects | To chart version |
| --- | --- | --- |
| `control.addon-hop.ready` | `true`: comes `ready` | 0.2.0 |
| `control.addon-hop.helm-rejected` | `true`: `blocked` by `helm-rejected` | 0.3.0 |
| `control.addon-hop.apply-rejected` | `true`: `blocked` by `apply-rejected` | 0.4.0 |
| `control.addon-hop.crash-loop` | `true`: `blocked` by `crash-loop` | 0.5.0 |
| `control.addon-hop.probe-rejected` | `true`: `blocked` by `probe-rejected` | 0.6.0 |
| `control.addon-hop.webhook-unavailable` | `undetermined` | 0.7.0 |
| `control.addon-hop.not-helm-rejected` | `false`: says `blocked` by `helm-rejected` and comes `ready` | 0.8.0 |
| `control.addon-hop.not-crash-loop` | `false`: says `blocked` by `crash-loop` and comes `ready` | 0.9.0 |

The void rule is the existing one, and it covers every line that holds a
result of the claim: a control of the kind not as expected on any of those
lines turns the claim into `error` `canary-failed` and drops its findings,
with one `HIGH` finding `canary-failed/addon-hop/<line>` per failed line; a
line that holds results but no control of the kind leaves a decided claim
`undetermined` `controls-absent`. The chart of the controls is carried by the
tool (see `kindval hop`): nine packages, 0.1.0 to 0.9.0, each built the same
way every time.

### Running hops: `kindval hop`

```text
kindval hop --kubeconfig KC --line 1.34 --image REF --cluster-config FILE --claims claims.json \
            --out runs/hop-1.34.json [--id ID ...] [--observed-digests D] [--redact-box NAME ...]
```

It runs every `addon-hop` claim of a v4 claims file (or the ones `--id`
names), in file order, on the cluster of the kubeconfig, and writes one run
file `prufyx.io/kind-val-hop-run/v2` that `evaluate` reads. It never creates
a cluster, and it refuses one that is not a kind cluster (the context name
starts with `kind-` and every node has a `kind://` provider ID), one whose
API server is not the named line, and an `--image` without `@sha256:`. The
output must not exist: a run file is never overwritten. The current context
of the file is read once, and every call of helm and kubectl after it is pinned
to that context (`--kube-context`, `--context`): use a kubeconfig of its own for
the kind cluster, not a shared one, so that nothing else changes it during a
run.

For each claim, in this order:

1. **Preflight, for the whole file, before anything is fetched or touched.**
   Each claim passes the contract of its kind again (a seed with `data`,
   `stringData` or a `Secret`, a private repository, the embedded repository
   outside the controls are refused here too; so is a seed that names another
   namespace than the hop's, or is of a cluster-scoped kind). Each chart names a name and a
   version that are no command line option, and a `sha256` pin; an embedded
   control chart is pinned by the tool. A claim that fails stops the command.
2. **Repository.** The host must pass the repository rules above and resolve
   to public addresses only: a private, loopback, link-local, shared
   (`100.64.0.0/10`), reserved, documentation or multicast address, or an
   IPv6 form of one, makes `repositoryCheck` `private`; a host that does not
   resolve is `unresolved`. Either way nothing is fetched, nothing is
   installed, every stage is `skipped`, and `evaluate` gives `error`
   `repository-refused`. The check runs before any fetch to the named host;
   `helm` then resolves the host again and follows the repository index. An
   HTTP redirect, an `http://` or private address in the index, and the token
   service or a blob redirect of an OCI registry are not covered by this
   check: the sha256 pin of step 3 is the only protection of the result there.
3. **Charts.** Both packages are fetched (`helm pull`, no credential, no
   flag that weakens the transport), read, and compared with the claim before
   anything is installed: another chart name is `tool-failed`; another chart
   version or a `sha256` that is not the pin is `chart-digest-mismatch`;
   another `appVersion` is `chart-appversion-mismatch`. The digest is the
   runner's own, of the bytes it holds, never helm's. On a digest mismatch the
   run records the claim's own name, version and `appVersion` beside the digest
   it read: what the package says of itself is not recorded, so those three are the claim's.
4. **Clean cluster.** `fresh` for the first hop when the cluster holds only
   the base namespaces, no release and no definition the run did not find at
   its start; `verified` for a later hop after the same holds for its
   namespace. Anything else is `unverified`: nothing is installed.
5. **From side.** Install with `helm install --wait` under the claim's
   values, stable readiness (the workloads ready on two readings in a row
   inside the budget; a release that flaps never is), the before-seeds
   created in order (the first refusal skips the rest), the probes at `from`,
   and one more reading of the workloads: a release that was ready and is not
   any more is `not-ready`.
6. **Upgrade.** `helm upgrade --wait` with the same values file, never
   rolled back. A refusal of the chart or of its values is `helm-rejected`; a
   refusal of the server is `apply-rejected` with the reason and object it
   named, `deterministic` only for the four reasons of the contract with an
   object. A release that is not ready in the budget is `failed`.
7. **To side.** Stable readiness again; the after-seeds are created and each
   is a `create-after` probe; the probes at `to`; a last reading of the
   workloads. A probe that is refused or finds nothing is asked up to three
   times, two seconds apart, and recorded only when every try agrees. The
   restarts of a container agree only when the readings saw one exit code
   and at least three terminations.
8. **Cleanup.** The release is uninstalled, the namespace and the
   definitions the hop recorded are deleted: every definition that is not in
   the baseline and appeared up to the start of cleanup, including one that
   appeared between the clean check and the start of cleanup, whoever made it.
   The cluster is read again; a definition that appears later, after the start
   of cleanup, is left in place and is a failure.
   A cluster that is not clean afterwards gives `failure` `cleanup-failed`
   and a `cleanupError`; the next hop finds it `unverified`.

Reading the workloads of a namespace covers deployments, stateful sets, daemon
sets and pods; a pod that cannot pull its image, cannot be scheduled or was
killed for memory gives the failure code `image-pull-failed`, `unschedulable`
or `oom-killed`, which is never a blocker.

**No secrets.** helm and kubectl get a closed environment: `PATH`, `HOME` and
`TMPDIR` (a directory of the run, removed at the end), the three `HELM_*_HOME`
directories under it, and `LANG`. Nothing else of the environment of the tool
reaches them (no proxy, no cloud or registry setting, no `KUBECONFIG`); the
kubeconfig goes by flag. A seed carries no `data` or `stringData`.

**Writing.** Every free text goes through the one redaction before the run is
built (`redactRun` runs on the whole run again before it is written), the
observation digests are recomputed, the file is sealed with its `runDigest`,
and the run is then checked as the strict reader checks it. A run that does
not pass is not written. The controls are run as the claims they are: the
embedded chart `kindval-control` of repository `embedded://kindval/control`
is written from the binary into the working directory and installed from
there.

What a run does not prove: the repository host is resolved once before the
fetch, and helm may follow a link of the repository index to another host,
which the digest pin makes harmless to the result but not to the network
request; the exit codes of restarts are those seen between readings, not all
of them; the embedded control charts have not been run on a real cluster yet.

### Test records: `prufyx.io/test-record/v2`

`kindval evaluate --records DIR` writes one record per `addon-hop` claim
whose verdict is `confirmed-by-execution` or `refuted` after the controls
were applied: file `<id>.json`, mode 0600, no subdirectory. A void group
writes nothing. The flag is for a v4 claims file only, needs `--prufyx` and
`--log` (the record carries both digests), and an empty directory: the
records of two evaluations never share one. A repeatable `--redact-box NAME`
names a build or gate box whose name the writer redacts and the reader
refuses. Every record is checked before any is written. This is the record
of the golden fixture:

```json
{
  "schema": "prufyx.io/test-record/v2",
  "decisionRules": "addon-hop-rules/1",
  "claimsSchema": "prufyx.io/kind-val-claims/v4",
  "id": "example.ready",
  "project": "example",
  "component": "pkg:github/example/example",
  "profile": "default",
  "expect": "ready",
  "observed": "ready",
  "outcome": "HOP_READY",
  "ruleId": "example.rule",
  "declared": {
    "sourceCommit": {
      "from": "cccccccccccccccccccccccccccccccccccccccc",
      "to": "dddddddddddddddddddddddddddddddddddddddd"
    },
    "unverified": true
  },
  "from": {
    "repository": "https://charts.example.io",
    "chart": "example",
    "version": "1.0.0",
    "appVersion": "1.0.0",
    "sha256": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "to": {
    "repository": "https://charts.example.io",
    "chart": "example",
    "version": "2.0.0",
    "appVersion": "2.0.0",
    "sha256": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "deployment": {
    "mode": "helm",
    "release": "example",
    "namespace": "hop",
    "valuesDigest": "sha256:cf528d468fef72e7e82fd99f5302c49b3f76ca1e52e849cfd841c2d3f356718f",
    "seedDigest": "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    "probesDigest": "sha256:cc23aa7e4df67d86713595d5c3f634313b196f599d27e616ecfbd6acd0b51d0e"
  },
  "predicates": [],
  "probes": [
    {
      "kind": "readable",
      "when": "after",
      "target": "v1 Service example",
      "outcome": "ok"
    }
  ],
  "detail": "example from 1.0.0 to 2.0.0 under profile default on line 1.32: ready after the upgrade",
  "images": {
    "from": [],
    "to": []
  },
  "scope": {
    "backend": "kind",
    "reproduced": [
      "the install of the from chart with the stated values",
      "the seed objects",
      "the in-place upgrade to the to chart with the same values",
      "the rollout and readiness of the release",
      "the listed probes"
    ],
    "approximated": [],
    "omitted": [
      "production storage, network, identity and load",
      "multi-replica failover and version skew during the rollout",
      "data under real volumes",
      "behaviour no probe covered"
    ]
  },
  "runner": {
    "line": "1.32",
    "serverVersion": "v1.32.0",
    "nodeImage": "kindest/node:v1.32.0@sha256:4444444444444444444444444444444444444444444444444444444444444442",
    "observedImageDigests": [
      "registry.example/node@sha256:4444444444444444444444444444444444444444444444444444444444444442"
    ],
    "helmVersion": "v3.18.0",
    "architecture": "amd64",
    "containerRuntimeVersion": "containerd://1.7.27",
    "clusterConfigDigest": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
    "nodes": [
      {
        "name": "control-plane-0",
        "roles": [
          "control-plane"
        ]
      }
    ]
  },
  "run": {
    "runDigest": "sha256:736315ee5deea485119f26dd7194d2bb9eaf3581d731c0923447e79a0d6bdd3f",
    "runTakenAt": "2026-12-05T13:00:00Z"
  },
  "claimDigest": "sha256:3e2499fd90bcfe75a25d93a9cd23a1478c4ed4fb81837144b19979727cb885b3",
  "observationDigest": "sha256:f12979a60b04c37006d2f619421d7ff0694f84df20de6aaffd9f6cba337d150c",
  "tool": {
    "commit": "",
    "sha256": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "claimsDigest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
    "logDigest": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
  },
  "generatedAt": "2026-12-05T14:00:00Z",
  "validUntil": "2027-03-05T13:00:00Z"
}
```

`ruleId` and `declared` are omitted when the claim has none. `predicates`
are the claim's, `probes` the outcomes of the run without their detail, and
`detail` is bounded to fewer than 1000 characters after redaction.
`generatedAt` is the evaluation time; `validUntil` is exactly 90 days after
`runTakenAt` (the freshness rule above). The strict validator refuses an
unknown member, a malformed digest, an outcome outside `HOP_READY |
HOP_BLOCKED | HOP_UNKNOWN`, an outcome that does not match the `expect` and
`observed` pair, a `validUntil` that is not 90 days after `runTakenAt`, a
member outside its shape (a line, a version, a node role, a definition name,
an image), and a free-text value that redaction would still change.

| Claim | Verdict | `observed` | Record outcome |
| --- | --- | --- | --- |
| `expect: ready` | confirmed | `ready` | `HOP_READY` |
| `expect: ready` | refuted | a blocker, or a timing class decided by `repeated` | `HOP_BLOCKED` |
| `expect: blocked` | confirmed | the named blocker | `HOP_BLOCKED` |
| `expect: blocked` | refuted | `ready` | `HOP_UNKNOWN` |

Any other verdict writes no record. `HOP_READY` is not a pass: it says the
hop reached readiness under its stated configuration on kind and its probes
at `to` were met. The mapping to a pass belongs to a later change, reviewed
on its own, that admits such evidence into the knowledge.

A record may prove exactly one sentence: with these two chart packages,
these values (and these predicates), on a kind cluster of this node image,
this architecture, this runtime and these node roles, with this helm
version, the in-place upgrade reached, or stopped at, the observed stage,
and the listed probes gave these answers. It may not prove that the whole
upgrade is safe, anything about a production cluster or about other values,
another Kubernetes version or another chart version with the same
`appVersion`. It is unsigned: hashes bind content, they do not establish who
produced it.

At this commit the contracts, the evaluation, the record writer and the
runner (`kindval hop`) exist and are tested with fakes; no hop has been run
on a real cluster yet. Nothing in the CLI or in the
shipped knowledge reads a record, the knowledge gate admits no rule on such
evidence, and no record is admitted anywhere. A record is reference evidence
from kind, never production fidelity.

The evaluation recomputes the digests and reads the rest as the run wrote
it. A run file is trusted on the word of whoever wrote it, also when
`kindval hop` did: the fields that record an action are the runner's own
observation, not a proof: the retry window before a probe is
`rejected`, the terminations behind `restartsAgree`, the clean check behind
`cleanBefore`, the addresses behind `repositoryCheck`, the digest of a chart
package, and the reason behind a rejection.

## Running

Needs `kind`, `kubectl` and `docker`, a built `prufyx`, and network access
to pull node images and fetch CRD manifests. One cluster exists at a time
(about 1 GB of memory per cluster); each is deleted before the next is
created, also on error.

```sh
cat > images.txt <<'EOF'
1.25 kindest/node:v1.25.16@sha256:6110314339b3b44d10da7d27881849a87e092124afab5956f2e10ecdb463b025
1.26 kindest/node:v1.26.15@sha256:c79602a44b4056d7e48dc20f7504350f1e87530fe953428b792def00bc1076dd
1.27 kindest/node:v1.27.16@sha256:2d21a61643eafc439905e18705b8186f3296384750a835ad7a005dceb9546d20
1.28 kindest/node:v1.28.15@sha256:a7c05c7ae043a0b8c818f5a06188bc2c4098f6cb59ca7d1856df00375d839251
1.29 kindest/node:v1.29.14@sha256:8703bd94ee24e51b778d5556ae310c6c0fa67d761fae6379c8e0bb480e6fea29
1.30 kindest/node:v1.30.13@sha256:397209b3d947d154f6641f2d0ce8d473732bd91c87d9575ade99049aa33cd648
1.31 kindest/node:v1.31.14@sha256:6f86cf509dbb42767b6e79debc3f2c32e4ee01386f0489b3b2be24b0a55aac2b
1.32 kindest/node:v1.32.11@sha256:5fc52d52a7b9574015299724bd68f183702956aa4a2116ae75a63cb574b35af8
1.33 kindest/node:v1.33.12@sha256:3f5c8443c620245e4d355cfe09e96a91ead32ceaa569d3f1ca9edf0cb2fe2ff4
1.34 kindest/node:v1.34.11@sha256:44e222ee2132dab25ff87301682f89eb82c7880ea3a1bf543bfe9708fd08d67d
1.35 kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0
1.36 kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
1.37 kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
EOF
cli/scripts/kind-val.sh --images images.txt --out /tmp/kind-val --prufyx "$HOME/.local/bin/prufyx" \
  --prufyx-commit "$(git rev-parse HEAD)" [--crd-claims pairs.json] [--crd-line 1.37] \
  [--kind-config FILE] [--post-check 'some health command'] [--name-prefix P] [--create-lock FILE] [--v2]
```

Each pin for 1.25 to 1.35 is the newest pre-built patch of that Kubernetes
minor found in the kind release notes of one named kind release: 1.35 and 1.34
kind v0.33.0; 1.33 v0.32.0; 1.32 and 1.31 v0.31.0; 1.30 v0.29.0; 1.29 v0.27.0;
1.28, 1.27 and 1.26 v0.25.0; 1.25 v0.24.0. The same tag can carry a different
digest in an older kind release (kind v0.28.0 printed another digest for
`v1.30.13` than v0.29.0, which is pinned), so always pin the digest, never the
tag. The pins are inputs to the images file and are not a support statement for
any project. A pin is replaced only by a documented change.

Pin node images by digest from the kind release notes: the script and `kindval snapshot`/`crd` refuse an image without `@sha256:<64 hex>`. The script also records the repository digests of the image the node container really runs (`docker inspect`) as `observedImageDigests`; a claim decided on a node whose observed digests do not include the configured one is an `error`. The clusters are
created from `cli/scripts/kind-val-cluster.yaml`, which serves every beta
API (`api/beta=true`): beta APIs introduced since Kubernetes 1.24 are off by
default, and a claim about a version a line serves is only checkable on a
server that serves it. The script writes `claims.json`, `runs/` (one
snapshot and verdicts file per line, one crd file for the chosen line),
`corpus/` (the manifests scanned), `results.json` and `summary.md`. Without
`--kindval` it runs a `kindval` executable placed next to the script, else
the tool with `go run` from the `cli` directory. `--post-check` runs a command after each
cluster is deleted and stops the run when it fails. Clusters are named
`<prefix>-<line>`; the prefix is `prufyx-kind` unless `--name-prefix` sets another
(lowercase letters, digits and dashes; `<prefix>-<line>` at most 50 characters). Several
runs can use one Docker host at the same time when each has its own prefix **and its own
`--out` directory** (claims, log, snapshots and kubeconfigs live there; a run refuses an
`--out` another run holds, via `$out/.kind-val.lock`). Where `flock` exists, the memory check
and the cluster creation of all runs take turns on `--create-lock FILE` (default
`${TMPDIR:-/tmp}/kind-val-create.lock`; runs in separate containers must share one file), so
`--min-free-mb` applies to every create. Each run still creates one cluster at a time.

The subcommands can be run one by one against any kubeconfig:

```text
kindval claims   --lines 1.36,1.37 [--crd FILE] [--schema v1|v2|v4] --out claims.json
kindval snapshot --kubeconfig KC --line 1.37 --image REF --out runs/snapshot-1.37.json
kindval verdicts --kubeconfig KC --line 1.37 --dir corpus --out runs/verdicts-1.37.json \
                 --claims claims.json --prufyx BIN --from-version 1.36.4 --to-version 1.37.0
kindval crd      --kubeconfig KC --line 1.37 --image REF --claims claims.json --out runs/crd-1.37.json [--pair ID]
kindval hop      --kubeconfig KC --line 1.37 --image REF --cluster-config FILE --claims claims.json \
                 --out runs/hop-1.37.json [--id ID ...] [--observed-digests D]
kindval evaluate --claims claims.json --runs runs --out results.json --summary summary.md \
                 --prufyx BIN --prufyx-commit SHA --log run.log [--records DIR] [--redact-box NAME]
```

The corpus of `verdicts` is one minimal manifest per removal the table
knows (and per `k8s-removal` claim), plus controls every line serves; each
is submitted with `kubectl create --dry-run=server` and, when `--prufyx` is
given, scanned for the hop into this line. `evaluate` pairs each line's
scan with the previous line's dry run, so the previous line needs a
verdicts file too. The CRD check installs the earlier release's
definitions, probes every declared version, applies the later release over
them (recording a refusal or the definitions it no longer defines), then
installs the later release from scratch and probes it, and deletes the
pair's definitions.

A `crd-version` claim whose release no pair of the claims covers (a batch
may hold the version claims of a release without its pair claim) is not
left undetermined: after the pairs, `kindval crd` installs that release on
its own, from the repository, commit and files the claim cites, probes it,
and deletes its definitions before the next release (one cluster, one
release at a time). The result is recorded in the optional `releases` member
of the crd run; the run schema is unchanged. The claim is then decided as it
is for a pair's release. It stays `undetermined`, with the reason in
`detail`, only when the cited files were fetched but hold no definitions or
cannot be read; a failed fetch (network, HTTP status), install or cleanup is
`error`, never confirmed. With
`--pair ID` only that pair is run.

## Limits

- A dry-run create probes whether the API exists; a `rejected` outcome
  (validation, admission, a conversion webhook that is not installed) still
  counts as served.
- The CRD check installs definitions only, never the project's controllers,
  and creates no objects (dry runs only), so a stored-version migration is
  exercised only through the in-place update attempt.
- The scan's exit depends on the rules built into the given `prufyx`: a
  removal the table knows but no published rule decides is reported as
  `UNKNOWN` with the `API_VERSION_NOT_SERVED` gap, which the harness counts
  as refuted (`MEDIUM`), never as a pass.
- `kindval hop` is tested with fakes of kind, helm and kubectl, never on a
  real cluster; the hop run contract, the decision rules and the record
  writer are tested with fixtures.
  Nothing in the CLI or in the shipped knowledge reads a record; a record is
  reference evidence from kind, never production fidelity.
