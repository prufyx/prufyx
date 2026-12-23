# Extractor `crd.version-removal`

Version 2.23.0. Derives `forbid_set_member` rules for custom-resource
versions that a project's release line no longer serves, from the
CustomResourceDefinition manifests the project ships in its repository. It is
deterministic, reads only upstream source pinned by full commit SHA, and
involves no model.

A run reads one repository, so the extractor is registered once per project,
as `crd.version-removal.<project>`; every registration runs the same code and
carries the same version. Its code digest covers that code, its own target
file, and the reviewed ownership listings of its own API groups, including
listings by projects sharing those groups. These listings determine positive
rule eligibility, and each id has its own digest (see Running and verifying).

Rules use only definitions whose exact API group and kind the reviewed
custom-resource table attributes uniquely to the target project. Unknown or
ambiguous definitions remain in the source inventory and removal proof, but
the extractor emits no rule assigning them to that project. Any such suppressed
removal also prevents a line attestation, alongside existing refusal reasons.
Quiet, fully read unknown definitions do not establish ownership or compatibility
of an optional external operator. The attested family covers only the project's
own served CRD versions; client input containing unattributed custom resources
remains incomplete and cannot pass that family.

The ownership index must be configured before source identity or inventory reads.
Changing it afterwards leaves the original index intact and makes subsequent
extraction fail, preventing replay with cached data from another index.
Canonical derivation and gate replay must use the same reviewed index. The
scoped ownership listings in the digest do not establish equivalence for
arbitrary alternate indexes: other listings also affect which definitions
the inventory filters as foreign.

## Antrea multicluster modes

Antrea's multicluster source check covers four reviewed installation modes:
`leader`, `leader-global`, `leader-ns` and `member`. It binds the complete
configuration and shipped-output tree inventory, Makefile, generator and helper
bytes to reviewed commit profiles. Files without a CRD kind word participate in
this check. Unknown commits, changed recipes, additional or renamed modes,
source indirections and changed tool selectors or transforms fail the check.

For an accepted profile, the extractor strictly reads whole-definition delete
patches and compares the selected source CRDs after those deletes with every
shipped mode's names, groups, kinds and served versions. The namespace-only
`leader-ns` output must remain empty of CRDs. The check does not execute the
generator or accept a report of a previous rendering as source authority.

A mode losing a served API prevents line attestation even if another mode still
serves that API. Existing source completeness and ownership checks also apply;
the mode proof does not assign ownership of shared API groups or enable a
target's attestations.

When both pinned MCS definitions and the mandatory NetworkAttachmentDefinition
definition are listed, a fresh four-mode source proof can record them in the
inventory's `foreign` list as installed dependencies. The NAD file lies outside
the mode source scope: its bytes are read separately at the same immutable
commit and checked against an independent body pin and exact CRD identity.
File receipts and MCS mode serving views remain in the proof. These checks do
not assign the shared `multicluster.x-k8s.io` or `k8s.cni.cncf.io` groups to
Antrea. Missing or changed definitions, ambiguous ownership and Antrea ownership
claims fail the dependency check. Any mode-specific MCS serving-set change
prevents attestation, including a removal that another mode retains. Customer
resources of either group remain unmapped and `UNKNOWN` unless the reviewed table
attributes them uniquely to another project.

## Projects and paths

The reviewed source table is one data file per target compiled into the
extractor, `cli/internal/extract/crdversions/target-<project>.json` (schema
`prufyx.io/crd-version-target/v1`, one `target` member; the file name must
name the project it holds, and no project, fact, repository or component may
appear in two files). A target file is part of the code digest of its own
`crd.version-removal.<project>` id and of no other: any change to it is a new
code digest of that id, and rules that id derived before no longer re-derive;
adding a target, or changing one, leaves every other id's digest as it was.
Each entry names a catalog project, its repository, the prefixes of its release
tags, the first release line a pair may start from, the paths that hold its
rendered CRD manifests, and the reviewed exclusions of the full-tree scan
(below), each with the reason it was accepted and, for chart templates that are
copies of the listed definitions, the flag `copies` that makes the scan check
that claim, or, for the generated sources a kustomization renders into a
listed bundle, the kustomization `prePatch` whose rendering the scan checks,
or, for YAML or JSON data files that define no CRD, `"defines": "none"`, a
claim the scan checks, or, for one vendored third-party bundle of other API
groups, a `"foreign"` pin by content digest, which the scan holds the file to.

An entry of a project outside the CNCF landscape catalog carries
`"catalog": "community"` (an entry without the field is a CNCF catalog
project; `"cncf"` is not spelled out). Such a project must be a community
project of the reviewed custom-resource table, with the same repository and
name, and neither its slug nor its component may be a CNCF catalog one (see
[../custom-resources.md](../custom-resources.md)). A community target
attests like a CNCF one when it sets `"attest": true`: the family of line
reviews admits every project of the table, and the attestation needs the
project's table row (the extractor refuses to attest a component no row names).
Its records are stored in the CNCF rule pack beside its rules. Its runs follow
every other rule of this extractor (full-commit citations, full-tree scan,
withheld pairs).

Every target, with its catalog, repository, release tags, first line, the
paths it reads and the number of reviewed exclusions, is listed in
[../generated/crd-version-targets.md](../generated/crd-version-targets.md),
generated from the target data by `prufyx-maintainer docs-tables`
(`prufyx-maintainer extract list` lists the registered ids).

### Release ceiling

A target may carry `maxBefore`, the first release it does not read, written
`X.Y.0` (the start of a line, above `minFrom`; any other value, `null`
included, refuses the target file, as does `maxBefore` beside a
`releaseScheme`). Releases of that line and of every later line are outside the
run: no pair, rule or line review names them, and a pair that reaches the
extractor with such a release, or with a tag it cannot read as the stated
version, is withheld. Pairs below the ceiling are derived exactly as without
it. The ceiling is part of the target file and so of the id's code digest;
adding or lowering one is a narrowing that needs an entry in the reviewed
removals list. `crd.schema-removal` does not map a target that has one.

`kbind` has `"maxBefore": "2.0.0"`: release v2.0.0 has no `deploy/crd`
directory, the listed path of its definitions. Until the new location is
reviewed and its rules are added, nothing is claimed for `kbind` 2.0.0 or
later: `scan` answers an upgrade that involves such a release with `UNKNOWN`,
naming that no reviewed rule or line review decides that pair.

In a listed directory, a file whose name contains `crd` (in any case) but
does not match the pattern makes the inventory incomplete: it may hold a
definition the extractor would not read. A listed path must exist at every
release unless it is marked optional (Strimzi's `install/access-operator`).

Only the custom-resource version sets of `argo-cd`, `istio` and `strimzi` are
registered today (see [../custom-resources.md](../custom-resources.md)). The
rules derived for the other projects are correct candidates, but the knowledge
gate refuses them until their set and API groups are added to the reviewed
custom-resource table in a change of their own.

## Another repository from some line on

A target may carry a `remote` member (Kong Ingress Controller from 3.4: its
CRDs moved to `Kong/kubernetes-configuration`). From the line `fromLine` on, a
release does not read the target's `paths`. It reads the release's own
`kustomization` file (`config/crd/kustomization.yaml`), which must hold, in
the strict subset and with no other key than `apiVersion`, `kind` and
`resources`, exactly one resource, `https://github.com/<repo>/<directory>?ref=<tag>`
of the declared repository and directory with exactly one `ref` that is a
release or pre-release tag. The tag is resolved to a commit through the
`pins` of the target (a reviewed list of tag and full commit, in ascending
order): a tag that is not pinned withholds the release, so a tag upstream moves
later cannot change what is read. At the pinned commit the extractor reads the
directory's own `kustomization.yaml` (again exactly `apiVersion`, `kind` and a
list of plain file names of the directory) and the files it lists, which are
parsed as any CRD manifest; a file of the directory that the kustomization does
not list is not installed and is only counted. Every citation of such a
definition names the other repository and its full commit; the proof records
the kustomization, the tag, the commit and the files. The release's own
repository is still scanned in full. A target with a `remote` never attests
its lines.

## Install channels

A project that ships more than one install (Gateway API's standard and
experimental channels) declares `declaredChannel` (the install `paths`
describe) and `channels` (the others, each with its own paths, at most four).
The rules are about the declared channel. Every channel is read in full and
strictly at every release (a definition is unique within its channel, and
channels may define the same custom resource differently; a missing,
unreadable or templated channel withholds the pairs that read the release),
and a channel's files are not scan findings. A version that the declared
channel stops serving but another channel still serves at a release of the
later line is recorded as `channelRetained` in the proof and is not
forbidden: no rule is derived for it, so a user of the other channel is never
blocked on a version their install still serves. A definition that only
another channel still holds is not told from a removed one, and the pair is
withheld as for a moved file. A rule of such a target says in its description
which channel it is about. A target with channels cannot have a `remote` and,
by default, does not attest its lines.

From version 2.14.0 a reviewed target may set both `"attest": true` and
`"profileAttestation": true` with its finite channels. All existing release,
ownership, line-wide and full-tree completeness guards still apply. The
extractor records each channel's CRD-bearing files and served GVKs separately
at every release of both lines; it never uses their union to establish a
family PASS. The framework stamps each artifact from the exact recorded source
bytes. A missing or invalid source/profile census refuses the attestation.
`scan` must then join the imported target CRD artifacts and consumed versions
as described in [../line-attestations.md](../line-attestations.md#crd-install-profiles).
No target is enabled merely by this format change.

## Release lines and pairs

A **line** is one `major.minor` of a project with at least one final release
tag (`<prefix>X.Y.Z`; release candidates never count). A target names one or
two prefixes: none, `v`, `knative-v` (the release tags of
the Knative projects, `knative-v1.15.0`), or a chart prefix, the prefix of a
repository that releases several charts (`jenkins-`, `cluster-autoscaler-`).
A chart prefix is lower-case words of letters and digits joined by single
dashes, ends in a dash and has at most 64 bytes; no prefix has an upper-case
letter, a slash, a dot or an empty word. Each prefix ends in a character that
is not a digit or a dot, so no part of a version is ever read as the prefix.
A tag is a release of a prefix only when it is exactly the prefix and `X.Y.Z`:
the tag `prometheus-adapter-4.1.0` is not a release of `prometheus-`. A tag
with anything before the prefix (`xknative-v1.15.0`), a suffix
(`knative-v1.15.0-rc1`) or a leading zero (`knative-v01.2.3`) is not a release
of the target. The minor of a release of
major 20 to 99 may be zero-padded with one zero (`v26.02.0` is the release
`26.2.0` of the line `26.2`); a padded minor of a lower or higher major
(`v1.02.3`, `v100.02.0`, `v2024.02.1`), a
zero minor with a leading zero (`v20.00.0`) and any other padding (`v20.010.1`,
`v26.02.00`) is not a release. When a line has a tag with a padded minor and
one with the canonical minor (`v26.02.0` and `v26.2.0`), its releases are
ambiguous and every pair of the line is withheld. When a release is tagged
under both prefixes of a project they must name one commit, or every pair of
that line is withheld. A **pair** is two consecutive lines in version order (so
a major release follows the last minor of the previous major, and a skipped
minor number is skipped), starting from the line in the table; it is named by
the first final release of each line (normally `X.Y.0`), which is the rule's
anchor transition. A repository with an unacknowledged tag alarm yields no
pairs.

For each pair the extractor reads **every final release of both lines**.

### Release scheme `calver-edge`

A target names either `tagPrefixes` or `releaseScheme`, never both. The only
scheme is `calver-edge`, for a project that ships edge releases named for the
calendar month. The set is closed in code, and so is the set of components it
may be used for (`lineattest.CalverComponent`): a new scheme or project is a
reviewed code change, not a data change. Two spellings are releases, and
nothing else is:

```
edge-YY.M.N        edge-26.2.5
YY.M.N-edge        26.10.4-edge
```

`YY` is two digits (the year 2010 or later), `M` is 1 to 12 and `N` is 1 to 999,
without leading zeros, except that the month may be zero-padded
(`edge-25.03.1` is the release `25.3.1`; the canonical spelling of the same
version is preferred, and the two at different commits make the line unusable).
A tag of the shape `edge-YY.M.N` or `YY.M.N-edge` that is still not a release
(`edge-26.3.0`, `26.3.1000-edge`) may be a release the extractor cannot read:
the line it names is unusable, and the knowledge gate refuses a record whose
releases it cannot list. A release candidate
(`edge-26.3.2-rc1`), a foreign prefix (`v26.3.2-edge`), a plain `26.3.2` and
every other shape are ignored. The records carry the engine version `YY.M.N`
(`26.10.4`), never the tag's decoration; the tag names stay in the proof as
provenance. A line is the calendar month `YY.M`, and the line before `YY.1` is
`(YY-1).12`. A month in which nothing was released is not a line, so the
pair across it is a skipped-minor hop and is not attested. A version tagged
under both spellings at different commits makes its line unusable, as for two
prefixes. A pair of a calendar target in which a definition loses a served
version is withheld: rule ranges are about minor lines of one major, and a
calendar line has none.

## What it reads at each release

Through the offline factory mirror (or a fixture tree), never the network.

- **CRD manifests.** Every listed file, and every matching file in a listed
  directory, is read in full and decoded in a strict YAML subset: anchors,
  aliases, merge keys, custom tags, non-string, empty or duplicate keys are
  refused, as are documents nested deeper than 128 levels, over 4 000 000
  nodes, over 1 024 documents, or files over 8 MiB. Template syntax (`{{`)
  makes the file unreadable, except where it is documentation (below).
  Documents of other kinds are counted and otherwise ignored.
- **Template syntax, precisely.** A file is a rendered manifest, not a
  template, so `{{` makes it unreadable, with one exception that is decided by
  the file's structure and not by a search for the characters: a CRD's OpenAPI
  schema documents its fields in `description` strings, and a description may
  quote template syntax (Cluster API's ClusterClass documents its patch
  templates that way). Nothing the extractor reads depends on description
  text. A file with `{{` is read as a rendered manifest only when all of these
  hold; otherwise it is template syntax and the pair is withheld as before:
  the file decodes in the strict subset; the file with every `{{` replaced by
  `{T` decodes to a tree of the same shape; the two trees differ only in
  strings, and each string that differs is the value of a `description` key of
  the schema of a CRD document (`spec.versions[i].schema.openAPIV3Schema`
  reached only through schema keywords: `properties` and `patternProperties`
  with a field name, `items`, `additionalProperties`, `not`, and `allOf`,
  `anyOf` and `oneOf` with an index) and is exactly the other tree's string
  with its `{{` replaced; no key and no other string holds `{{`; and the `{{`
  of those strings are all the `{{` of the file's bytes (one in a comment, a
  directive line, a name, a flag, an annotation, a default, an enumeration, a
  validation rule, a flow collection or another kind of document is one
  more). Text that only decodes to `{{` (an escape, a line continuation) holds
  none in its bytes and is not template syntax.
- **Markers outside the schema.** A second exception, closed and without
  configuration: a file with `{{` or `}}` is read when it is exactly one
  CustomResourceDefinition, every marker lies in a full-line comment outside
  the lines of `spec` or inside a quoted `metadata.labels` or
  `metadata.annotations` value, `apiVersion`, `kind`, `metadata.name` and the
  whole `spec` hold none, and the markers are all accounted in the bytes. A
  comment that holds `-}}`, `~}}` or `{{~` is refused (a trim marker would
  swallow the next line in a chart render); `{{-` is not. Any other file keeps
  the refusal above. The reading is recorded as `templateRead` on the file's
  record. Trust assumption: the extractor attests the shipped file text of the
  CRD files, not a Helm chart render of them.
- **A header template with an included spec.** Some Helm charts keep a
  definition's header in `<chart>/templates/<file>.yaml` and its body (the
  `spec`) in a plain file of the chart. The template is not YAML, so it is
  unreadable, with one exception: it is read when it has exactly this shape,
  line by line (not decoded as YAML):

  ```
  apiVersion: apiextensions.k8s.io/v1
  kind: CustomResourceDefinition
  metadata:
    annotations:
      example.org/key: {{ include "chart.helper" . }}
    labels:
      {{- include "chart.labels" . | nindent 4 }}
    name: widgets.example.org
  spec:
    {{ tpl (.Files.Get "hack/widgets_spec.yaml") . | nindent 2 }}
  ```

  The metadata block holds a literal `name` (`<plural>.<group>`) and, under
  `annotations` and `labels`, literal entries, entries whose whole value is
  one `include "<name>" .` action, and lines that are one
  `include "<name>" . | nindent 4` action. The template ends with `spec:` and
  the one `tpl` line (`{{-` and `-}}` trimming and spaces as Helm accepts
  them). Nothing else is read: no `if`, `range`, `with`, `define`, `template`,
  second `include` or `tpl`, no `{{` in any other place, no tab, no blank
  line, and at most 16 KiB and 128 lines. The file named by `.Files.Get` is
  relative to the chart directory (the nearest directory above the template
  that holds `Chart.yaml`, with the template below its `templates/`): no
  leading `/`, no `..`, no wildcard, brace or backslash, already in its
  cleaned form; every step of the path must be a directory and the file a
  regular file of the same commit (a symbolic link or submodule refuses it).
  It must be the bare spec: one document, no `apiVersion`, `kind` or
  `metadata`, within the 8 MiB bound, and with `{{` only as the whole value
  of `name` or `namespace` of `spec.conversion.webhook.clientConfig.service`,
  alone or in matching quotes; that value is a release or chart name, a
  quoted field, or, in quotes, a reference to a chart value
  (`'{{ .Values.service }}'`). The template's header and the spec are joined
  into one definition and read by the reader of every other manifest, so the
  versions, `served` and `storage` mean what they mean in a plain file, and
  the name must be `<names.plural>.<group>` of the spec. The definition's path
  and its lines are those of the included file, the file the versions are
  written in. The inventory lists both files (path and sha256). A template
  that is refused, for any of these reasons, or that another listed path
  also defines, or whose included file another template includes or the
  target lists, is unreadable as before. In the full-tree scan the included
  file is read with its template and is not a file of its own; a template of
  this shape outside the listed paths that joins to a copy of the listed
  definitions is a `templated-copy`. The tpl reading assumes that the
  helpers named by `include` render single-line text; their output is not
  read.
- **Each `apiextensions.k8s.io/v1` CustomResourceDefinition**: its name,
  group, kind, plural and scope, and for every entry of `spec.versions` the
  name, `served` and `storage` flags and the lines of the entry and of its two
  flags.
- **A listed `apiextensions.k8s.io/v1beta1` CustomResourceDefinition, in one of
  two forms.** A complete definition states `spec.versions` as a non-empty
  list, every entry has boolean `served` and `storage` keys written in the file,
  and `spec.version`, when given, is the name of the first entry. The
  `spec.version`-only form (2.22.0) states its one version as `spec.version`
  and no `spec.versions` key. Either is read like a v1 definition (same
  bounds, same checks) and its record carries `sourceApiVersion:
  apiextensions.k8s.io/v1beta1`; a v1 record has no such member. The form is
  read by the three listings that read listed paths: the release's own listed
  paths, the install channels and a remote repository source. The five scan
  readers keep refusing it, as before. What the form implies is one version,
  served and stored: that is what the API server makes of it, since
  `SetDefaults_CustomResourceDefinitionSpec` (file
  `pkg/apis/apiextensions/v1beta1/defaults.go` of kubernetes/apiextensions-apiserver,
  tag `kubernetes-1.21.0`; cited, not vendored) copies `spec.version` into
  `spec.versions` as the one entry and defaults its `served` and `storage` to
  true. No line of the file states those flags, so the record cites the line
  of the `spec.version` key as the line of the version and of both flags, and
  the one version carries the marker `impliedFlags: true`; the member is
  absent from every other record, v1 and complete v1beta1 alike. A missing or
  non-boolean flag, a `spec.version` that is not the first entry and every
  other incomplete shape stay refused with the reason of the v1-only reader:
  among them a `spec.versions` key that holds no non-empty list, a
  `spec.version` that is absent, null, empty, a number, a boolean, a list or
  not a valid version name, a `versions` key at the document root, under
  `metadata` or under `spec.names`, and the form in a file read under the
  markers-outside-the-schema rule. Schema, conversion and
  `preserveUnknownFields` are not read or normalised. The
  `v1beta2` version of the API group and v1beta1 definitions anywhere else
  (the full-tree scan, fragments) keep their earlier handling.
- **A v1beta1 definition beside the v1 definition of the same name** (2.18.0).
  A listed `apiextensions.k8s.io/v1beta1` definition, complete or not, is left
  out when the same listing also holds a `v1` definition of the same name,
  group and kind, kept as this project's own. It is not read as a source and it
  does not stop the release; the v1 definition is the only source. The
  inventory records it under `legacy`: `path`, `document` and `name`;
  `complete`, false for a shape the narrow reader does not read (true for the
  `spec.version`-only form since 2.22.0, except in a file read under the
  markers-outside-the-schema rule); `served`, the members a complete document
  states as served, and for that form its one implied member; and `sourcePath`
  and `sourceDocument`, the v1 definition read instead. The file's record
  counts its documents under `legacy`, and `crds` counts the definitions read
  as sources. An install channel's inventory and the inventory of another
  repository carry the same member. Without a v1 definition of that name the
  rules above stand: a complete v1beta1 definition is a source in either form,
  and every incomplete shape refuses the file with the reason above, whatever
  their name, group or kind say. A v1beta1 definition whose group and kind the
  table gives to another project is left out as any foreign definition is when
  it is complete, and refuses its file when it is not; the `spec.version`-only
  form of another project's group and kind is not a source either: the listing
  treats it as an incomplete shape, so its file refuses over that document
  with the reason the reader gave it before 2.22.0. No v1 definition listed
  beside it is kept as this project's own: of that group and kind a v1
  definition is foreign too. Two v1beta1 definitions of one name with no v1
  definition of it, and a v1beta1 definition beside a v1 definition of the
  same name and another kind, stop the release as before.
- **Inert Helm helpers.** A `.tpl` under a chart's `templates/` may be
  recorded as `no-definition` under `static-helper-empty-v1`. The reader
  parses every helper definition and root, without rendering or evaluating
  conditions. Only ASCII whitespace, comments, literal `fail` actions and
  read-only `.Values` conditions whose branches satisfy the same rule are
  admitted. The complete pinned chart must contain no other template actions,
  duplicate definitions, subcharts, dependency declarations or ignore file.
  Regular paths and Git blob identities are checked; all source reads retain
  their pinned commit and content digests. Limits are 16 KiB per helper, 2,048
  AST nodes, depth 16, 200 chart entries and 512 KiB total chart bytes.
  Other output, calls, mutation, missing proof and literal `<no value>` remain
  unsupported. This profile does not resolve `.Files.Get` or `tpl`, establish
  file visibility, infer defaults or assert installation/rendering success.
  Literal CRD facts and citations still come from the existing manifest
  reader and full-tree comparison.
- **The whole repository tree (full-tree scan).** Every directory is listed
  (none is skipped), and every file outside the listed paths of these kinds is
  read: `*.yaml`, `*.yml`, `*.json` and files named `Kustomization`; template,
  jsonnet and cue sources (`*.tmpl`, `*.tpl`, `*.gotmpl`, `*.jsonnet`,
  `*.libsonnet`, `*.cue`, `*.j2`, `*.jinja`, `*.jinja2`); and Go sources whose
  path contains `crd` (in any case), except `_test.go` files. In a Go source,
  the gzip-compressed string literals (`[]byte("\x1f\x8b...")`, as generated
  sources such as Velero's `config/crd/v1/crds/crds.go` hold the definitions
  `velero install` applies) are decompressed, with bounds, and read like YAML
  files: the file is a `copy`, `extra` or `conflict` like any other, and a
  literal that cannot be read is `unread`. Definitions held as other encoded
  bytes (base64, byte-slice literals, other compressions) are not read
  (`notRead`). A packaged Helm
  chart (`*.tgz` in a directory named `charts`) is not read and is recorded as
  unsupported. YAML and JSON files that contain the word
  `CustomResourceDefinition` anywhere, Helm `Chart.yaml` files and
  kustomizations are decoded in the strict subset; a definition is found
  whatever its YAML form (block or flow style, the value of `kind` on the next
  line). A templated YAML file is read by the template rules below. Each
  file is placed in one of three **locations**: the open tree; a
  **default-excluded directory** (a path segment named `test`, `tests`,
  `testdata`, `_testdata`, `e2e`, `example`, `examples`, `vendor` or
  `third_party`), whose content a project does not normally install; or a
  **reviewed exclusion** of the table. Each file with CRD-like content, and each
  file that names another repository's definitions, is classified:

  A plain `apiextensions.k8s.io/v1` definition in a file of a default-excluded
  directory (not void, not a template, legacy, embedded or undecodable file) is
  left out of the comparison like one the table assigns to another project,
  and recorded under `reservedCopies` with its file digest, when its group is a
  documentation name (`example.com`, `example.org`, `example.net` or a
  subdomain, or a name whose last label is `example`, `test`, `invalid` or
  `localhost`) or lies in a Kubernetes-reserved namespace (`k8s.io`,
  `x-k8s.io`, `kubernetes.io`), the table does not give it to the target, and
  no definition of the release's own inventory has that group. Any other
  definition of the file is compared as before, and the open tree and the
  reviewed exclusions are unchanged. `example.io` and other registrable names
  are not reserved.

  | Class | Meaning |
  | --- | --- |
  | `copy` | every definition in it is in the inventory with the same versions and `served` flags |
  | `schema-patch` | a kustomization whose only mentions of the kind are patch targets, each patch (a file, or a string given inline under `patch`) a JSON 6902 list whose every operation path lies under `/spec/versions/N/schema/`, `/spec/conversion`, at `/spec/preserveUnknownFields` or under metadata labels and annotations, or a `crd-patch` fragment (below) of listed definitions; an inline patch that is a mapping or a strategic merge string keeps the file a `reference` |
  | `crd-patch` | a kubebuilder strategic merge patch fragment (`webhook_in_*.yaml`, `cainjection_in_*.yaml`) below a declared definition kustomization directory: every document is an `apiextensions.k8s.io/v1` or `v1beta1` `CustomResourceDefinition` of a listed definition with nothing but `metadata.name`, metadata labels and annotations, `spec.conversion` (strategy, webhook client configuration, review versions) and `spec.preserveUnknownFields`, each of its known shape; a template, any other key (`spec.versions`, `spec.version`, `spec.group`, a `$patch` or `$retainKeys` directive, ...) or a definition the listed paths do not hold leaves the file `unread` |
  | `kustomize-config` | a kustomize transformer configuration (`kustomizeconfig.yaml`) below a declared definition kustomization directory that holds only `nameReference`, `namespace`, `varReference`, `commonLabels` and `commonAnnotations`, in which every field spec of the kind names the `apiextensions.k8s.io` group, and it and every field spec without a kind a path under `spec/conversion` or metadata labels and annotations; otherwise the file stays a `reference`. Every configuration a kustomization below such a directory names (`configurations`), and every `kustomizeconfig.yaml` there, is read even when it never contains the kind name (a field spec without a kind applies to every kind); one that cannot be read or has an unchecked field spec is a `reference` |
  | `legacy-copy` | every definition in it is strictly read, at least one is an `apiextensions.k8s.io/v1beta1` definition (versions from `spec.versions` with `served` and `storage`, the first equal to `spec.version` when both are given, or from `spec.version` alone, served and stored; exactly one storage version), and every one is in the inventory with the same group and kind. Where every one also has the versions and `served` flags of the listed file, the reason is `v1beta1-same-serving`. A v1beta1 definition with other versions or flags is not a competing definition when the inventory holds its name as a listed **v1** definition of the same group and kind: the file is still `legacy-copy`, with the reason `v1beta1-superseded` and a detail that names each such definition with what it states in the file and what the listed file states. It is a `conflict` when the inventory holds the name only as a v1beta1 source or with another group or kind; one not in the inventory is `extra`, an incomplete one `unread` |
  | `templated-copy` | a templated file in the open tree, a default-excluded directory or a reviewed exclusion that does not declare copies, whose rendered versions its literal lines determine (see below) and which, read that way, is a copy; recorded with its definitions and the members they serve |
  | `pre-patch-copy` | a file under a reviewed exclusion with `prePatch` whose rendering the scan accepted (see below): with the kustomization's patches applied, its definitions are listed ones with the same versions and `served` flags; recorded with its definitions, the members they serve and, in the detail, the operations applied to each |
  | `pre-patch` | the kustomization named by such an exclusion, when its rendering is accepted |
  | `conflict` | it defines a CRD of the inventory with other versions or `served` flags |
  | `extra` | it defines a CRD that is not in the inventory |
  | `unattributed` | it defines a CRD that is not in the inventory and was read from a plain decoded YAML or JSON file (not a template, a spec include, a chart or kustomization file, a gzip literal in Go source, or a file holding a definition in a string or nested beside the ones read; an `apiextensions.k8s.io/v1beta1` definition only with a `spec.versions` list whose every entry states `served` and `storage`: the `spec.version`-only form, which the reader takes as served and stored, stays `extra`) that lies in the open tree or under a default-excluded directory that is not void; the inventory is complete and defines a group, the reviewed table lists a group for the target; and every definition left in the file has a group in lower case with two or more labels, no empty label and no trailing dot, related to none of the groups the release defines and none the table lists for the target for any kind (equal last two labels, or a dotted suffix of the other, in any letter case), a group no row of the table lists under the target or under two projects, a kind no definition of the release has, and the name `<plural>.<group>` of its own spec. A file with a definition of a group the table gives to another project, or of a reserved namespace left out beside the others, is `extra`; so are two such files of one release that define one name with other versions or `served` flags. Any other `extra` file stays `extra`, and its detail names the term that refused it. NOT COVERED: recorded and carried like an `extra` file, but covered by no rule, and the class says nothing of whose definition it is or whether the project installs it |
  | `reference` | it holds the kind as a value (a nested object, a field, a manifest embedded in a string) but defines none at the top level, and is not a schema-only kustomization; a file that only mentions the word in a comment or a description is not a finding |
  | `unread` | it is not strictly decodable or over the bounds and holds the kind as the value of a `kind` key (on the same line or the next); a templated file that holds the kind and whose rendered versions cannot be determined, or whose top-level `apiVersion` or `kind` is an expression; a templated file outside a declared copy that is read but is not a copy (the comparison is in the detail); or a submodule |
  | `unsupported` | a template, jsonnet or cue source that holds the word, or a packaged Helm chart |
  | `go-defined` | Go code that builds a definition as a composite literal (`CustomResourceDefinition{ObjectMeta: ...}`, or of its spec, names or versions); its served versions are not read |
  | `external` | a Helm `Chart.yaml` with a dependency whose `repository` is another repository (`https://`, `oci://`, an alias such as `@repo`; not a local `file://` path or none), or a kustomization with a remote resource, component or base (a URL, `github.com/...`, `git@...`, `?ref=`) |
  | `excluded` | a file under a reviewed exclusion that does not declare copies, whose content is recorded (path, sha256, the definitions it holds) |
  | `excluded-unread` | the same, when its content could not be read |
  | `no-definition` | a YAML or JSON file under a reviewed exclusion with `"defines": "none"` that, at this release, is within the size bound, holds no template syntax, is strictly decodable, has no document that is an `apiextensions.k8s.io` object, of the kind, a kustomization (kind `Kustomization` or `Component`, or a mapping with a resource, base, component, patch, configuration or replacement field) or names `dependencies`, no mapping at any depth that holds the kind as the value of any key and has a `spec`, and no string that names the kind as a key's value in any form; recorded with its sha256 (see below) |
  | `exclusion-void` | a reviewed exclusion that an install surface refers to at this release (see below); it blocks attestation |

  The effect depends on the class and the location:

  - `copy`, `templated-copy`, `schema-patch`, `crd-patch`, `kustomize-config`,
    `legacy-copy`, `pre-patch-copy` and `pre-patch`: none, anywhere. A
    `legacy-copy` with the reason `v1beta1-superseded` decides nothing either:
    the pair is derived and its rules are those of the listed v1 definitions,
    and the pair is not attested (below). The file is compared between
    releases like any file outside the listed paths that is not a copy, so a
    later release that no longer holds it, or that holds it with other served
    versions, is a loss.
  - `conflict` in the open tree: the pair is withheld when the release is a
    pair's first release; otherwise the pair's rules hold for the anchor pair
    only.
  - `unread`, `unsupported` or `go-defined` in the open tree, and `conflict`,
    `unread`, `unsupported` or `go-defined` among declared copies (with
    `copies` or `prePatch`): at the later
    line's first release the pair's rules are withheld (a version they forbid may still be served
    there); at another release of the later line the rules hold for the anchor
    pair only.
  - every other class in the open tree or among declared copies, and every
    class but those six under a default-excluded directory:
    the pair is not attestable.
  - `unattributed`: recorded and carried; the pair stays attestable. The
    file is never a copy. A later release where no file outside the listed
    paths carries one of its definitions, or where a file that still does
    serves a version of it that no rule of the pair removes, refuses the
    pair, and a version that files of the class served in the earlier line
    and no file of the later line serves is an unlisted removal, which
    keeps the pair from being attested. A carrier under a default-excluded
    directory, a reviewed exclusion or a cleared tree never stands in for a
    carrier in the open tree: the open-tree carriers of a later release
    must together serve every member the open-tree carriers served at the
    releases read before, unless a rule of the pair removes it. Under a
    reviewed exclusion that holds, the file is `excluded` as any other; a
    file of a tree the proof clears is recorded as `excluded` at the derived
    location, exactly as while the class was `extra`. A table row added
    later turns the class back: a row for the target makes the file `extra`
    again, a row for another project leaves its definitions out as foreign
    (the paragraph on the class below).
  - `no-definition`: recorded; the pair stays attestable, and the file does
    not keep a definition from being established as gone.
  - any class under a reviewed exclusion with `"defines": "none"` (location
    `defines none: <entry>`), and `unread` there for a file that would
    otherwise not block or not be a finding: the pair is not attestable; the
    pair is never withheld and its rules are never narrowed because of it,
    but an opaque file there keeps a definition from being established as
    gone (as under a void entry).
  - `excluded` and `excluded-unread`: recorded; the pair stays attestable. An
    `excluded-unread` file keeps a definition from being established as gone,
    unless it also lies in a default-excluded directory (a test-fixture entry
    such as `test/e2e/manifests/`).
  - A templated YAML file that holds the word is read, in every location,
    only when its literal lines fix the versions it renders. It is checked
    line by line before it is decoded. Every action must be well formed: an
    action whose text holds `{{` or `}}` (such as `{{ if eq .x "}}" }}`, or
    literal text after an action that a later `}}` seems to close) makes the
    file `unread`. A line that holds nothing but one action is dropped, and
    is accepted only as a template comment in the form the template lexer
    reads (`{{/* ... */}}`, with `{{- ` or ` -}}` trim markers; `{{ /* ... */ }}`
    is not a comment), as an `if` around the whole file (on the first line
    that is not blank or a comment, its `end` on the last line that is not
    blank), or as an `if`, `with` or `end` line, or an `include` or `toYaml`
    line whose pipeline ends in `indent` or `nindent` by at least one column,
    inside a top-level `metadata` block (from a `metadata:` line at column 0
    to the next line at column 0 that is not blank or a comment), where
    every `if` and `with` must also end. An expression inside a line is
    accepted only in a top-level `metadata` block or in the `conversion`
    block of `spec`, and becomes a placeholder; a key whose whole value is
    an expression followed by more indented lines keeps those lines, in
    `metadata` only. The output of such an expression must be bounded: a
    release or chart name (`.Release.Name`, `.Release.Namespace`,
    `.Release.Service`, `.Release.Revision`, `.Chart.Name`, `.Chart.Version`,
    not inside a `with`, where the dot is another value), a field reference
    piped to `quote` (one line, its line breaks escaped), or a pipeline that
    ends in `indent` or `nindent` by at least one column, so no line of the
    output that a newline starts reaches column 0 and no `---` separator can
    appear. The text an `include` or a value renders is not read: `indent`
    pads only after a newline, so a carriage return or a Unicode line
    separator in that text is not bounded. A chart whose named templates or
    default values hold such a line break is outside what the scan
    establishes. An inline `include`,
    `tpl`, `toYaml`, `.Files.Get` or `.Values` reference without them may
    render any text, including a further definition, and is not read
    (kueue's chart, which names its webhook service with an inline
    `include`, is `unread`). Anything else also makes the file `unread`: an
    `else`, `range`, `define`, `template` or `block`, a variable assignment,
    a directive or expression anywhere else (a condition around a version
    entry, a templated `served` flag or `spec.versions`), a directive that
    trims the line break after it other than on the last line or on the
    first line that is not blank when the next line that is not blank starts
    at column 0 (as in `{{- if .Values.crds.enabled -}}` before a `---`
    line, where nothing is joined), an expression that trims a line break, an
    `indent` or `toYaml` expression in `spec.conversion`, or an expression
    left open across lines. Once decoded, a placeholder in a document's
    `apiVersion` or `kind`, in a definition's `metadata.name`, in its `spec`
    when that is not a mapping, or anywhere in its `spec` but
    `spec.conversion` also makes it `unread`, and what remains must be
    `apiextensions.k8s.io/v1` definitions. Outside a reviewed exclusion that
    declares copies, a file read this way that is a copy is `templated-copy`;
    one that is not is `unread`, never a `conflict` or `extra`, since nobody
    has claimed it is a copy.
  - A reviewed exclusion with `copies` (chart templates of the listed
    definitions) is checked: each file is read by the template rules above
    and must define only listed CRDs with the same versions and `served`
    flags. A copy is listed under `copies`, a file that serves other versions
    is a `conflict`, one that defines another CRD is `extra`, and one that
    cannot be read is `unread`.
  - A reviewed exclusion with `prePatch` (a directory prefix, such as Elastic
    Cloud on Kubernetes' `config/crds/v1/resources/`, which
    `kubectl kustomize config/crds/v1/patches` renders into the listed
    `config/crds/v1/all-crds.yaml`) states that its files are the listed
    definitions before the patches of the named kustomization apply. Its
    files keep their classes, as among declared copies, unless the scan
    accepts the rendering at the release, which it does only in this exact
    shape:
    - the named kustomization, strictly decoded, has exactly the keys
      `resources` and `patches` (no inline patch, `patchesStrategicMerge`,
      `replacements`, `components`, `commonLabels`, `namePrefix`, ...); its
      one resource is a local path to the entry's directory; each patch
      entry has exactly a `target` (group `apiextensions.k8s.io`, version
      `v1`, kind `CustomResourceDefinition` and a definition name whose only
      regular expression characters are its dots and which, anchored as
      kustomize anchors it, matches no other definition of the resources)
      and a `path` to a file inside the kustomization's directory;
    - the `kustomization.yaml` of the entry's directory, strictly decoded,
      has exactly the key `resources`, each a file of that directory; they
      are every file under the entry that holds the kind, and each holds
      `apiextensions.k8s.io/v1` definitions only, strictly read;
    - every operation of every patch file is one a `schema-patch` may hold,
      or an `add` at `/spec/versions/-` of a version the definition does
      not list yet, with a valid name, `served: false` and `storage: false`
      as booleans and nothing but a `schema` besides; any other operation,
      a templated patch, or a target that no resource defines refuses the
      rendering;
    - with the patches applied in order, the definitions are those of the
      inventory: the same names, and the same group, kind, versions and
      `served` flags for each.

    When the rendering is accepted the resource files are `pre-patch-copy`
    and the kustomization is `pre-patch`. Otherwise nothing changes: a
    resource that lacks the added version stays a `conflict`, and a
    kustomization that is a `reference` says in its detail why the rendering
    was refused. The loader refuses `prePatch` together with `copies`, on a
    file or pattern entry, when it is not the clean path of a kustomization,
    lies under the entry or a listed path, or the target has install
    channels or a `remote` source.
  - A reviewed exclusion with `"defines": "none"` (such as a discovery list
    or an ignore list that names the kind and that a Go program embeds)
    states that its files define no CRD. The scan checks that claim for each
    file at every release: a YAML or JSON file for which every condition of
    `no-definition` holds is of that class, whatever else it holds (a
    mapping that names the kind without a `spec` is not a `reference`
    there). Any other file there is classified as in the open tree and keeps
    its class, located `defines none: <entry>`; a file that would then not
    block attestation (a copy, a `schema-patch`, ...) or not be a finding at
    all is `unread` with the failed condition in its detail. The loader
    accepts only the value `none`, and refuses it together with `copies` or
    `prePatch`, on a directory prefix, on a file or pattern whose last
    element does not end in `.json`, `.yaml` or `.yml`, and on a name (or a
    pattern that matches a name, in lower or upper case) `kustomization.yaml`,
    `kustomization.yml`, `Kustomization`, `Chart.yaml`, `requirements.yaml` or
    `values.yaml`, or when an earlier entry covers it or an earlier entry in the
    same directory is a glob pattern (it could place part of its files). Such an entry is not
    a declared copy: it may not lie under an install directory, and it is
    guarded (below), except against `//go:embed`. A definition encoded in a
    string (base64, compressed) that a program decodes is not read: that
    part of the claim rests on the reviewer's evidence.
  - A reviewed exclusion with `"foreign": {"groups": [...], "sha256": [...]}`
    (an entry for exactly one file) states that the file is a vendored
    third-party bundle that defines only the listed other API groups, and pins
    its bytes: at every release the entry must hold at, the file needs one of
    the listed digests (`sha256:<hex>`, one per distinct content; any changed
    byte is another digest). The scan checks, at every release and on the
    pinned bytes only: the digest is one of the pin; the file is a regular file
    of at most 1 MiB without template syntax, strictly decodable (the decoder
    of `"defines": "none"`: no duplicate key, anchor, alias, merge key or
    second value in a document); the release defines at least one API group,
    none of them is a declared group, and none appears anywhere in the file in
    any letter case; every document is a mapping with a `kind`; a
    `CustomResourceDefinition` is `apiextensions.k8s.io/v1` of a declared group
    and named `<plural>.<group>`; any other document is no other
    `apiextensions.k8s.io` object, no `Kustomization` or `Component`, no
    kustomization or chart by its fields, and holds no mapping of the kind with
    a `spec` and no manifest of the kind in a string. A file that fails a check
    makes the entry void at that release (the finding names the check), whether
    or not anything refers to it; so does a pinned path that is absent or is
    not a regular file at that release. When the checks hold, one kind of reference
    stops being a void: a kustomization that names exactly the pinned file as
    an item of `resources` and is itself a plain list (one document, exactly
    `apiVersion` `kustomize.config.k8s.io/v1beta1`, `kind: Kustomization` and
    `resources` of local strings, nothing else: no patch, replacement,
    generator, transformer, component, name, namespace or label change), and
    only when every kustomization that reaches it is a plain list too. Every
    other referrer that names the file (a chart, a Makefile or document or
    script that names the file path, container build, nix file, `//go:embed`,
    any other kustomization) still voids the entry. Limit: a Makefile or
    script that applies the file's directory (`-k <dir>`) reaches the file
    only through the plain kustomization and is not a void; the guard matches
    the file path only and tracks kustomizations and charts, not such
    directory references. The
    loader refuses the member together with `copies`, `prePatch` or `defines`,
    on a directory or a pattern (no `*?[` or backslash anywhere in the path),
    on an extension other than lower-case `.yaml`, `.yml` or `.json`, on a
    kustomization, `Chart.yaml`, `requirements.yaml` or `values.yaml` name,
    without groups or digests, with more than 16 of either, with groups or
    digests that are not well formed (a group is a lower-case name with a dot;
    a digest is `sha256:` and 64 lower-case hex digits; a git blob id is not
    accepted), unsorted or repeated, with an unknown member, and under the same
    placement conditions as `"defines": "none"`. The entry may not lie under an
    install directory. A change of the member is a changed exclusion for the
    target guard. A sync controller that applies the directory with patches of
    its own (the patches live in a custom resource of that controller, not in a
    kustomization) is outside what the scan reads: that part of the claim rests
    on the reviewer's evidence.
  - A reviewed exclusion with `"pinned": {"sha256": [...]}` (an entry for
    exactly one file with the lower-case extension `.cue`) states that the file
    is a read-only source the reviewer read (a template that names the kind and
    that nothing applies), and pins its bytes. At every release the entry must
    hold at: the path is a regular file of at most 1 MiB, its digest is one of
    the pin, it holds no template syntax and no text of the `apiextensions.k8s.io`
    group in any letter case (a heuristic belt: the digest is the control). The
    file then has the class `excluded` with the reason `pinned-source`: it is
    neither opaque nor blocking, so a definition that the later release no
    longer lists is not held by it. A file that fails a check, a pinned path that
    is absent or is not a regular file (a symbolic link too) makes the entry void
    at that release: the file is opaque again and a pair whose later release has
    it is withheld, as with any unreadable source. The pin relaxes the
    install-surface guard for `//go:embed` only (embedding a file that applies
    nothing installs nothing, a pattern that reaches a sibling relaxes nothing
    for the sibling); a kustomization, chart, Makefile, document, script,
    container build or nix file that names the file still voids the entry. The
    loader refuses the member together with `copies`, `prePatch`, `defines` or
    `foreign`, on a directory or a pattern, on any extension but `.cue`, without
    digests or with more than 16, with digests that are not well formed,
    unsorted or repeated, and on an unknown member. A change of the member is a
    changed exclusion for the target guard. The proof is the bytes the reviewer
    read; nothing parses the template.
  - A target may carry `"generation"` declarations (at most four): the clean
    path of a kustomization file below the repository root (not in a default
    excluded directory and not under an exclusion), the `output` it builds
    (equal to or below a listed path), the repository of the target, a reason
    of 12 to 300 characters and evidence of 40 to 800 characters that names the
    kustomization directory and the output (the build recipe, its
    post-processing and the tags read). At a release where that kustomization
    is present, strictly decoded and has no remote resource, no open
    replacement and no `configurations` list that cannot be followed, its
    directory is a declared definition kustomization directory although none of
    its resources is a file of the tree (the build output is not committed). A
    strategic merge patch list is not itself checked (it never is); every file
    below the directory is still accepted only by its bytes (the fragment
    allow-list) and only for a definition of the listed paths. The declaration
    decides no version. A kustomization that is missing or fails a condition
    leaves its fragments unread. A patch of the kind in the kustomization is a
    reference, which blocks attestation. The program cannot prove that the
    generated output equals the committed files: that part of the claim rests on
    the reviewer's evidence. An added or changed declaration is listed by the
    target guard.
  - A target may carry one `"literalKustomization"` declaration with `path`,
    `makefile` and `default` paths. The currently supported declaration is
    limited to one reviewed Redis Operator source shape. It accepts a file only
    when the release tag, commit, file bytes, Makefile bytes, default
    kustomization bytes and the sole local Kustomize referrer all match the
    reviewed pins. The original bytes must strictly decode, and exactly one
    `{{ .ProjectName }}` action must be accounted for by a YAML comment node.
    The extractor neither evaluates nor rewrites the action. A changed pin,
    path, marker, referrer or source shape remains unread. No target declares
    this mechanism in this change; any later declaration and resulting derived
    data require their own review and validation.

  **Reviewed exclusions carry evidence and are guarded.** Every entry of the
  table names its repository, the path (a directory prefix ending in `/`, one
  file or a pattern whose wildcards are in the last path element only), the
  reason the files are not installed and the evidence a reviewer read, and the
  claim must hold at every release of the window. An
  entry that is not a declared copy (`copies` or `prePatch`) may not lie under a chart, deploy,
  deployment, install or installation directory, below a `config/crd` or
  `config/crds` directory, or below a top-level `manifests` directory (the
  loader refuses it), and never covers a listed path. At each release the
  **install-surface guard** checks the part of the claim a program can: an
  entry with files at the release is void for that release when
  - the entry lies under a Helm chart (a directory with a `Chart.yaml`);
  - a kustomization (resources, bases, components, patches, generators, any
    path-like word, followed from every kustomization outside the excluded
    paths through the kustomizations they name) or a Helm `Chart.yaml` or
    `requirements.yaml` (local `file://` dependencies) refers to a path under
    it;
  - a Makefile command line of a target that is not a test target
    (`test`, `e2e`, `lint`, `check`, `verify`, `conformance`, `integration`,
    `bench`, `smoke`, `fuzz`, `coverage`, `unit`, unless the name also says
    `install`, `deploy`, `setup`, `apply`, `bootstrap`, `provision`, `release`
    or `up`: `verify-install` installs) runs `kubectl`, `kustomize`, `helm` or
    a similar tool on a path under it, directly or through a variable;
  - a document (`*.md`, `*.mdx`, `*.rst`, `*.adoc`, `*.txt`) or a shell script
    (`*.sh`, `*.bash`), outside `vendor`, `third_party` and `node_modules`, has
    a command line that runs such a tool on a path under it;
  - a container build (`Dockerfile*`, `Containerfile*`, `*.dockerfile`,
    `Earthfile`) copies a path under it (`COPY` and `ADD` sources, Earthfile
    `SAVE ARTIFACT` sources), read from the repository root and from the
    build file's directory; a copy of the whole context (`COPY . ...`) or of
    a source directory above it (build stages copy `cmd/`, `internal/` to
    compile) is not followed;
  - a nix file names a path under it;
  - it lies under a ko `kodata` directory (packed into the image), or a
    symbolic link lies inside a `kodata` directory;
  - a Go package in a directory above it, or inside it, embeds a file under
    it (`//go:embed`); not for an entry with `"defines": "none"`, whose files
    are checked to define nothing at every release (a program that embeds
    such a file installs no definition from it).

  A void entry (also one with `"defines": "none"`) is treated like a
  default-excluded directory at that release,
  with the location `void: <entry>`: its files are classified (Go sources
  under it are read too), block attestation and never withhold a pair or
  narrow its rules, but an opaque file there still keeps a definition from
  being established as gone. A finding of class `exclusion-void` names the
  referrer, so the release, and every pair that reads it, is not attestable.
  Not followed, and listed in every scan's `notRead`: symbolic links, CI
  configuration, other scripts and build systems (Bazel, Tilt, ko
  configuration), a container build that copies its whole context and selects
  files while it runs, and Go code that opens a path at run time. Go sources
  under a reviewed exclusion are not read for definitions, only for
  `//go:embed` directives. Declared copies (`copies` or `prePatch`) are not
  guarded: they are install surfaces by nature and are checked file by file
  instead.

  A file with the same git blob id (and kind) as one already read is not read
  again; what the scan concludes from the bytes never depends on the path they
  were read at, so the result is the same at any read concurrency.

## What it claims

A version is **no longer served** in the later line when some release of the
earlier line lists it with `served: true` and no release of the later line
serves it (it is absent, or listed with `served: false`). For each CRD with
such versions the extractor emits one rule:

- id `<project>.crd-version-removal.<crd name>.<from>-to-<to>` (the anchors),
  where the CRD name has each `-` written as `--` and each `.` as `-`, and the
  versions have dots as hyphens; two rules of one pair that would still share
  an id withhold the pair;
- operator `forbid_set_member` over the proposed-side set fact
  `component.<project>.custom_resource_versions_set` (for Argo CD
  `component.argo_cd....`), whose members are `group/version/Kind`; the rule
  forbids the versions no longer served;
- subject: the project's catalog component and the anchor transition, and —
  when the rule holds for both whole lines (below) — a **range** over them:
  - consecutive minor lines `M.m-1 -> M.m`: from `[M.(m-1).0, M.m.0)`, to
    `[M.m.0, M.(m+1).0)`, bounds `PREVIOUS_MINOR_LINE`, `REMOVED_IN_RELEASE`
    (twice) and `TARGET_SERIES`, so the engine knows the release boundary;
  - a new major or skipped minor numbers: each whole line, bounds
    `UPGRADE_FROM_SERIES` (twice) and `TARGET_SERIES` (twice);
- next action: migrate manifests and clients to the highest version the later
  anchor serves, or identify a supported migration when it serves none. For
  controller-managed objects, establish and follow a supported controller
  migration path; the CRD does not establish which objects are managed or
  whether such a path exists. When a removed version was a storage version
  at any release read, complete and verify storage migration before removing
  old versions from `status.storedVersions`. The highest served replacement
  need not be the storage version. A missing migration path remains unresolved;
- sources (each with the whole-file sha256 of the bytes read):
  `crd-versions-<release>`, the lines of the removed version entries at the
  earlier anchor (or, for a version only a later earlier-line release served,
  at the highest such release); and either `crd-<to>`, the whole CRD file at
  the later anchor when a version is absent from it, or
  `served-false-<version>-<to>`, the `served: false` line of each version the
  later anchor still lists. Every range bound cites one of them.

A rule holds for **both whole lines** only when every release of both lines
was read completely, no release holds a conflicting copy, every CRD keeps its
group and kind, no version that some earlier-line release serves is served by
some later-line releases and not by others, no release of the later line drops
a definition its first release holds, and no release of the later line holds an
unread, unsupported or Go-defined CRD source (or a declared copy serving other versions). Otherwise the pair's rules are
derived from the two anchors only, carry no range, and match only the anchor
transition. (Cilium 1.20.2 serves CiliumNodeConfig `v2alpha1` again after 1.20.0
and 1.20.1 dropped it, so that rule holds for 1.19.0 -> 1.20.0 only. That rule
is now withdrawn: the upstream upgrade notes say to update to the latest patch
release of the current version before an upgrade.)

A CRD that the earlier line defines and the later anchor defines nowhere — not
under the listed paths, and with a complete scan in which no file defines it
and every CRD-like file outside the default-excluded directories (and outside the reviewed exclusions that do not lie in one) was read — is recorded under `definitionsRemoved` and is
**not** a rule: whether the old definition is kept (`kubectl apply`, Helm
`crds/`) or deleted with every object of it (Helm templates, Argo CD or Flux
pruning) depends on the install method and is not established. Otherwise the
definition may have moved, and the pair is withheld. A CRD that the later
anchor defines and a later release of its line defines nowhere is recorded the
same way (with the releases that lack it); the pair's rules then hold for the
anchor pair only.

Each rule's test vectors (blocked, pass-complete, unknown-incomplete) are
evaluated through the engine before anything is written.

### Rules for removed definitions (off by default)

Implemented and tested, but no target turns it on, so no run emits these rules
and nothing above changes.

With the switch on, a definition that every release of the earlier line may
serve and that no release of the later line ships can give one
`forbid_set_member` rule: id
`<project>.crd-definition-removal.<crd name>.<from>-to-<to>`, reason code
`CRD_DEFINITION_NOT_SHIPPED`, members every `group/version/Kind` any earlier
release served. The claim is only that the release ships no definition of the
kind in the repository read. It says nothing about stored objects, conversion
or the controller. The removal still counts against
`completeness.attestable`: no line is attested over it, so a user without such
objects gets no family verdict.

No rule, with the reason recorded under `definitionRules`, unless all of these
hold:

- every release of the later line is read completely, has a clean scan and
  establishes that the definition is gone;
- at each of them the listed paths still hold another definition of the same
  API group, attributed to the project, that the earlier line also held, and
  none of the same kind;
- no file the scan read at those releases serves one of the members;
- no source file of those releases names the kind or the plural as a whole
  word, and no gzip string literal in Go source holds the definition or cannot
  be read (Go, Python, Java, Kotlin, Scala, Rust, TypeScript, JavaScript,
  Ruby, C# and shell files; `_test.go` files and `test`, `tests`, `testdata`,
  `_testdata`, `e2e`, `example` and `examples` directories are left out);
- the group and kind are attributed uniquely to the project and do not change
  within the earlier line;
- the target has no `remote`, no channels, no calendar or published lines and
  no accepted second sets;
- the rule stays within 64 members, 8 sources and the id and next-action
  length bounds.

These checks narrow the risk of blocking objects that stay valid; they do not
remove it. Not seen: a single kind moved to a repository or chart the trees do
not reference while its group stays; code that creates the definition from a
name joined from parts, from an encoded form other than gzip string literals,
in another language, or from a module outside the repository.

A pair with such a definition is also withheld when the later line's first
release holds an unread or conflicting CRD source.

## Proof recorded in the manifest

For every pair, `manifest.json` records under `pairs[].proof`:

- `target` and `factId`;
- `from` and `to`, the complete inventory of each anchor: `tag`, `commit`,
  `complete`, `problem` (when incomplete), `paths` (each listed path: `file`,
  `directory` or `missing`, files read and directory entries ignored), `files`
  (path, `sha256:` digest of the whole file, size, lines, documents, CRDs,
  other documents, and `legacy`, the number of its documents left out beside
  the v1 definition of the same name), `crds` (each with `name`, `group`,
  `kind`, `plural`,
  `scope`, `path`, `document`, `startLine`, `versionsLine`, `storageVersion` and
  `versions`, each with `name`, `served`, `storage`, `startLine`, `endLine`,
  `servedLine`, `storageLine`, and `impliedFlags` on the one version of the
  `spec.version`-only form), `legacy` (each v1beta1 definition left out
  beside the v1 definition of the same name, as described above), and `scan` (`complete`, `problem`, `files` read
  and how many of them lie under a default-excluded directory
  (`defaultFiles`) or a reviewed exclusion (`excludedFiles`), the default
  segments and reviewed entries that hold a file (`exclusions`), the kinds of
  files the scan does not read (`notRead`), the `copies`, and every other
  finding with `path`, `sha256`, `class`, `location`, `crds`, the members its
  definitions serve (`served`) and `detail`);
- `lines`: for each of `from` and `to`, the `line` and each release (`tag`,
  `commit`, `complete`, `problem`, `crds`, the served members `added` and
  `dropped` relative to the line's first release, `scanClean` and
  `scanFindings`); `lineWide`, and `notLineWide`, why the rules hold for the
  anchor pair only;
- `removals`: each version no longer served (`crd`, `member`, `version`,
  `reason` `absent` or `unserved`, `fromTag`, `fromPath`, `fromStartLine`,
  `fromEndLine`, `toPath`, `toServedLine`, 0 when absent, and `wasStorage`);
- `storageChanges`: each CRD whose storage version differs between the anchors
  (`crd`, `from`, `to`);
- `definitionsRemoved`: each CRD a release of the later line defines nowhere
  (`crd`, the `members` served before, `fromTag` and `fromPath` of the latest
  release before that defines it, and `absentAt`, the later-line releases
  without it); for a CRD the later line's first release no longer defines,
  `successor` names the one definition of that release with the same kind and
  plural under another API group (a renamed group), when there is exactly
  one and no release of the earlier line defines it. It is recorded only: the
  completeness reason adds that a definition of the kind exists under the new
  name and that whether objects are converted is not established; it is never
  a rule (the old group's members get none) and the pair stays not
  attestable;
- `storageHistory`: for each CRD, every storage version it has at the releases
  read;
- `unlistedRemovals`: each version that a definition outside the listed paths
  (an `extra` file, such as Rook's `deploy/examples/csi-operator.yaml`) serves in
  the earlier line and that no file of the later line serves (`member`,
  `fromTag`, `path`); recorded, never a rule;
- `completeness`: `declared` (every listed path read completely at every
  release of both lines), `scan` (the full-tree scan clean at every release),
  `lineWide`, `hop` (`previous-minor` for `M.(m-1) -> M.m`, `major` or
  `skipped-minor`), `attestable` (declared, scan and line-wide, a
  `previous-minor` hop, no removed definition and none of the losses below) and
  the `reasons` when not.

Each release is read on its own, so some losses show only across releases. The
releases are taken in order, every release of the earlier line and then every
release of the later one, and a pair is not attestable when:

- a CustomResourceDefinition name that the listed paths defined at an earlier
  release is no longer defined under them at a release of the later line,
  whatever versions it served (a definition with the same group, kind and
  versions under another name does not stand in for it). No rule covers such a
  name;
- a definition that files outside the listed paths carried at an earlier
  release is carried by none of them at a release of the later line, or a
  served version of it that no file serves there and no rule of the pair
  removes. The comparison is by definition, not by path, so a renamed or
  moved file does not count, and the reason names the definition and the
  first file in sorted order that carried it at the first release that did;
- a served version that the listed paths, or an install channel, served at an
  earlier release is not served there at a release of the later line, and no
  rule of the pair removes it (a version added and dropped again within the
  later line has no rule). A version the listed paths drop while an install
  channel serves it at that release is retained, not lost;
- a listed file, or a file outside the listed paths that is not under a
  reviewed exclusion or a cleared tree, holds at any release a definition that
  is not compared: in a string or in a nested mapping, whether or not the file
  also defines one at the top level. A string counts when it names the kind as
  the value of a key ending in `kind`, on a line of its own or in flow style or
  one-line JSON, also behind quotes, escapes, a tag, an anchor, a block scalar
  marker or a comment, so prose of that shape counts too. For a file read with
  its template directives removed, the places that name the kind that way are
  counted instead, and more of them than definitions counts; bytes that cannot
  be decoded and name it that way count;
- content under a reviewed exclusion that the scan
  recognises but does not read as definitions (an unreadable file, a `List`, a refused template, a packaged
  chart, a submodule, a reference, a pinned source, or a file that holds a
  definition that is not compared, as above) is missing at a release of the later line, or does not have
  there the same bytes at the same path as at every earlier release that had
  it, except when both releases prove the file is a strictly decoded
  single-document kustomization or `Chart.yaml` under a reviewed exclusion
  (class `excluded`, reason `external-source`, no template syntax, no
  CustomResourceDefinition content in any letter case, no local resource, no
  dependency that is not a remote chart, and no patch that targets or contains
  the definition kind) that names the exact same external references; every such
  accepted change is recorded under `completeness.excludedChanges` with its
  path, both tags and both SHA-256 digests.

A file under a tree that the proof cleared at a release is left out of the two
comparisons above at that release: the definitions it carried are not compared
and its bytes are not compared, whatever it holds. Nothing installs the tree,
so a definition that only a test or example tree held was never an install
surface, and its later absence, like a later change of any file of the tree,
says nothing about the upgrade. Each release decides by its own verdict: a
tree that is `unknown`, or that nothing nominated, is compared as before, and
the listed paths are compared as before in every case. An external source (a
Helm chart dependency or a remote kustomize resource) named by a file inside
a proven tree is a class the proof accepts, so it no longer keeps the tree
blocking: the finding is rewritten to `excluded` at the derived location like
the tree's other files and, like them, its bytes are not compared between
releases. A file with other bytes under a reviewed exclusion is compared as
before: it is a loss of excluded content unless the accepted change of
version 2.19.0 applies.

A copy is left out of the definition comparison at every release, wherever it
lies: at that release the listed paths serve the same versions and `served`
flags, so a copy is never the only place of a served version, and what it
holds at a later release, or its absence there, is no loss. A file that serves
other versions than the listed definition is a `conflict`, not a copy, and is
compared.

A definition of class `unattributed` (the class table above) is recorded,
not attributed by the table or by the groups, and covered by no rule: it is
NOT COVERED. The attestation says of it only that no served version of it
left the files the scan read across the releases read. It says nothing about
its schema, its owner, or whether it is installed. A proof that holds one
lists the finding, with its class, at every release of the line that read
it, so the record carries it per release. The oracle recomputes from those
recorded findings that an attestable pair holds no such finding of a group
equal or related to a group listed at any release read, loses no served
member of one across the releases read, and forbids none of its members by a
rule of the pair. The completeness account counts them as well: a release
that read one has, among its reasons, the number of the definitions of the
class it holds, once per release read. The result line of `extract run`
reports the attestations of the run and, among them, the attested pairs that
hold such a finding, in the open tree and under a default-excluded
directory; it is a count of attestations, and no rule and no vector comes
from such a finding. A table row added later can only turn the class back: a
row that lists the group under the target makes the file `extra` again, which
keeps the pair from being attested; a row that lists the group, for the
kind of the definition, under another project makes the definition foreign,
so the file is left out and not carried, and the comparison across releases
no longer sees it. A row that lists the group under another project only for
kinds that do not include the definition's kind does not do that: the file
stays `unattributed` and is carried, and no loss is attested.

These refusals only withhold an attestation; they change no rule. At most 16
are named for each of these accounts, then a count of the rest.

Limits. A definition carried only in one of these places can be lost without
being noticed, wherever the file lies:

- the kinds of files the scan does not read (`notRead`), among them Go sources
  outside a path that contains `crd` (so manifests in their string literals),
  Go sources under a default-excluded directory or a reviewed exclusion, files
  with an unknown or no extension, symbolic links and archives other than a
  packaged chart. Template, jsonnet and cue sources that name the kind are
  read as findings, not compared definition by definition; a Go source that is
  read is searched only for definitions it builds and for gzip-compressed
  string literals;
- base64 or any other encoding inside a string, including a Secret's `data` or
  a ConfigMap's `binaryData`;
- bytes that never spell the kind name literally (escaped characters, a name
  joined from parts), and a kind value given only through a YAML alias inside a
  string or in bytes that cannot be decoded;
- install channels the target does not list.

The comparison is of bytes and paths in the repository. It does not establish
that a file, or a chart or kustomization that names it, installs anything, so
an unchanged file does not show that users still get the definition.

`completeness.attestable` is the account a line attestation of the later line
rests on (see below). It means
complete for the repository's own files at every release of both lines, as the
scan reads them: CRDs that come from other repositories (Helm chart
dependencies, remote kustomize resources) make the pair not attestable when the
scan sees them, and CRDs from release assets, from sources the scan does not
read (`notRead`) or installed by code at run time are not established. An
`unattributed` definition is recorded and does not keep the account from
holding; of it the account says only what the paragraph on the class above
states. A pair that holds an unlisted removal, of an `extra` or an
`unattributed` definition, never has `completeness.attestable`.

## Line attestations

From version 2.1.0 the extractor attests lines for the fact family
`crd.custom_resource_versions` (see [../line-attestations.md](../line-attestations.md)).
For a derived pair it writes one attestation of the later line exactly when:

- `completeness.attestable` holds (every release of both lines read
  completely, a clean full-tree scan at each, rules over both whole lines, no
  removed definition, no loss between releases that the proof section
  above lists, and no superseded v1beta1 definition at any release read: no
  `legacy` note in the inventory of the listed paths, of an install channel or
  of another repository, and no `legacy-copy` finding with the reason
  `v1beta1-superseded`);
- the later line is the next minor line of the same major (a new major or a
  skipped minor number is not attested: the family's hop shape is one minor
  line);
- the target has `"attest": true` in its target file, which a test pins to the
  projects of the custom-resource table, of either catalog (the projects whose
  set fact is registered and whose line reviews the family admits): today Argo
  CD, Istio and Strimzi.

The attestation lists exactly the pair's rules (empty for a quiet line),
names in `releases` every final release of both lines with the commit its tag
pointed at, and cites one CustomResourceDefinition manifest at each first
release. It has the rules' provenance and lease. Otherwise the manifest records
`"attestation": {"status": "not-attested", "reason": ...}` for the pair.
`run` writes the attestations to `attestations.json`, which `verify` covers;
the knowledge gate admits one only by re-deriving it byte for byte.

These field names are stable within major version 2.

## What it never claims

- A removal when either anchor cannot be read completely (any listed path
  missing that is not optional, a listed directory without a matching file, a
  templated or not strictly decodable file, a `List` document, a CRD of an API
  version other than `apiextensions.k8s.io/v1` or incomplete — no versions,
  flags that are not booleans, not exactly one storage version, a name that is
  not `<plural>.<group>` — two documents defining the same CRD or kind, more
  than 512 CRDs or 64 versions of one CRD), when a CRD changes group or kind,
  when an anchor holds a conflicting copy, or when a definition disappears
  without a clean scan. The pair is then withheld: no rule, and the manifest
  says why. One case is none of these: a listed `apiextensions.k8s.io/v1beta1`
  definition beside the v1 definition of the same name is left out and
  recorded (above).
- Anything about a v1beta1 definition that was left out. A rule speaks for the
  listed v1 definition. Kubernetes stopped serving `apiextensions.k8s.io/v1beta1`
  in 1.22, so from 1.22 on such a document is rejected by the API server, or
  skipped by a chart, and the v1 definition is the only one a release can
  install. Before 1.22 both are served. A cluster there that was
  installed from the v1beta1 document serves what that document states: it may
  still serve a version a rule forbids (the rule then reports a removal that is
  not real there), and a version that only the v1beta1 document of the later
  release served has no rule. That is why such a pair is never attested.
- Anything about a cluster where a v1beta1 definition is the source, in either
  form. The claim is about the release's files. A cluster on 1.22 or later
  rejects the document, and a client-side validation or a failed apply leaves
  the earlier definition in place, serving what it served; no rule or
  attestation speaks for that cluster, neither for the definition it keeps
  nor for the versions it serves there.
- Anything about storage versions (recorded only, and named in the next
  action), stored objects, conversion webhooks, schema or field changes inside
  a version, kustomize patches other than schema-only JSON 6902 patches, CRDs
  that are only shipped templated (Helm charts) or only as release assets, or
  CRDs other than those under the listed paths.
- Anything about the definitions of another repository: a Helm chart
  dependency or remote kustomize resource is found, never read.
- Anything about an `unattributed` definition beyond this: that no served
  version of it left the files the scan read across the releases read. No
  rule covers it, and whether the project installs it, whose it is and what
  its schema says are not established.
- That a repository holds no other definition where the scan does not look:
  files of other kinds, Go sources whose path does not contain `crd` (or that
  build a definition in another way than a composite literal, or hold it as
  encoded bytes other than gzip string literals), symbolic links, or CRDs that
  a program generates or installs at run time.
- Anything about a removed definition (recorded only).
- That an upgrade is safe: a PASS from these rules only says that a complete
  declared set of custom-resource versions holds none of the versions no
  longer served.

`component.<project>.custom_resource_versions_set` is registered for the
projects of the custom-resource table, and `check cncf --custom-resources` and
`scan` declare it from rendered manifests (see
[../custom-resources.md](../custom-resources.md)). No rule is shipped yet. They
are the first set rules of the CNCF pack, so the first change that publishes
any of them raises the pack's schema level as well; the knowledge gate never
admits a schema change on its own, so that change is reviewed.

## Running and verifying

```
prufyx-maintainer extract run    --extractor crd.version-removal.strimzi --mirror-state DIR --out OUT [--derived-at 2026-10-04T00:00:00Z] [--concurrency N]
prufyx-maintainer extract verify --extractor crd.version-removal.strimzi --mirror-state DIR --out OUT
prufyx-maintainer extract oracle --extractor crd.version-removal.strimzi --out OUT --expected FILE
```

`run` writes `candidates.json`, `vectors.json`, `manifest.json` and `reads/`,
as for every extractor; `--concurrency` only bounds parallel reads during the
scan. The mirror must hold every file the scan reads at every release of the
lines; a run that misses one names it under `--wants-out` and exits 3.
`verify` re-derives from the pinned bytes with the recorded `derivedAt` and
fails unless every output file is byte-identical. The code digest is sha256
over the sorted lines `<dir>/<file> NUL <sha256> LF` of the non-test Go files
of `internal/extract` and `internal/extract/crdversions` and of the id's own
target file `target-<project>.json`, and the reviewed ownership listings of its
own API groups, including listings by projects sharing those groups. It covers
no other target file; the manifest lists the digest inputs. No derivation of
one id reads another target: the other files are
read only to check, when the program starts, that no two targets name the same
project, fact, repository or component.

`oracle` compares a run with an expected-results file:

```json
{
  "removals": [{"from": "0.51.0", "to": "1.0.0", "member": "kafka.strimzi.io/v1beta2/Kafka", "reason": "absent"}],
  "rules": [{"name": "a reviewed rule", "from": "0.51.0", "to": "1.0.0", "members": ["kafka.strimzi.io/v1beta2/Kafka"]}],
  "storageChanges": [{"from": "0.51.0", "to": "1.0.0", "crd": "kafkas.kafka.strimzi.io", "fromStorage": "v1beta2", "toStorage": "v1"}],
  "pairs": [{"from": "1.0.0", "to": "1.1.0", "status": "derived", "removals": 0, "lineWide": true, "attestable": true}]
}
```

Every listed removal must be derived with the same reason and forbidden by a
rule; every rule's members must be forbidden on its transition; every listed
storage change must be recorded; every listed pair must have the given status
and, when given, number of removals, `lineWide` and `attestable`. When removals
(or storage changes) are listed, any other one the run derives is reported as
`EXTRA`. The exit code is 1 when there is any disagreement.

## Per-id code digests

The target table was one file, `targets.json`, covered by the code digest that
every id shared, so any change to one target moved every id's digest. It is
now one file per target, covered by its own id's digest only. The code of the
extractor and its version are unchanged, as are rules, vectors,
candidates and attestations, except that every id's code digest differs once
from the digest it carried before.

Records already published keep the digest they were derived with and are not
touched by this change. The knowledge gate re-derives a mechanical rule or a
line attestation that a change adds or modifies, and refuses it unless it
names the extractor id, version and code digest of the build that runs the
gate. So the first rule or attestation of a project changed after this
version must come from a full run of that project's id with this build (which
then carries the id's own digest), not from an edit of a record that carries
the old shared digest. From then on, a change to one target only requires
re-deriving the records of that target's id.

## Changes from version 2.22.0

Version 2.23.0 records a definition outside the listed paths that the
inventory does not hold with the class `unattributed`, instead of `extra`,
when it is read from a plain decoded file in the open tree or under a
default-excluded directory that is not void and is related to nothing the
target lists (the class table above). A v1beta1 definition takes the class
only when the file states every version with its `served` flag and its
storage version; the `spec.version`-only form stays `extra`. Such a file no
longer keeps a line attestation away. It is carried and compared exactly as an `extra` file, and
never a copy: a definition that vanishes, or a served version that a file
drops in place, still refuses the pair; a dropped version is still recorded
as an unlisted removal, and a pair that holds one is never attested (now an
explicit term of `completeness.attestable`). The comparison by location is
new: a carrier under a default-excluded directory, a reviewed exclusion or a
cleared tree never stands in for a carrier in the open tree of such a
definition. The oracle recomputes from the proof's own findings that an
attested pair holds no such finding of a listed or related group, loses no
served member of one and forbids none of its members. The class is decided
after the tree proof, so a tree the proof clears records such a file as
`excluded` with the bytes it always had. First-time onboarding keeps the
class out of a proof: there a project whose newest pair holds such a file is
admitted only once a reviewed exclusion covers it. The result line of
`extract run` reports, for an extractor that attests lines, the attestations
of the run and, among them, the attested pairs that hold such a finding, in
the open tree and under a default-excluded directory.

Version 2.23.0 also reads a file of the full-tree scan that was unread only
because of `{{` inside YAML comments, as the same file without those comments.
Every `{{` must lie in a comment; without those comments no `{{` is left and
the file decodes to the same documents; each action of such a comment is
nothing but a plain field reference, such as `{{ .ProjectName }}`, that ends on
its line (no trim marker, pipe, string, template comment, variable, function or
control word); and the file is under no `templates` directory, where a renderer
evaluates comments. Such a file keeps
no pinned source references, is never no-definition by declaration and never
takes the class `unattributed` or a reserved namespace. Listed files are read
as before.

A withheld pair writes one side of its proof only: the later tag's inventory
with its scan findings when that tag was read, and no earlier one. Status,
reason and pair commits are unchanged.

The measured landing of this version is stated in the pull request that
carries it.

## Changes from version 2.21.0

Version 2.22.0 reads a listed `apiextensions.k8s.io/v1beta1`
CustomResourceDefinition that states its one version as `spec.version` and no
`spec.versions` key (above): the three listings read it as one served and
stored version, the API server's default, cited at the line of its
`spec.version` key and marked `impliedFlags`. The five scan readers, the form
of another project's group and kind and every incomplete shape keep their
outcomes. A target that holds no v1beta1 document without a `spec.versions`
key has the same output, except the extractor version and the code digest. The
withheld reason of a listed v1beta1 document without a `spec.versions` key now
names its cause, where version 2.21.0 wrote "it has no spec.versions list"; on
kuberhealthy 0 such records were measured, and the other targets are not
measured. On the real kuberhealthy tags the three pairs 2.3.0 -> 2.4.0, 2.4.0
-> 2.5.0 and 2.5.0 -> 2.6.0 are derived from the spec.version-only form, and
only 2.4.0 -> 2.5.0 attests: the other two stay not attested for files outside
the listed paths (two deploy/ manifests the strict reader cannot decode at
v2.3.0 and v2.3.1; deploy/kuberhealthy-prometheus-operator.yaml, a carried copy
of the form at v2.5.0 and a complete v1 copy at v2.6.0), which the existing
rule for unlisted losses names.

Implemented: the reading, with its tests (the shape refusals, the line
citation, the marker invariants of the oracle, the refusal of the foreign
form) and the fixtures of the kuberhealthy tags under `testdata/`. Reference
only: the measurement above, a read-only run on 2026-12-19 of this version
against the tool of 2.21.0 over a tree of the public tags, where the tool of
2.21.0 withheld the three pairs. It publishes no rule and no attestation, and
it says nothing about a cluster (see What it never claims).

## Changes from version 2.19.0

Version 2.21.0 keeps three kinds of file out of the comparisons between
releases that refused a line attestation before, each with a proof from the
pinned bytes of the tag:

- a file of a tree that the tree proof cleared: its definitions are not
  carried into the comparison of the files outside the listed paths, and its
  bytes are not compared between releases (above). An external source (a Helm
  chart dependency or a remote kustomize resource) named by a file inside a
  proven tree is a class the proof accepts, so it no longer keeps the tree
  blocking;
- a copy of the listed definitions: a file whose every definition is in the
  inventory with the same versions and served flags is left out of the
  definition comparison wherever it lies (above). Its deletion, rename or
  move is no loss. A file that is such a copy at an earlier release and at
  the same path at a later release carries the definition with fewer served
  versions than before is compared by path and refused when no rule of the
  pair removes the version, as in 2.19.0;
- the comparison itself: a definition that files outside the listed paths
  carried at an earlier release is lost at a release of the later line only
  when no file carries it there, and a served version only when no file
  serves it and no rule of the pair removes it. A file that moves or is
  renamed is no loss; the reason names the definition and the first file in
  sorted order that carried it at the first release that did. A path that
  still carries a definition at the later release is also compared by path:
  when it serves less of it than it did and no rule of the pair removes the
  version, the pair is refused even if another file serves the version, and
  also when the file ends up as a copy of the listed definition.

Everything else is compared as in 2.19.0: a tree the proof cannot clear, a
file that serves a version the listed definition does not serve, a changed
file under a reviewed exclusion, and a served version that a file drops in
place.

Measured read-only on 2026-12-16, the tool of this version against the tool
of 2.19.0 on the same mirrors: the lines 1.26 to 1.31 of CloudNativePG and
the line 1.19 of Velero are attested that 2.19.0 refused, and no attested
line was lost.

## Changes from version 2.18.0

Version 2.19.0 accepts a changed sealed excluded file (class `excluded`,
reason `external-source`) when both releases prove that the decoded
single-document kustomization or `Chart.yaml` holds no CustomResourceDefinition
content in any letter case, no template syntax and no local manifest reference,
no dependency that is not a remote chart, no patch that targets or contains the
definition kind, and
names the exact same external references. The attestation of the line goes on,
and every accepted change is recorded in `completeness.excludedChanges` (its
path, both tags, both SHA-256 digests, the class and the reason); the member is
omitted when there is none. Every other sealed excluded file still refuses the
attestation with the same reason text: an unreadable file, a template, a
`List`, a reference without top-level definitions, a nested or embedded
definition, a file that is missing at a release of the later line, and a file
whose external references changed.

## Changes from version 2.17.0

Version 2.18.0 leaves an `apiextensions.k8s.io/v1beta1` definition out, as a
recorded note, when the same listing holds a `v1` definition of the same name,
group and kind (above): in the listed paths, where it used to refuse the file
or to stop the release as a name read twice, and in the full-tree scan, where
the file used to be a `conflict` and is now a `legacy-copy` with the reason
`v1beta1-superseded`. It adds the `legacy` member of an inventory and of a file
record, and withholds the attestation of a pair with such a note. The output
of every derived pair is unchanged for every target and file without such a
definition, including every agreeing v1beta1 copy, except the extractor
version and the code digest. A release that is withheld keeps its stop: the
first one in path order, with its text, unless the rule applies to it. Its
list of files read can be longer. The listing now decides a release only
after reading its listed files, where it used to stop reading at the first
file it could not read or decode. It still stops there when no v1beta1
definition was read before that file; once one was read, it reads on to the
end, because a later file may hold the v1 definition. The oracle reports a
derived pair that is marked attestable although a definition was left out.

## Changes from version 2.16.0

Version 2.17.0 withholds a line attestation for the losses between releases
listed under the proof (definition names gone from the listed paths, served
versions lost by them or by an install channel without a rule, definitions and
served versions lost by files outside them, definitions held in a form that is
not compared, and excluded content that is not read). A reviewed exclusion that
declares its files define nothing also refuses a string that names the kind as
a value in any form. Rules, vectors
and candidates are unchanged. An attestation published by an earlier version
is not withdrawn by this change: whether its line still holds is established
only by running the project's id again with this build.

## Changes from version 2.9.0

Version 2.10.0 reads a complete `apiextensions.k8s.io/v1beta1` definition in a
listed file as a source (above), with the `sourceApiVersion` member on its
record. Output is unchanged for every target and file none of this applies to,
except the extractor version and the code digest.

## Changes from version 2.8.0

Version 2.9.0 adds the `defines` member of a reviewed exclusion (the one
value `"none"`) and the class `no-definition` (above). It loosens the scan
for an entry that uses it: the install-surface guard no longer voids it for a
`//go:embed` directive, and a file that names the kind without defining a CRD
no longer blocks attestation there, while every condition is checked at every
release. No target uses it in this version: output is unchanged for every
target and file, except the extractor version and the code digest.

## Changes from version 2.6.0

Version 2.7.0 reads a header template with an included spec file (above).
Output is unchanged for every target and file none of this applies to, except
the extractor version and the code digest.

## Changes from version 2.5.0

Version 2.6.0 adds the `releaseScheme` member of a target, with the one value
`calver-edge` (above), and the calendar previous line of a line attestation
(see [../line-attestations.md](../line-attestations.md)). No target uses it
yet. Output is unchanged for every target and file none of these applies to,
except the extractor version and the code digest.

## Changes from version 2.4.0

Version 2.5.0 adds the `prePatch` member of a reviewed exclusion and the
classes `pre-patch-copy` and `pre-patch` (above), and reviews Elastic Cloud on
Kubernetes' `config/crds/v1/resources/` with it: its resource files, which lack
the unserved `v1alpha1` the patches add, were conflicts in the open tree and
withheld its pairs. A kustomization patch given inline as a string is read like
a patch file, so a kustomization whose inline patches only touch metadata
labels (Percona's PostgreSQL operator) is `schema-patch` instead of a
`reference`; that project's 2.9 to 3.0 pair stays withheld, since another
patch of those kustomizations writes a scratch path (`/work`) the scan does not
accept. A removed definition records its `successor` under a renamed API group.
The tag prefix `knative-v` is accepted. Output is unchanged for every target
and file none of these applies to, except the extractor version and the code
digest.

## Changes from version 2.3.0

Version 2.4.0 reads templated YAML files in every location, not only under a
reviewed exclusion that declares copies, by the stricter template rules
above: a template whose literal lines fix its rendered versions and that is a
copy of the listed definitions is `templated-copy` and does not block; one
that is not a copy is `unread`. Templated declared copies are read by the
same rules, so a form the earlier reader accepted (a condition that never
ends, a directive under `spec`, an expression outside `metadata` and
`spec.conversion`, an inline `include` or `.Values` reference whose output
is not bounded) is now `unread`. A templated file whose top-level
`apiVersion` or `kind` is an expression is `unread` instead of not being a
finding. Go code that builds a definition is `go-defined` instead of
`unsupported`, with the same effects. Rules, vectors and candidates of a scan
where none of these applies are unchanged except for the extractor version
and code digest.

## Changes from version 2.2.0

Version 2.3.0 reads a `{{` in a CRD schema description as documentation
(above), adds the `remote` member (a per-line source switch to another
repository) and the `declaredChannel` and `channels` members (install
channels) of `targets.json`, and starts Kong Ingress Controller's
`config/crd/ingress-controller` source at 3.4 and Gateway API's experimental
channel. Output is unchanged for every target without those members and every
file without `{{`, except the extractor version and the code digest.

## Changes from version 2.1.0

Version 2.2.0 reads the kubebuilder scaffolding next to a project's generated
definitions and its legacy copies: the classes `crd-patch`,
`kustomize-config` and `legacy-copy` above, and kustomization patches that are
`crd-patch` fragments or JSON 6902 operations on the conversion settings. A
**declared definition kustomization directory** is a directory other than the
repository root holding a kustomization whose local `resources` or `bases`
name a file of the listed paths at that release, or a directory that holds
one (`config/crd` for `config/crd/bases/...`); fragments and transformer
configurations anywhere else stay `unread` or `reference`. Before 2.2.0 these
files were `unread` (fragments, v1beta1 copies) or `reference`
(configurations) and kept every pair of the project from being attestable.
Rules and vectors are unchanged; the scan records of the inventory and the
completeness of a pair change where such files exist.

## Pinned KubeVirt constructor sources

The `kubevirt-v1` constructor profile reads the CRD identity and version
declarations in KubeVirt's Go source, including version names imported from
the staged API module. It does not execute upstream code. The operator CRD
manifest must agree with its constructor; the embedded template definitions
remain declared YAML inputs.

The profile requires reviewed `sourceGrants`. Each grant binds exact source
tree object IDs and SHA-256 digests of constructor, helper, caller, module,
workspace and vendor-routing inputs, including the entire `cmd` tree that
contains executable entrypoints and initialization code. File absence is explicit. Unknown source
shapes, changed routing, unresolved expressions, conflicting identities and
incomplete release inventories withhold the release. These grants are
extractor inputs covered by its code digest; they are not compatibility facts.

Foreign fixtures may use content-pinned identity checks for unambiguous API
groups. Every scalar and duplicate branch is inspected; target-group text,
aliases, embedded definitions and ambiguous identities are refused. Duplicate
nonidentity schema fields in a foreign fixture do not authorize that syntax
for the project's own CRDs. An absent foreign fixture needs an explicit grant
bound to its complete source tree and still fails when an install surface
references its missing path. Ordinary pinned foreign files retain their
existing missing-file checks.

For the pinned KubeVirtCI Multus bundle, the profile also checks the exact
image tag and two logging-argument patches against the literal
`apps/v1/DaemonSet` target `kube-multus-ds`. The complete caller chain must
resolve inside the granted source tree. CRD selectors, identity or version
patches, additional transforms and unresolved ancestors remain unproved.

The profile provides source evidence for the existing custom-resource version
family. Enabling a target does not publish rules or line attestations: those
still need a separate derived, verified knowledge change.
The profile capability and a project's reviewed target are delivered
separately; source support alone adds no decided pairs.

## Changes without a version bump

Targets of the community catalog can now attest (`attest` in `targets.json`),
on the same terms as the CNCF catalog. The extractor `Version` constant is
unchanged.

## Changes from version 2.0.0

Version 2.1.0 adds the line attestations above and the `attest` member of
`targets.json`. Rules, vectors and candidates are unchanged except for the
extractor version and code digest.

## Changes from version 1

Version 1.0.0 read only the two `X.Y.0` tags of a pair, had no range and no
full-tree scan, kept its three targets in Go, withheld every pair in which a
CRD left the listed paths, and refused Argo CD's definitions (nested deeper
than 32 levels). Version 2.0.0 reads every release of both lines, adds the
range, the scan, optional and recursive paths, two tag prefixes, the data-file
target table and nine projects; its rules have new evidence (version and code
digest) and ranges, so rules of version 1 do not re-derive.
