# A project's own file: `.prufyx-project.yaml`

A maintainer can keep a small file in the root of the project's repository that
says where to look: which tags belong to which product, and where the
definitions, the chart and the changelog are.

**Status.** Today one command checks the file: `prufyx project-file check`.
Nothing in Prufyx reads the file into an answer yet, and a project that adds it
gets no different result. The file is optional.

It is a signpost, never evidence. Nothing in it is shown to a user as a fact,
and it states no version, no supported platform and no compatibility.

It is not `prufyx.yaml`. That is the [scan configuration](scan-config.md) of a
user (`kind: ScanConfig`); this is the maintainer's file
(`kind: ProjectSources`). `prufyx scan` lists a `ProjectSources` document of
this version as omitted (`CONFIG_DOCUMENT`) and does not evaluate it; other
documents of the same file are read as usual.

## Example

```yaml
apiVersion: prufyx.io/v1alpha1
kind: ProjectSources
repository: example/operator        # this repository, as OWNER/NAME
products:
  - name: operator
    tagPrefix: v                    # v1.2.3
    definitions:
      - path: config/crd/bases      # the copy users install
    chart:
      repository: example/charts    # optional: another repository
      path: charts/operator
      tagPrefix: operator-
    changelog: CHANGELOG.md
otherTags: [nightly-, docs-]        # tags that are not releases
```

Three complete examples with invented names are in
[`cli/examples/project-file/`](../examples/project-file/).

## Keys

The schema is closed: an unknown key anywhere refuses the whole file.

| Key | Required | Meaning and allowed values |
| --- | --- | --- |
| `apiVersion` | yes | Exactly `prufyx.io/v1alpha1`. A new key needs a new version. |
| `kind` | yes | Exactly `ProjectSources`. |
| `repository` | yes | The repository the file is in, as `OWNER/NAME` on GitHub, never an address. |
| `products` | yes | 1 to 10 products. Names and tag prefixes are unique. |
| `products[].name` | yes | 1 to 64 small letters, digits, `.`, `_`, `-`. |
| `products[].tagPrefix` | yes | The literal start of a release tag before `X.Y.Z`; `""` for plain `1.2.3` tags. It does not end in a digit or in a digit and a dot. |
| `products[].definitions[].path` | no | A folder or file with the definitions users install (YAML or JSON). |
| `products[].chart.path` | with `chart` | The folder that holds `Chart.yaml`. |
| `products[].chart.repository` | no | Another repository, when the chart is not in this one. |
| `products[].chart.tagPrefix` | no | The start of the chart's own tags. |
| `products[].changelog` | no | The changelog file. |
| `otherTags` | no | 1 to 20 starts of tags that are not releases. A tag that ends in `X.Y.Z` is never taken by it. |

Limits: 8 KB; one YAML document; printable ASCII (no tabs); no anchors, aliases,
tags, merge keys, directives or repeated keys. At most 10 paths per product
(definitions, chart and changelog together) and 3 other repositories. Paths are
literal and relative, made of letters, digits, `.`, `_`, `-` and `/`: no `..`,
no pattern, nothing inside `.git`.

## Check it before you commit it

```console
prufyx project-file check [DIR] [--tags FILE]
```

`DIR` is the folder of the repository (default: the current one). `--tags` takes
the output of `git tag`; with it every tag must belong to a product (or to its
chart, when the chart is in this repository) or be covered by `otherTags`.

```console
git tag > /tmp/tags.txt
prufyx project-file check . --tags /tmp/tags.txt
```

The command is offline and read only: it starts no program and sends nothing. It
follows no symbolic link below `DIR`, and it compares names exactly, letter case
included. It reads the folder as it is now, so a file that is not committed
counts here and will not count at a release. It runs on Linux and macOS.

It cannot know, and says so: whether `repository` really is this repository,
whether another repository confirms the relation, and whether GitHub shows a
release for a tag. It prints no verdict about an upgrade.

Exit status: `0` the file is accepted (form); `2` it is not accepted, or the
command line is wrong.

## Refusals

One problem refuses the whole file. The message gives the name, the line and the
field, and repeats no text of the file beyond a short field name.

| Name | Meaning |
| --- | --- |
| `FILE_VERSION_UNKNOWN` | `apiVersion` is one this reader does not know. |
| `FIELD_UNKNOWN` | A key that is not in the schema. |
| `FIELD_REPEATED` | A key appears twice. |
| `FIELD_MISSING` | A required key is absent. |
| `VALUE_NOT_ALLOWED` | A value, a character, a symbolic link or a limit of the schema. |
| `FILE_TOO_LARGE` | The file (or the tag list) is over its size limit. |
| `YAML_FEATURE_NOT_ALLOWED` | Not one plain YAML document. |
| `REPOSITORY_NOT_THIS_ONE` | `repository` names another one (needs the repository, so this command cannot give it). |
| `PATH_NOT_FOUND` | The file or a place it names is not there. |
| `TAG_NOT_PLACED` | A tag belongs to no product and is not covered by `otherTags`. |
