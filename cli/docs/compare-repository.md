# Comparing a repository before and after a change

`prufyx compare --before DIR --after DIR` takes the repository as it was before
a change and as it is after it, as two folders, and writes one report. The
folders need no git. The GitHub step and the GitLab component only make the two
folders and call this command.

`prufyx compare` has two forms, and they differ in what they run:

| Form | Runs | `--fail-on` |
|---|---|---|
| `--before DIR --after DIR` (this page) | `helm` and `kustomize` (or `kubectl kustomize`) from your `PATH` | defaults to `unknown` |
| `--old FILE --new FILE` ([render-compare.md](render-compare.md)) | no program | defaults to `unknown` |

The flags of the two forms cannot be mixed: a command that holds both is refused
and nothing runs.

The answer is BLOCKED or UNKNOWN. It never says that an upgrade is fine. Every
UNKNOWN line names one next step.

To put it into a repository, start with the page for
[GitHub Actions](put-in-your-repository-github.md) or
[GitLab CI](put-in-your-repository-gitlab.md).

This form is new and is not in a release: build prufyx from source to use it.
`prufyx help compare` shows both forms.

## On your machine

```sh
prufyx compare --before ./before --after ./after \
  --to kubernetes=1.34.0 \
  --repository-url https://git.example.com/team/gitops --branch main
```

| Flag | Meaning |
|---|---|
| `--to kubernetes=X.Y.Z` | the target Kubernetes version; may come from `--config`; see below when you give none |
| `--from kubernetes=X.Y.Z`, `--distribution` | what the cluster runs now |
| `--config FILE` | a `prufyx.yaml`, relative to the before folder |
| `--repository-url`, `--branch` | how an Argo CD source names this repository; without them a values file behind `$ref` is not read |
| `--cluster-matches-old` | the cluster holds what the before folder renders; without it a changed fixed field is not BLOCKED |
| `--redact` | names and paths are replaced |
| `--format text\|markdown\|json` | the report; `text` is the default |
| `--fail-on blocked\|unknown\|none` | which verdicts give a failing exit status, as for `scan`; `unknown` is the default |

The exit status is the verdict's: 10 for BLOCKED, 11 for UNKNOWN, also when
something was not compared; 2 for input that is not accepted and 3 for a
knowledge integrity failure. With `blocked` the UNKNOWN of a comparison ends
with 0, with `none` a BLOCKED does too, and a note on standard error says so:
that is not a pass. An API version the target does not serve is never lowered,
and neither are 2 and 3.

## No upgrade step, or not checked

When nothing is compared, one of two things is true.

**There was something to compare and it was not compared**, or that cannot be
told: a render failed, a chart was not rendered, a changed deployment file
cannot be read exactly, a version moved in a place the check does not read, a
change moves several versions or charts (one run compares one step), a folder
is empty or holds no deployment file, or both sides are one folder. The exit
status is 11 and only `--fail-on none` gives 0: unlike `scan`, `blocked` does
not, because no check ran.

**The change holds no upgrade step.** The exit status is 0 under every
`--fail-on`, and the report starts

```text
no upgrade step in this change; nothing was compared
These files changed without a version change and were not checked: FILE, ...
```

The second line is there when a YAML deployment file changed. The verdict in the
JSON report stays `UNKNOWN`. It is said only when every changed file is one of
the following.

- Documentation that nothing names. Outside a chart or kustomization folder
  that is Markdown, text, images, `LICENSE` and the like. Inside one it is
  Markdown, `README`, `CHANGELOG` and `LICENSE`, outside `templates/`. A file
  that a kustomize generator, a resource list, a values file or a template's
  `.Files` can name is not documentation; a `.Files` use without a fixed name
  can name any file of the chart.
- A source file that no deployment tool reads, such as application source, a
  `Dockerfile` or a script that installs nothing.
- A YAML file that was read and in which no value that differs can name a
  version.
- With `--to`: a YAML manifest outside a chart in which the `apiVersion` of an
  object changed and nothing else of it, or an object was added that holds no
  image, chart or version-like field. The target must serve every object of the
  file, so a custom resource does not count. Only the served API is checked, not
  the fields.
- The `version` of a chart's `Chart.yaml`, beside a change of that chart's
  `values.yaml`, when no template makes an image of it. `appVersion` does not
  count.

A file that is no YAML is never read. The first lines of the report say how
many such files changed and name them (`2 files not read: ...`), documentation
left aside. Some of them fail: a file in a chart or kustomization folder;
Terraform, OpenTofu, HCL, Jsonnet, CUE, KCL, Helm and helmfile templates and
chart archives; Pulumi and cdk8s programs; a JSON manifest or values file; a
script that runs `helm upgrade`, `install` or `template`, or `kubectl apply`
with a version; and a file that a deployment file names. The others do not fail
the check, and that says nothing about them: a new base image in a `Dockerfile`
is not checked.

A value can name a version when a word of its field name, or of a field above
it, is `version`, `tag`, `image`, `revision`, `chart`, `release` or `channel`
(as in `imageTag`, `image.tag` or `targetRevision`, but not `stage` or
`imagePullPolicy`), when its field is `ref`, `repository`, `url` or the like, or
when it reads like one (a dotted number, a digest, an address, a name with a
tag). Every other changed `apiVersion` or `kind`, a removed object, a template, a
text of several lines and an alias count as cannot be told.

**One step was compared and other files changed.** The step speaks only for the
file that holds its version line (and for `Chart.lock` when nothing but that
dependency moved in it). In a `Chart.yaml` that holds the step, a changed
`appVersion` is not compared. Every other changed file of which it cannot be said
that it holds no upgrade step is named under `These changed files were not
compared`, and the exit status is 11 under `blocked` and `unknown`.

With a target version, each changed manifest that was not compared is also held
against the API versions the target serves. One that it does not serve is named,
and no `--fail-on` value lowers that.

## Without a target version

With no target version anywhere the change is still compared, and the report
says once: `Kubernetes version not stated: checks that need it were not done`.
The checks of fields that may not change and of API versions are then `not done`,
nothing is BLOCKED, and `--from` and `--distribution` are not used. No version is
filled in; helm renders with its own default. A target that is written but cannot
be read (for example `kubernetes=1.34`) still gives no comparison.

## When a CI job fails

The GitHub step (`compare-fail-on`) and the GitLab component (`fail-on`) give
their value to the command as `--fail-on`. Their default is `blocked`; the
command's own default is `unknown`.

| `fail-on` | BLOCKED | UNKNOWN after a comparison | something was not compared |
|---|---|---|---|
| `blocked` (default) | fails | does not fail | fails |
| `unknown` | fails | fails | fails |
| `none` | does not fail | does not fail | does not fail |

The job always fails when the new side uses an API version the target does not
serve, when both sides are one commit, and on any error. A change with no
upgrade step passes under every value. When nothing was compared the report says so. A job
that does not fail is not a pass.

Without `--redact` the report prints image references and, under a changed field, the old and the new value where it is not withheld as [render-compare.md](render-compare.md) describes, so values from your configuration can appear in it; ConfigMap entries and Secret data are never printed.
Flag names and environment variable names can be printed.

## What it reads

One version step per change, in files of the before folder:

| Step | Read from |
|---|---|
| chart version of a Flux `HelmRelease` with a `HelmRepository` | the release, its values and the repository object |
| chart version of an Argo CD `Application` | the application and its values files |
| `ref.tag` of a Flux `OCIRepository`, on its own or inside the release | the source and the one release that uses it |
| version of a chart dependency | `Chart.yaml` and the chart's `values.yaml` |
| image tag in the values of a chart of your repository | that chart |
| image of a `Deployment` or `StatefulSet` that no tool renders | the manifest itself, without rendering |
| `images` `newTag` of a kustomization | that folder and what it names, built with kustomize |
| image of a manifest a kustomization builds | the same |

Not handled, and answered UNKNOWN: an `ApplicationSet` other than described
below, a version held in a Flux
`Kustomization`, a kustomization that names a remote address, a chart or a
plugin, a chart from a
private repository, a change that moves more than one version or
changes more than the version in files the render reads, and a renamed or binary
file.

A Flux source is looked up in all YAML files of the repository. A file that
cannot be read as plain YAML (a template, anchors, over 1 MiB) and does not give
the source's name is skipped, and the report says which. One that gives the name
answers UNKNOWN, as do two readable declarations that disagree.

## Values from a ConfigMap

`valuesFrom` of a `HelmRelease` is read for a `ConfigMap` only, and only from the
release's own folder: a file that a `configMapGenerator` of the kustomization
there names, or one `ConfigMap` manifest of that name. Beside a manifest, a
kustomization may only list files and set a namespace, and it has to list it.

## Anchors and Flux variables

YAML anchors and aliases are read, within bounds: an alias that reaches itself,
a merge key (`<<:`) and aliases that expand past the bounds give no comparison,
and so does a version that an alias uses a second time.

`${NAME}` in a `HelmRelease` or its `valuesFrom` ConfigMap is set only from the
repository: `postBuild` of the Flux `Kustomization` whose `path` is nearest
above the file, and the ConfigMaps its `substituteFrom` names. Secrets, the
environment and a cluster are never read. A variable that the repository does
not decide (a Secret or a missing object may give it, two declarations differ,
a patch can change `postBuild`) is named and nothing is compared.

## postRenderers

`spec.postRenderers` of a `HelmRelease` are applied to both sides with the
`kustomize` on your `PATH` (or `kubectl kustomize`), in their order: `patches`
whose text is written in the release, and `images`. Each step gets a folder
that holds only the render and one kustomization. `patchesStrategicMerge`,
`patchesJson6902`, a patch with a `path` and any other field are named in the
report and nothing is compared. So is a patch that kustomize cannot apply to
one of the two versions.

## Applications written by templates

An Argo CD `Application` in the templates of a chart is read without running the
template, and only when its name, its source and its destination namespace are
written literally; the one condition around the whole file is not evaluated.

An `ApplicationSet` is read when it has one `list` generator, or one `git`
generator with `files` of this repository (a pattern may use `*` within one
folder or file name), and its template only names those values
(`{{name}}`, or `{{ .name }}` with `goTemplate`). Functions, other generators,
`templatePatch` and two sets that read the same file give no comparison.

## Helmfile

A release of a `helmfile.yaml` (or of a file in `helmfile.d`) is read for its
plain static fields: `name`, `namespace`, `chart` (from `repositories` or
`oci://`), `version`, and `values` as YAML files inside the repository or as
written maps. helmfile is not run. A template, `helmfiles`, `hooks`, `set`,
`secrets` of a release, a post renderer or any other field gives no
comparison. `environments` of a file with no template are not read, and the
report says so.

## Helm

For a chart, the command runs the `helm` on your `PATH`: each side twice, with
an empty kubeconfig and environment. Helm downloads the
chart from the address written in the before folder; there is no other network
request. The chart's templates run on your machine.

A chart in an OCI registry (a Flux `OCIRepository`, a `HelmRepository` of type
`oci`, an Argo CD `repoURL` without a scheme, or an `oci://` dependency of your
own chart) is taken from a public registry
only, and an `https` chart repository from a public host only. The address has a host name with a top level domain and no port or user,
and a source that names a secret, a service account, a cloud provider or an
insecure connection answers UNKNOWN. helm gets no registry configuration. What
a public host name resolves to is not checked.

## Kustomization folders

For a kustomization folder the command runs the `kustomize` on your `PATH`, or
`kubectl kustomize` when there is none: each side twice. Both sides are built
from the before folder; the new side differs in the
one version line. It builds a copy that holds only the kustomization files,
written again from what was read, and the files they name. A name that is not a
plain relative path (a URL, a git address), a chart, a generator, transformer or
validator plugin, or a field the command does not know answers UNKNOWN and
nothing is run. The program gets no flag, so plugins, exec functions and charts
stay off, and it gets a `PATH` with no program on it. Only that folder is built: overlays
elsewhere that use it, and what a deploy tool adds, are not read.

No template of the after folder is run. So a chart of your own repository is
rendered from the before folder with only the new image tag set over it, and a
change of its templates or values beyond that tag answers UNKNOWN.

The two folders are not trusted: no link is followed, a file over 8 MiB is not
read (a changed one gives no answer), and a folder holds at most 20000 files and
256 MiB. `.git` is left out. The report holds no path of your machine and no
time.

## GitHub

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: prufyx/prufyx@REF
  with:
    version: source
    to: kubernetes=1.34.0
    compare: "true"
```

With no `paths` and none of the scan's own inputs, no scan runs. Without `to`
the change is still compared. Replace `REF` by a commit that holds the input. The two folders are the merge
base and the head of the pull request. The report is in the job summary and at
the path of the `compare-report` output. The other inputs of the step are
`from`, `config`, `distribution`, `redact`,
`compare-cluster-matches-old`, `compare-format` and
`compare-fail-on`.

## GitLab

The component is `templates/compare.yml`. It needs an image holding bash,
git, helm, kustomize and a prufyx that has this form. **No such image is published yet:**
build one, and give it as the input `image`.

```yaml
include:
  - component: $CI_SERVER_FQDN/GROUP/PROJECT/compare@REF
    inputs:
      image: registry.example.com/tools/prufyx:local
      to: kubernetes=1.34.0
```

The component has to be in a project of your GitLab. The job runs in merge
request pipelines. The two folders are the merge base and the source of the
merge request. The report is an artifact of the job, linked from the merge
request. The inputs are `to`, `from`, `config`, `distribution`,
`cluster-matches-old`, `redact`, `format` and `fail-on`.

The component has been run only as a script with the variables of a merge
request pipeline set by a test, not on a GitLab server.

Both write the two folders with git 2.41 or newer. No `.gitattributes` of the
change applies to them, and a request that changes a submodule fails.

## No comment on the request

Neither step writes a comment or uses a write token. The report is in the job
summary on GitHub and in the job artifact on GitLab.
