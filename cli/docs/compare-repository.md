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

This form is in release `v0.1.0-beta.4` and later. `prufyx help compare` shows both
forms.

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

The same holds when both versions were rendered and no check could hold one side
against the other, for example when the chart renders custom resources only,
without their definitions, and they differ: the report says `nothing was compared`, and its JSON
holds `"compared": true` and, under `comparison`, `"nothingCompared": true`.
[render-compare.md](render-compare.md) says which renders these are.

**The change holds no upgrade step.** The exit status is 0 under every
`--fail-on`, unless `--to` is given and a manifest of the change uses an API
version the target does not serve: then it is 10 or 11 under every `--fail-on`,
and the report does not start with the line below. Otherwise the report starts

```text
no upgrade step in this change; nothing was compared
fixed fields not checked
These files changed without a version change and were not checked: FILE, ...
```

The last line is there when a YAML deployment file changed. The verdict in the
JSON report stays `UNKNOWN`.

`fixed fields not checked` is said wherever a file changed, or an object
differs, and the fields that may not change (a StatefulSet's `serviceName`, a
claim size, a selector) were not checked for it: in the report, on standard
error and in the JSON field `fixedFields`. It does not change the exit status,
so here such a change still ends with 0: check it by hand. Two narrow cases are
not covered and print no such words: a field that is made anew on each render
when nothing else changed, and a folder that holds only JSON or flow-style
manifests.

The report says there is no upgrade step only when every changed file is one of
the following.

- Documentation that no file names. Outside a chart or kustomization folder
  that is Markdown, text, images, `LICENSE` and the like. Inside one it is
  Markdown, `README`, `CHANGELOG` and `LICENSE`, outside `templates/`. A file
  whose name any other file of the folders holds, except documentation and the
  templates of a chart, is not documentation, and so is one that a template's
  `.Files` can read; a `.Files` use without a fixed name can read any file of the
  chart. A web address does not name a file. For a `README`, `CHANGELOG` or
  `LICENSE` only a deployment file or a script that names it counts, not for
  example `pyproject.toml`, the path filters of a CI file, or release or
  pre-commit settings.
- In a chart, `README.md.gotmpl` and the `.snap` files of `tests/__snapshot__`,
  outside `templates/`, unless `.Files` can read them.
- A file that is no YAML and is on the list below.
- A YAML file that was read and in which no value that differs can name a
  version.
- With `--to`: a YAML manifest outside a chart in which the `apiVersion` of an
  object moved between two versions of the same meaning and nothing else of the
  object changed, or an object was added that holds no image, chart or
  version-like field. Such an object is a `v1` `ConfigMap`, `ServiceAccount`,
  `Secret`, `Namespace` or `Service`, a `networking.k8s.io/v1` `Ingress`, an
  `rbac.authorization.k8s.io/v1` `Role` or `RoleBinding`, a `policy/v1`
  `PodDisruptionBudget` or an `autoscaling/v2` `HorizontalPodAutoscaler`; a
  `NetworkPolicy` and cluster-wide RBAC fail. In `roleRef` and `subjects` of a
  `RoleBinding` and in `scaleTargetRef` of an autoscaler only the values are
  read. The target must serve every object of the file, so a custom resource
  does not count. The moves are `CronJob` `batch/v1beta1` to `v1`,
  `HorizontalPodAutoscaler` `autoscaling/v2beta2` to `v2`, the RBAC kinds,
  `PriorityClass`, `RuntimeClass` and `StorageClass` from `v1beta1` to `v1`.
  Every other move fails, also one of a `PodDisruptionBudget` or from
  `autoscaling/v1`.
- The `version` of a chart's `Chart.yaml`, beside a change of that chart's
  `values.yaml`, when nothing the chart deploys takes it up (see below).
  `appVersion` does not count.

With a target version, the changed manifests of a change with no upgrade step are also
held against the API versions the target serves. The target is the one of `--to`
or of the configuration file; a configuration file that cannot be read fails such
a change. One that uses another API version, or that cannot be held against
them, fails the check; no `--fail-on` value lowers an API version that is not
served. A kind that the reviewed list of API versions does not decide does not
fail.

A chart takes up its own version when a template, or another file of the chart,
uses `.Chart` for anything but `.Chart.Name`, the `helm.sh/chart` label (also
through a `*.chart` helper that is used for that label only) and the
`app.kubernetes.io/version` label. It also counts as taken up when a template
includes a template that is not in the chart, or the chart holds an archived
chart. This holds for the chart's own version beside a dependency step too.

A file that is no YAML is not read for versions. The first lines of the report
say how many such files changed and name them (`2 files not read: ...`),
documentation left aside. Each of them fails unless it is one of these, outside
a chart, a kustomization folder and a Pulumi or cdk8s project:

- application source of a common language, a shell script, or a build file
  (`go.mod`, `go.sum`, `package.json`, `Cargo.toml`, `requirements.txt`,
  `pom.xml`, `Makefile` and the like);
- a `Dockerfile`;
- an image;
- an editor or lint setting such as `renovate.json` or `.editorconfig`.

It still fails when a deployment file names it. A source file also fails when a
script or a CI file names it, a build file when a script names it. A shell
script, a file that starts with `#!`, a `Dockerfile`, a `Makefile` or a
`package.json` fails when a line that is no comment names `helm`, `helmfile`,
`kustomize`, `istioctl`, `cilium`, `kubeadm`, `flux`, `argocd`, `pulumi`,
`cdk8s`, `terraform`, `tofu`, `eksctl`, `talosctl`, `clusterctl`, `linkerd`,
`velero`, `gcloud container`, `az aks`, `aws eks`, `INSTALL_K3S_VERSION` or
`INSTALL_RKE2_VERSION`, or changes something with `kubectl`. A shell script or a
file that starts with `#!` also fails when its lines that assign a variable
whose name ends in `VERSION`, `_TAG` or `IMAGE`, or is `TAG`, differ. Other source
fails when it runs `helm upgrade`, `install` or `template`, or `kubectl apply`,
or imports Pulumi or cdk8s. Everything else fails, for example a manifest
template, `.env`, `VERSION` or `.tool-versions`. That a file passes says nothing
about it: a new base image in a `Dockerfile` is not checked.

A value can name a version when its field name, or that of a field above it,
holds `version`, `tag`, `image`, `revision`, `chart`, `release`, `channel`,
`sha`, `ref`, `hash`, `semver`, `digest` or `amiSelectorTerms` (as in
`imageTag`, `image.tag` or `targetRevision`), or is `rev` or ends in `/rev` (as
`istio.io/rev`). These do not count: `stage`, `staging`, `percentage`,
`percent`, `imagePullPolicy`, `imagePullSecrets`, `revisionHistoryLimit`,
`refreshInterval`, `preferredDuringScheduling...`, `prefix`, `shared` and
`sharding` as parts of a name, and `secretKeyRef`, `secretRef`,
`configMapKeyRef`, `secretStoreRef`, `remoteRef`, `issuerRef`, `parentRefs` and
`backendRefs` as whole names. A value can also name a version
when its field is `repository`, `url` or the like, or when it reads like one (a
dotted number, a digest, an address, a name with a tag). Every other changed
`apiVersion` or `kind`, a removed object, a template, a text of several lines and
an alias count as cannot be told.

**One step was compared and other files changed.** The step speaks only for the
file that holds its version line (and for `Chart.lock` when nothing but that
dependency moved in it). In a `Chart.yaml` that holds the step, a changed
`appVersion` is not compared. Every other changed file of which it cannot be said
that it holds no upgrade step is named under `These changed files were not
compared`, and the exit status is 11 under `blocked` and `unknown`.

With a target version, each changed manifest that was not compared is also held
against the API versions the target serves, and so is each one that changed
without a version change. One that it does not serve is named, and no
`--fail-on` value lowers that. One without a version change that cannot be held
against them is named under `These changed files were not compared`.

**An Argo CD application with more sources.** The chart source that holds the
version is compared. Every other source, except one that only lends its files to
`valueFiles` (a `ref` without `path` or `chart`), is named with its file and
place as not read, under `Not read, another source of the application`, and on
standard error. The application is then not fully compared: the verdict stays
UNKNOWN, and `blocked` does not fail for it. `unknown`, the command's own
default, does. The GitHub step and the GitLab component pass `blocked` by
default, so their job does not fail for it.

A changed file that such a source can read is named under `These changed files
were not compared` and fails under `blocked` too, whether or not it holds a
version: a file under its `path`, or a values file it takes with `$`. When what
it reads cannot be told, every changed file is one: a plugin, `kustomize`
options or Jsonnet, a `path` that is a chart or kustomization folder or that
holds or is reached through a link, a `path` that is not a plain one, a values
file by a pattern.

## Without a target version

With no target version anywhere the change is still compared, and the report
says once: `Kubernetes version not stated: checks that need it were not done`.
The checks of fields that may not change and of API versions are then `not done`,
nothing is BLOCKED, and `--from` and `--distribution` are not used. Unless a
program rule answers for what changes, or a definition that both sides write has
changed (the check of definitions needs no target), nothing was compared, and
the exit status is 11 under `blocked` too. No version is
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
upgrade step passes under every value, unless `--to` is given and a manifest in
it uses an API version the target does not serve. When nothing was compared the report says so. A job
that does not fail is not a pass.

Of your values the report prints only those of the closed list in [render-compare.md](render-compare.md): the image references of containers, apiVersion and kind, and numbers, switches, quantities and fixed words in fields the Kubernetes API defines. `--redact` leaves changed values out.
The report names objects, field paths, line numbers, the image references of
containers, the names of environment variables and ConfigMap entries, and the
names of the entries of these lists only: containers, init and ephemeral
containers, their env, ports, volume mounts and volume devices, a pod's volumes,
a Service's ports and webhooks. The entries of any other list are written `[?]`.
Flag names can be printed.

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

A version is read from a line of its own. `tag: 6.6.0` under `ref:` is read;
`ref: {tag: 6.6.0}` written on one line is not, and nothing is compared.

Not handled, and answered UNKNOWN: an `ApplicationSet` other than described
below, a version held in a Flux
`Kustomization`, a chart from a `GitRepository` or a `Bucket`, one
`OCIRepository` used by several releases, a kustomization that names a remote
address, a chart or a plugin, a chart from a
private repository, a change that moves more than one version or
changes more than the version in files the render reads, and a renamed or binary
file.

Two Flux cases are answered UNKNOWN with the files named and nothing compared.
Only an image tag or digest in the values of a `HelmRelease` with a `chartRef`
changes, and the chart does not: an image tag in the values of a release is not
read today. Or one change moves several steps: the tags of several
`OCIRepository` objects, an `OCIRepository` tag and another version, or a chart
version together with an image line of the values of the same release. The exit
status is 11 under `blocked` and `unknown`, and 0 only under `none`.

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
- uses: prufyx/prufyx@<full commit SHA of v0.1.0-beta.4> # v0.1.0-beta.4
  with:
    version: v0.1.0-beta.4
    to: kubernetes=1.34.0
    compare: "true"
```

With no `paths` and none of the scan's own inputs, no scan runs. Without `to`
the change is still read, see [Without a target version](#without-a-target-version).
Take the commit from the
[page for GitHub Actions](put-in-your-repository-github.md#3-change-two-things). The two folders are the merge
base and the head of the pull request. The report is in the job summary and at
the path of the `compare-report` output. The other inputs of the step are
`from`, `config`, `distribution`, `redact`,
`compare-cluster-matches-old`, `compare-format` and
`compare-fail-on`.

## GitLab

The component is `templates/compare.yml`. It needs an image holding bash,
git, helm, kustomize and a prufyx of release `v0.1.0-beta.4` or later. **The release
publishes no image:** build one, as the
[page for GitLab CI](put-in-your-repository-gitlab.md#2-build-an-image) shows, and give it as the input `image`.

```yaml
include:
  - component: $CI_SERVER_FQDN/GROUP/PROJECT/compare@REF
    inputs:
      image: registry.example.com/tools/prufyx:v0.1.0-beta.4
      to: kubernetes=1.34.0

prufyx-compare:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

Do not leave out the `prufyx-compare` lines. GitLab's documentation says that
rules in an included file do not make merge request pipelines start, so the
rule must be in `.gitlab-ci.yml` itself.

The component has to be in a project of your GitLab. The page for GitLab CI shows
the way that needs no second project: copy the file and include it with `local`. The job runs in merge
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
