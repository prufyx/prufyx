# How do I put it into my repository: GitHub Actions

You get a report on every pull request that changes a version. The report says
what the new version changes in what you deploy.

**This is not released yet.** It is on the branch `shelf/change-core` of
`prufyx/prufyx`. The command and the workflow below build it from that branch.

## 1. Try it on your own machine first

You need git, Go 1.26, `helm` for charts and `kustomize` or `kubectl` for
kustomization folders. Build prufyx once:

```sh
git clone --depth 1 --branch shelf/change-core https://github.com/prufyx/prufyx.git prufyx-src
cd prufyx-src/cli
CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -trimpath -buildvcs=false -o "$HOME/prufyx-bin/prufyx" ./cmd/prufyx-community
export PATH="$HOME/prufyx-bin:$PATH"
```

Then go to the top folder of your own repository, on the branch with the change,
and commit it. These commands make the same two folders as the workflow does:

`prufyx compare` has two forms, and they differ in what they run:

- `prufyx compare --before DIR --after DIR` RUNS `helm` and `kustomize` (or
  `kubectl kustomize`) on your machine. This page and the workflow use it.
- `prufyx compare --old FILE --new FILE`, on renders you made yourself, runs no
  program. See [render-compare.md](render-compare.md).

Both forms take `--fail-on blocked|unknown|none`, with the meaning it has for
`scan`; it defaults to `unknown`. The workflow below passes `blocked`.
When something was there to compare and was not compared, the job fails under
`blocked` and `unknown`; only `none` lets it pass. A change with no upgrade
step passes, and its report starts
`no upgrade step in this change; nothing was compared`. The flags of the two
forms cannot be mixed otherwise.

```sh
git fetch --quiet origin
git worktree add --quiet --detach ../prufyx-before "$(git merge-base origin/main HEAD)"
git worktree add --quiet --detach ../prufyx-after HEAD
prufyx compare --before ../prufyx-before --after ../prufyx-after \
  --to kubernetes=1.34.0 \
  --repository-url https://github.com/OWNER/REPO --branch main
git worktree remove ../prufyx-before
git worktree remove ../prufyx-after
```

Put the base branch of the pull request in place of `main`, your Kubernetes version for `1.34.0` and your
repository for `OWNER/REPO`. You get the change check of the workflow, from the
same flags. The line that names the `helm` version can differ. The command
ends with status 10 for `BLOCKED` and 11 for `UNKNOWN`. It takes any
two folders, so git is not needed for them.

## 2. Copy this file

Save it as `.github/workflows/prufyx.yml`.

```yaml
name: Prufyx change check
on:
  pull_request:

permissions:
  contents: read

jobs:
  compare:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: prufyx/prufyx@shelf/change-core
        with:
          version: source
          to: kubernetes=1.34.0
          compare: "true"
```

## 3. Change one value

Put the Kubernetes version your cluster will run in `to`. Nothing else needs a
change.

You can also delete the `to` line. The check still says what changes, and says
`Kubernetes version not stated: checks that need it were not done`.

The action can also scan folders of plain YAML (`paths`). This workflow gives
no `paths`, so no scan runs.

A branch can move. To keep one exact version, replace `shelf/change-core` with
the full commit SHA of that branch. The branch goes away once the feature is
merged.

## 4. What you see

Open the run and look at the job summary. The report's first line starts with
`Prufyx change check:`. Under it you find:

- which images and fields change, for one version step;
- `Checks done:` how many of the checks could run;
- reasons for each check that did not run, each with a next step;
- `What was rendered`: which files and which step were used.

When the change holds no upgrade step, the report starts differently: see
[section 6](#6-when-no-chart-is-found).

## 5. What the words mean

| Word | Meaning |
|---|---|
| `BLOCKED` | a check that ran found something that stops the upgrade |
| `UNKNOWN` | no blocker was found by the checks that ran. It is not a pass |
| `Nothing was compared` | the change was not understood or could not be rendered. It is not a pass |
| `not done` | this check did not run. The line says why |

The answer is never "safe".

The job fails on `BLOCKED`, when something was not compared, on an API version
the target does not serve, and on errors. It does not fail on the `UNKNOWN` of a
comparison. **A green job is not a pass.** To also fail on that `UNKNOWN`, add
`compare-fail-on: unknown`.

## 6. When no chart is found

The check looks for one version step. When the change holds none, for example
only a replica count changes, the job passes and the report is:

```text
no upgrade step in this change; nothing was compared
These files changed without a version change and were not checked: web.yaml
```

When a version changes in a place the check does not read, the report is:

```text
Prufyx change check: UNKNOWN: the changed version is not a chart or image step the renderer knows. Next step: render both versions with your own tool and settings and give them to prufyx compare.

Nothing was compared. This is not a pass: no check ran.

not compared: settings.yaml
```

There the job fails, by default too; only `compare-fail-on: none` lets it pass.
The same holds when a changed file cannot be read well enough to say which of
the two cases it is. It also fails when a version step was compared and another
changed file was not: the report names it. Which files count is in
[compare-repository.md](compare-repository.md#no-upgrade-step-or-not-checked).

## 7. What it reads, and what it does not

One version step per pull request. helmfile is not run, and no chart template
of your repository is run to find an Argo CD application.

| Read | Not read: the answer is `UNKNOWN` |
|---|---|
| Argo CD `Application`: the version of a chart (`chart` and `targetRevision`) from an `https` chart repository or a public OCI registry. Its values written in it, and values files of this repository written as `$ref/path` | a version of a git `path` source; `helm.parameters`; a values file written as a path inside the chart or taken from another repository |
| Argo CD `ApplicationSet` with one `list` generator, or one `git` generator with `files` of this repository | every other generator, `templatePatch`, template functions |
| an `Application` in the templates of a chart, when what it needs is written literally | one whose source, version or namespace the template sets |
| Flux `HelmRelease`: a chart version with a `HelmRepository`, or `ref.tag` of an `OCIRepository`. Its values, a ConfigMap of its own folder (generated by the kustomization there, or written as a manifest), and `postRenderers` patches and images | a chart from a `GitRepository` or a `Bucket`; values from a Secret or from a ConfigMap of another folder; one `OCIRepository` used by several releases |
| helmfile: the `version` of a release, with plain fields. `environments` of a file with no template are passed over | templates, `hooks`, `set`, `secrets` of a release and any other field |
| kustomize: `images` `newTag`, or the image of a manifest a kustomization builds | `helmCharts`, a remote address, plugins |
| your own chart: a dependency version in `Chart.yaml`, or an image tag in `values.yaml` | a change of its templates in the same request; a dependency from a private repository or registry |
| the image of a `Deployment` or `StatefulSet` that no tool renders | the image of other kinds of workload that no tool renders |

A private chart repository, two version steps in one request and a renamed or
binary file also give `UNKNOWN`. For an Argo CD values file or a `git`
generator, the command needs `--repository-url` and `--branch`; the workflow
gives both. More detail is in [compare-repository.md](compare-repository.md#what-it-reads).

## 8. What it never does

- It posts no comment on your pull request.
- It asks for no write permission, and you give it no secret.
- It does not talk to your cluster.
- It changes no file in your repository.

It uses the network to build prufyx and to download the chart from the address
written in your repository. The chart's templates run on the runner. Secret
data is not printed.

## 9. Switch it off

Delete the file `.github/workflows/prufyx.yml`. That removes everything.
