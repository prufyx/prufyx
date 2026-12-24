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

```sh
git fetch --quiet origin
git worktree add --quiet --detach ../prufyx-before "$(git merge-base origin/main HEAD)"
git worktree add --quiet --detach ../prufyx-after HEAD
prufyx check-change --before ../prufyx-before --after ../prufyx-after \
  --to kubernetes=1.34.0 \
  --repository-url https://github.com/OWNER/REPO --branch main
git worktree remove ../prufyx-before
git worktree remove ../prufyx-after
```

Put your branch for `main`, your Kubernetes version for `1.34.0` and your
repository for `OWNER/REPO`. You get the change check of the workflow, from the
same flags. The line that names the `helm` version can differ. `check-change`
ends with status 10 for `BLOCKED` and 11 for `UNKNOWN`, never 0. It takes any
two folders, so git is not needed for them.

## 2. Copy this file

Save it as `.github/workflows/prufyx.yml`.

```yaml
name: Prufyx change check
on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  check-change:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: prufyx/prufyx@shelf/change-core
        with:
          version: source
          paths: clusters/
          to: kubernetes=1.34.0
          check-change: "true"
          fail-on: none
```

## 3. Change three things

| Line | Put there |
|---|---|
| `branches` | the branch your pull requests go to |
| `paths` | a folder of plain Kubernetes YAML in your repository. Chart templates are not plain YAML |
| `to` | the Kubernetes version your cluster will run |

A branch can move. To keep one exact version, replace `shelf/change-core` with
the full commit SHA of that branch. The branch goes away once the feature is
merged.

`paths` belongs to `prufyx scan`, which the same action always runs first.
`fail-on: none` keeps that scan from failing your job. It also lets the scan
pass an API version your target does not serve. The change check still fails
the job when the new side uses one.

## 4. What you see

Open the run and look at the job summary. There are two reports: first the scan
of `paths`, then the change check. The change check is the one this page is
about. Its first line starts with `Prufyx change check:`. Under it you find:

- which images and fields change, for one version step;
- `Checks done:` how many of the checks could run;
- reasons for each check that did not run, each with a next step;
- `What was rendered`: which files and which step were used.

## 5. What the words mean

| Word | Meaning |
|---|---|
| `BLOCKED` | a check that ran found something that stops the upgrade |
| `UNKNOWN` | no blocker was found by the checks that ran. It is not a pass |
| `Nothing was compared` | the change was not understood or could not be rendered. It is not a pass |
| `not done` | this check did not run. The line says why |

The answer is never "safe".

The job fails on `BLOCKED`, on an API version the target does not serve, and on
errors. It does not fail on `UNKNOWN`. **A green job is not a pass.** To also
fail on `UNKNOWN`, add `check-change-fail-on: unknown`.

## 6. When no chart is found

The check looks for one version step. When the change holds none that it knows,
for example only a replica count changes, or your repository has no chart and
no image change, the report is:

```text
Prufyx change check: UNKNOWN: no version update the renderer knows is in the diff. Next step: compare what you apply before and after the change with prufyx compare.

Nothing was compared. This is not a pass, although a CI job does not fail for it.
```

When a version changes in a place the check does not read, the report is:

```text
Prufyx change check: UNKNOWN: the changed version is not a chart or image step the renderer knows. Next step: render both versions with your own tool and settings and give them to prufyx compare.

Nothing was compared. This is not a pass, although a CI job does not fail for it.
```

In both cases the change check does not fail the job, also with
`check-change-fail-on: unknown`.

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
gives both. More detail is in [check-change.md](check-change.md#what-it-reads).

## 8. What it never does

- It posts no comment on your pull request.
- It asks for no write permission, and you give it no secret.
- It does not talk to your cluster.
- It changes no file in your repository.

It uses the network to build prufyx and to download the chart from the address
written in your repository. The chart's templates run on the runner. Secret
data is not printed.

## 9. Switch it off

Delete the line `check-change: "true"` to stop the change check. The scan still
runs. Delete the file `.github/workflows/prufyx.yml` to remove everything.
