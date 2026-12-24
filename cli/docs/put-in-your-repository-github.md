# How do I put it into my repository: GitHub Actions

You get a report on every pull request that changes a version. The report says
what the new version changes in what you deploy.

**This is not released yet.** It is on the branch `shelf/change-core` of
`prufyx/prufyx`. The workflow below builds it from that branch.

## 1. Copy this file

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

## 2. Change three things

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

## 3. What you see

Open the run and look at the job summary. There are two reports: first the scan
of `paths`, then the change check. The change check is the one this page is
about. Its first line starts with `Prufyx change check:`. Under it you find:

- which images and fields change, for one version step;
- `Checks done:` how many of the checks could run;
- reasons for each check that did not run, each with a next step;
- `What was rendered`: which files and which step were used.

## 4. What the words mean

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

## 5. What it never does

- It posts no comment on your pull request.
- It asks for no write permission, and you give it no secret.
- It does not talk to your cluster.
- It changes no file in your repository.

It uses the network to build prufyx and to download the chart from the address
written in your repository. The chart's templates run on the runner. Secret
data is not printed.

## 6. What it can read

One version step per pull request: for example a chart version in a Flux
`HelmRelease` or an Argo CD `Application`. The full list is in
[check-change.md](check-change.md#what-it-reads). For anything else it says
`UNKNOWN` and names the reason.

## 7. Switch it off

Delete the line `check-change: "true"` to stop the change check. The scan still
runs. Delete the file `.github/workflows/prufyx.yml` to remove everything.
