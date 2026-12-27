# Beta tester guide

This guide is for people trying the Prufyx v0.1.0-beta.4 pre-release. Prufyx
checks a planned upgrade of Kubernetes or a CNCF project against reviewed,
source-cited rules. It runs locally, offline, and uploads nothing.

A beta result is a scoped finding. `PASS` never means a whole upgrade is safe,
and a wrong `PASS` is the worst bug this project can have. Reports of a wrong
answer are the most useful thing you can send.

What this build covers is stated in the
[release notes](release-notes-v0.1.0-beta.4.md) (generated figures at the end)
and the generated [support inventory](community-support-inventory.md). This
guide types no coverage figure on purpose.

## 1. Install

Download from the GitHub release page and verify before you run anything. The
full procedure, and what each step proves, is in [releasing](releasing.md#verifying-a-release).
In short:

Stock Debian, Ubuntu and Alpine images have no `curl`. Install it first
(`apt-get update && apt-get install -y curl ca-certificates`, or
`apk add curl ca-certificates`), or replace `curl -fsSLO URL` below with
`wget URL` (`wget` ships with Alpine's busybox; `apt-get install -y wget
ca-certificates` on Debian and Ubuntu).

```sh
TAG=v0.1.0-beta.4
ARCHIVE="prufyx_${TAG}_linux_amd64.tar.gz"   # linux or darwin, amd64 or arm64
BASE="https://github.com/prufyx/prufyx/releases/download/$TAG"
curl -fsSLO "$BASE/SHA256SUMS" && curl -fsSLO "$BASE/$ARCHIVE"

# 1. Checksum: detects changed bytes only, says nothing about who built it.
grep " $ARCHIVE\$" SHA256SUMS | sha256sum -c -     # macOS: shasum -a 256 -c -

# 2. Attestation (needs the gh CLI, installed and logged in with `gh auth
#    login`; without it, rely on the SHA256SUMS check alone): the archive was built by this repository's release workflow.
gh attestation verify "$ARCHIVE" \
  --repo prufyx/prufyx \
  --signer-workflow prufyx/prufyx/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG" \
  --deny-self-hosted-runners

# 3. Unpack and compare the self-reported build identity.
tar -xzf "$ARCHIVE"
"./prufyx_${TAG}_linux_amd64/prufyx" version
```

On Debian, Ubuntu, Fedora and similar systems you can use the `.deb` or `.rpm`
asset (linux, amd64 or arm64) instead of the archive: run the same two checks
on `prufyx_${TAG}_linux_amd64.deb` (or `.rpm`), then `sudo dpkg -i` it, or
`sudo rpm -U --nosignature` it (the `.rpm` carries no package signature; the two
checks are what vouches for it). See [releasing](releasing.md#linux-packages).

Step 2 needs the `gh` CLI and network access. `version` reports
`"candidateOnly": true` and `"trustRootDigest": "UNPINNED"`: this is a candidate
build, not maintainer-signed. No Windows archive is published. You can also
build from source (see the [README](../../README.md)).

Put the binary on your `PATH`, then `prufyx` prints a command overview and
`prufyx <command> help` prints one command's details. Check flags against that
help for your build; it is the reference.

## 2. Scan rendered manifests

`scan` reads rendered Kubernetes manifests and reports API versions that a
release on the way to your target stops serving. It covers Kubernetes, and
besides it the custom resources of the projects whose reviewed knowledge covers
the upgrade (section 7), the removed flags of Cortex and Thanos, and the chart
hops (`--chart`, `--helm-values`) and project images (`--project-image`) you
declare (see [scan](scan.md)).

```sh
helm template my-release ./chart > rendered.yaml     # or: kustomize build
chmod 600 rendered.yaml
prufyx scan rendered.yaml --from kubernetes=1.24.0 --to kubernetes=1.25.0
```

Without declarations the answer is usually `UNKNOWN` with a `NOT CHECKED` list:
three entries ask for facts only you can state. State them only if they are
true:

```sh
prufyx scan rendered.yaml --from kubernetes=1.24.0 --to kubernetes=1.25.0 \
  --distribution official_upstream \
  --resource-scope-complete \
  --target-api-apply-required
```

Never add a declaration flag that is not true. See [declarations](declarations.md),
[scan](scan.md) and [scan config](scan-config.md) (`prufyx.yaml`). Useful flags
(from `prufyx scan help`): `--format human|json|sarif|markdown|csv`,
`--show-passes`, `--verbose` (cited sources), `--redact`, `--fail-on
blocked|unknown|none`. Pass `-` as the path to read standard input.

## 3. Check one CNCF project

`check cncf` evaluates one project's rules against minimized declarations you
supply, or, on the native routes, against whole rendered manifests
(`--native-resource`, `--custom-resources`).

```sh
prufyx catalog cncf                              # list projects
prufyx catalog checks --project SLUG --from X --to Y   # rules, command and input each reads
prufyx check cncf --project SLUG --help          # that project's input flags
prufyx check cncf --project SLUG --input input.json --now 2026-12-25T00:00:00Z
```

The last line is the generic route. For projects such as etcd the input file
names its own transition and `--from`/`--to` are refused there (exit `2`). A native route takes them, for
example `prufyx check cncf --project etcd --native-resource FILE --from 3.5.17
--to 3.6.0 --now RFC3339`. `catalog checks` prints the exact command for each
rule.

Notes from the help text:

- `--now RFC3339` selects the embedded knowledge at that instant; `--knowledge-db
  DIR` selects a local store instead. Without either, `check cncf` and `scan`
  use a verified default store if one exists, else the embedded knowledge (see
  [knowledge updates](knowledge-updates.md#automatic-use-of-the-local-database)).
  A rule past its expiry answers `UNKNOWN`, so use the real current time.
- Input flags differ per project; `--project SLUG --help` names them.
  Input files must be regular, owner-only files (`chmod 600`), not symlinks.
- Add `--strict-exit` in CI: a scoped `PASS` then exits `14`, not `0`.
- `prufyx prepare cncf --project SLUG --input FILE --from X --to Y` builds a
  check input from the project's own configuration file; `--format input` writes
  the prepared input. The community projects (the project registry holds the
  list; for example airflow, argo-workflows, ceph, fluent-bit, grafana, kibana,
  loki, mariadb, mariadb-operator, opensearch) use `prepare project` and
  `check project`.
- Several checks in one go: `prufyx check batch --plan plan.json --root DIR
  --now RFC3339`. The plan file format is in [batch checks](batch-checks.md).
  The batch plan file is not the same thing as `prufyx plan` (section 4).

A config example (cert-manager Helm values, owner-only file):

```sh
echo '{"prometheus":{"servicemonitor":{"path":"/custom"}}}' > values.json
chmod 600 values.json
prufyx check cert-manager-values --from 1.20.3 --to 1.21.1 --values values.json
```

This one exits `10` (`BLOCKED`). Pick real projects and real versions of your
own for testing; try ones where you already know the answer from the upstream
release notes, and compare.

## 4. Plan a multi-hop upgrade

`prufyx plan` takes the inputs and flags of `scan` and prints the route as
ordered stages, one per hop, with each stage's blockers, gaps and the reason it
is not `PASS`. Full reference: [plan](plan.md).

```sh
prufyx plan rendered.yaml --from kubernetes=1.29.15 --to kubernetes=1.33.0 \
  --distribution official_upstream --resource-scope-complete \
  --target-api-apply-required
```

What it does and does not do in this build:

- It runs one `scan` and places the hops in stages; it evaluates no rule of its
  own. Kubernetes hops follow the reviewed `sequential_minor` path policy;
  other components follow, with an order marked `inferred`.
- **No stage is `PASS` yet.** Hop actions (for example stored-version
  migrations) are not checked and node rolls are not planned, so a covered hop
  shows as `UNKNOWN` with `HOP_ACTIONS_NOT_CHECKED` (and
  `NODE_ROLLS_NOT_PLANNED` for Kubernetes). A `BLOCKED` stage is decided.
- A component whose path `scan` cannot plan, for example an app with no
  reviewed path policy, is listed under "Not planned" with the scan's gap
  (`NO_REVIEWED_PATH_POLICY` when the upgrade skips release lines).
- `--to kubernetes=newest-covered` picks the `.0` release of the newest line
  whose reviewed served-API list is current. It is not "latest", and the plan
  prints a note saying so. Details: [plan](plan.md#newest-covered).
- `--to COMPONENT=latest` is not resolved: no signed release-line snapshot
  ships. The component is reported `LATEST_NOT_RESOLVED` and not planned. Give an
  explicit version.
- `--fail-on` is refused (usage error, exit `2`). The exit code is the plan
  verdict: `0` PASS, `10` BLOCKED, `11` otherwise. Since no stage is `PASS`
  yet, expect `10` or `11`.
- `--format human|markdown|json`.

### Several versions with `check cncf`

`check cncf` evaluates one transition. To check an upgrade over several
versions, name the versions you will really install, in order:

```sh
prufyx check cncf --project falco --input input.json \
  --via 0.36.2,0.37.0 --now 2026-12-25T00:00:00Z
```

Each hop (`current -> 0.36.2`, `0.36.2 -> 0.37.0`, `0.37.0 -> proposed`) is
checked with the same rules and the same facts as a single check, and so is the
end-to-end pair. The overall answer is `BLOCKED` (exit `10`) if any hop is
blocked, `PASS` (exit `0`) only if every hop has a rule that decides it and
all of them pass, and `UNKNOWN` (exit `11`) otherwise: a hop without a rule is
never read as safe. `--via` takes exact versions in ascending order strictly
between the input's two versions, and needs `--now` (no `--knowledge-db`, no
`--replay-report`, no `--from`/`--to`). The facts in the input are used on every
hop; Prufyx does not plan intermediate versions for you.

Before encoding a chain, the checker verifies its private in-memory binding to
the project, original input digest, ordered path, child reports and derived
fields. Mutating or reconstructing that object fails with integrity exit `3`.
This binding is not a signature and does not authenticate saved JSON. To compare
saved output, evaluate the same original inputs and context again; chain replay
through `--replay-report` remains unsupported.

## 5. Read the answer

| Answer | Exit | Meaning |
| --- | --- | --- |
| `PASS` (`check`) | `0`, or `14` with `--strict-exit` | The rules this check evaluated, for that exact pair, passed. Nothing more. |
| `PASS FOR THE DECLARED SCOPE` (`scan`) | `0` | Every hop is covered by reviewed records and nothing is missing, for what you declared. Not a whole-upgrade certificate. |
| `BLOCKED` | `10` | A rule matched your input. The output names the file, object and fix, and cites the upstream source. |
| `UNKNOWN`, `NOT CHECKED` | `11` | The evidence did not decide. Not a pass. |
| invalid input | `2` | Command line or an input was not accepted. |
| integrity failure | `3` | Knowledge or an input failed verification, or the default local knowledge store is invalid. |

`plan` uses `0`, `10` and `11` only (never `14`).

`UNKNOWN` is the common answer in a beta: a version pair with no rule, an
expired rule, a missing declaration. Read the reason lines. Full tables:
[verdicts](verdicts.md), [exit codes](exit-codes.md).

## 6. Knowledge database

- A binary carries embedded knowledge. It works offline with no setup.
- Embedded rules are time-limited. After a rule expires, the answer for it is
  `UNKNOWN` by design.
- If `prufyx db update` exits `15` ("too new for this prufyx"), the published
  knowledge needs a newer prufyx. Nothing was installed, and `scan` and `check`
  use what they used before; upgrade prufyx, then run `db update` again. The
  one exception is a stopped update or a stopped first import
  (`prufyx db status` says `RECOVERY_REQUIRED`): `scan` and `check` that use
  it are refused (exit `3`) until the import is finished or replaced;
  `prufyx db status` says how. Pass `--knowledge=embedded` meanwhile. Upgrade soon: until you do, you get no renewals or withdrawals, and an
  older answer, including a `PASS`, may be wrong until its rule expires (up to
  90 days from its review; a pinned lease rule has no such end, see
  [knowledge-updates.md](knowledge-updates.md)). Do not remove the store for
  this. The same exit with the reason
  `KNOWLEDGE_CAPABILITY_MISMATCH` means the feed was built for another engine
  capability than your build (a project was added to the supported table, a fact
  registered or the engine changed): upgrade prufyx if it is older than the feed
  (builds made before this reason existed report an integrity failure, exit `3`,
  for the same feed; upgrade those as well).
  This beta only follows feed updates while the feed matches its own capability;
  the embedded knowledge keeps working. After upgrading with an old database
  installed, run `prufyx db update` before `scan`. `scan` and `check` with a
  database that a newer prufyx wrote, or whose trust state is ahead of its
  selection (an older prufyx left it so, or a package with expired signed
  metadata was refused), use the embedded knowledge with a warning instead of
  failing. A database with a stopped update, or a stopped first import, is
  refused with exit `3` until the import is finished or replaced;
  `prufyx db status` says how. The table in
  `knowledge-updates.md` lists every state.
- `prufyx db update` downloads a complete signed package and verifies it with
  TUF. With no arguments it targets the official `cncf-projects` feed and
  needs the trust root pinned in the build. This build pins the official
  root, so a no-argument `db update` fetches the signed package from the
  official feed and refuses anything not signed from that root. If the feed cannot be
  reached, the download fails (`KNOWLEDGE_DOWNLOAD_FAILED`) and nothing is
  changed. The manual path is `prufyx db update --profile cncf --source URL
  --package-out FILE --db-root DIR --bootstrap-root root.json
  --bootstrap-root-digest sha256:...`: you need a package source you operate
  and a root you verified independently.
- `prufyx db verify FILE` checks a package offline; `db import` installs a
  package you carried over; `db status` (no flags) shows the default store
  `db update` writes to (`$XDG_DATA_HOME/prufyx/knowledge/cncf-projects`, else
  `~/.local/share/prufyx/knowledge/cncf-projects`). With nothing installed it
  prints the age of the embedded knowledge and exits `11` ("no verified
  knowledge database is selected; checks use the embedded knowledge"): that is
  the normal state of a fresh machine, not a failure. Builds up to and
  including `v0.1.0-beta.0` read a bare `db status` as the `cert-manager`
  profile and exit `2`; there, run `prufyx db status --profile cncf-projects`.
- Where to get the root for `db verify` and the manual `db update`: the
  official initial root is `cli/internal/knowledgepin/root.json` in the source
  tree of the tag you installed; it is not a release asset and the binary has
  no command that prints it. The digest the binary pins is
  `sha256:11eff27032c4a3db126d030ae860e881e8e0dd1e7c37fcc4f10ef5fde70a326a`
  (`cncf-projects`). Do not trust a root only because its download hashes to a
  digest from the same place: compare the digest you compute with the one in
  `cli/internal/knowledgepin/pin.go` of the verified tag. From a clean machine
  (needs `curl` or `wget`, see section 1):

  ```sh
  TAG=v0.1.0-beta.4
  curl -fsSLO https://prufyx.github.io/prufyx/knowledge/cncf-projects.tar
  curl -fsSL -o root.json \
    "https://raw.githubusercontent.com/prufyx/prufyx/$TAG/cli/internal/knowledgepin/root.json"
  # without curl: wget -O root.json "<same URL>"
  DIGEST="sha256:$(sha256sum root.json | cut -d' ' -f1)"
  # macOS: DIGEST="sha256:$(shasum -a 256 root.json | cut -d' ' -f1)"
  echo "$DIGEST"   # must equal the pinned digest above
  prufyx db verify cncf-projects.tar --profile cncf-projects \
    --bootstrap-root root.json --bootstrap-root-digest "$DIGEST"
  ```

  `db verify` exits `15` (`KNOWLEDGE_CAPABILITY_MISMATCH`) when your build
  cannot read the feed package, for example because the package is made for a
  newer release; the root and signatures are then not the problem (see
  `knowledge-updates.md`). The root file's digest (the `sha256sum` result equals the pinned digest above) and the
  release `SHA256SUMS` check in section 1 still hold.
- Offline behaviour: checks never touch the network. With no store they use the
  embedded knowledge. If a default local store exists, the newer knowledge wins:
  the latest evidence review date of the store and of the embedded knowledge are
  compared per project and standard error names both dates and the one used; a
  store that is older for any asked project is not used. If the store's
  signed metadata has expired, the embedded knowledge is used with a warning
  (run `db update`). If the store is invalid, rolled back, not private, or has a
  stopped update or first import, the command stops with exit `3` and does not
  fall back silently. Run `db update` first: it finishes a stopped update,
  replaces a database made by another prufyx version, and refuses a damaged
  one. Or pass `--knowledge=embedded`. Only if `db update` cannot repair it,
  remove the store directory named in the message. That deletes the database
  and the protection against older knowledge, so an older signed package is
  accepted again: do it only for a database you made yourself with `db update`
  on this machine, and keep a copy first if you are unsure where it came from.
- `scan` and `check cncf` never refresh anything on their own. Details and
  exact flags: [knowledge updates](knowledge-updates.md).

## 7. Limits

- `scan` does not read a live cluster, stored versions or admission behaviour.
  It reads component configuration only in the places that
  [removed things](scan.md#removed-things-other-than-api-versions) lists. It
  does not observe node version skew (unless you declare kubelet versions).
  It evaluates custom resources only for the projects whose reviewed
  custom-resource version knowledge covers the upgrade; a custom resource of
  any other group is not evaluated.
- Apps with no reviewed path policy are planned as one hop; an upgrade that
  skips release lines then stays unchecked (`NO_REVIEWED_PATH_POLICY`).
- Many projects have rules for exact version pairs only. A pair with no rule is
  `UNKNOWN`. A catalogued project is not tested coverage.
- "Catalogued" and "decided" are different counts: far fewer upgrades are
  decided for the whole release-line pair (A or B) than projects are
  catalogued, and some decided upgrades come from attestations that list no
  rule and so can never answer `BLOCKED`. The generated block in the
  [README](../../README.md#coverage) has the current figures and that split.
- Community-catalog projects are mostly not scannable. For those without data
  in the embedded knowledge `scan` and `plan` answer `UNKNOWN` (exit `11`), and
  `check cncf --custom-resources` refuses them with exit `2`. The
  README block counts the ones that are accepted. Scanning the rest remains
  planned. Since beta.1, a scan reports a project whose target holds rules
  this build cannot evaluate with the gap `PROJECT_NOT_IN_KNOWLEDGE` instead
  of failing.
- Patch-only upgrades within one release line are not evaluated for removals.
- Prufyx infers what you did not declare as `scan` reads the current version of
  a project from the labels of its workloads when none is declared (it says so
  in the notes); a label counts only when the image of a regular container of
  the same pod template agrees with it. It does not prove migration
  completion, runtime compatibility, availability, data safety or security.
- Of the `prufyx` commands only `assess` touches a cluster, and only if you run
  it, read-only through kubectl. The separate program `prufyx-collector` reads
  one too, also only if you run it.

## Report a wrong answer

A wrong answer is: `PASS` when upstream says the upgrade breaks, `BLOCKED` with
a wrong or missing fix, or `UNKNOWN` where reviewed upstream evidence clearly
decides. Send:

1. the command line and `prufyx version`;
2. the verdict, exit code and the reason lines;
3. the upstream document or source line that shows the right answer;
4. a **minimized, anonymised** input (only the keys involved).

Never include customer configuration, cluster snapshots, secrets or credentials.
Open an issue at https://github.com/prufyx/prufyx/issues using the template
"Beta wrong answer". For evidence about a rule use "Propose a project or
transition" or "Upstream evidence contribution"; for a missing project use
"Suggest a public project source". Report security issues privately, as described in [SECURITY.md](../../SECURITY.md).
To propose a rule yourself, see the [rule contribution guide](contributing-rules.md)
and [CONTRIBUTING.md](../../CONTRIBUTING.md).
