# Exit codes

One table for every `prufyx` command that gives a verdict. Read it before you
wire a command into CI.

## The one thing to know

`prufyx scan` and `prufyx check ...` both exit `0` on a pass, but the pass is
not the same size:

- `scan` exit `0` means the declared scope is complete: every hop is covered
  and nothing is missing. This holds unless you pass `scan --fail-on blocked`
  or `--fail-on none`, which can report a non-pass verdict as exit `0` (see
  "`scan --fail-on`" below); the default, `--fail-on unknown`, keeps it.
- `check` exit `0` means **the reviewed rules this check evaluated for that
  exact pair passed** (one or a few rules, for example one setting in one
  file). It says
  nothing about the rest of the upgrade, and the report says so
  (the headline `PASS` and the `Whole upgrade: not proven` line).

A CI step that treats every `0` as "safe to upgrade" misreads a `check` pass.
**In CI, always add `--strict-exit` to `check`** (below): the scoped pass then
exits `14`, and every other code needs a human decision. Without the flag the
exit codes, output and replay reports are unchanged, and a `check` that exits
`0` prints one line on standard error as a reminder:
`prufyx: note: scoped PASS (exit 0): whole-upgrade compatibility is UNKNOWN; use --strict-exit in CI`.

Making `--strict-exit` the default is proposed for a later minor release; until
then the flag is opt-in.

## Table

| Exit | `scan` | `check` (default) | `check --strict-exit` |
| --- | --- | --- | --- |
| `0` | `PASS FOR THE DECLARED SCOPE`: scope complete (with `--fail-on blocked` or `none`: also an undecided or blocked scan, see below) | scoped `PASS`: the checked rules passed, nothing more | not used for a result (only help output exits `0`) |
| `14` | not used | not used | scoped `PASS`: the checked rules passed, nothing more |
| `10` | `BLOCKED` | scoped `BLOCKED` or `FAIL` | same |
| `11` | not every area checked | `UNKNOWN`, `ATTENTION`, or stale evidence in `check batch` | same |
| `12` | not used | `check batch --exit-mode detailed` only: stale evidence | same |
| `13` | not used | `check batch --exit-mode detailed` only: evaluation clock before review time | same |
| `15` | `--knowledge-db` database too new for this prufyx (see below) | same (`check cncf --knowledge-db`; `plan --knowledge-db` follows `scan`; `check batch --knowledge-db` still exits `3`, also for a package that carries the listed changelog family and is read by a build that does not know the family) | same |
| `2` | command line or input not accepted | same | same |
| `3` | knowledge or input integrity failure | same | same |

For a Kubernetes step `check` never exits `0` while the kubelet version skew is
not stated, with the built-in and with signed knowledge alike:
`check cncf --input` and `check batch` need the skew fact in the input, and
`check cncf --component-config` needs `minimumKubeletVersion`.
`check cncf --project kubernetes --native-resource` takes no kubelet version,
so it answers `11` where its rules pass, and names `prufyx scan` with
`--kubelet-version-min` and `--kubelet-version-max`; a blocker is still `10`.

Exit `15` means the signed knowledge cannot be used by this prufyx: it is too new, or
(reason `KNOWLEDGE_CAPABILITY_MISMATCH`) it was built for a different engine
capability than this prufyx. Upgrade prufyx, or wait for the feed to be
republished if this prufyx is the newer side.

- `prufyx db update` and `prufyx db import`: the package was not installed, and
  `scan` and `check` use what they used before. The exception is a database
  with a stopped update or a stopped first import (`prufyx db status` says
  `RECOVERY_REQUIRED`): `scan` and `check` that use it are refused (exit `3`)
  until the import is finished or replaced; `prufyx db status` says how.
  `--knowledge=embedded` uses the knowledge built into the program meanwhile.
  `db update` says which of the two it found; `db import` does not read the
  database, so it claims nothing about it and points to `prufyx db status`.
- `prufyx db verify` reads no database and changes nothing.
- `scan` and `check cncf` with an explicit `--knowledge-db` holding a too-new
  database: nothing was evaluated and the embedded knowledge was not used (an
  invalid or tampered database is still exit `3`). Upgrade prufyx or drop
  `--knowledge-db`.

Without `--knowledge-db`, a too-new database in the default store is not used:
`scan` and `check cncf` answer from the embedded knowledge, with a warning. The
table in [knowledge-updates.md](knowledge-updates.md#automatic-use-of-the-local-database)
shows what each state of the database does.

While a too-new refusal lasts you get no renewals or withdrawals, so an older
answer, including a `PASS`, may be wrong: see "What you miss while refused" in
[knowledge-updates.md](knowledge-updates.md).

Rank when several apply: `3` and `2` stop the command; otherwise blocked
(`10`), then not checked (`11`), then pass.

## `scan --fail-on`

`prufyx scan --fail-on unknown|blocked|none` changes only the process exit
code, never the report or its verdict. `unknown` is the default and is the
table above.

| `--fail-on` | verdict `BLOCKED` | verdict `UNKNOWN` (not every area checked) |
| --- | --- | --- |
| `unknown` (default) | `10` | `11` |
| `blocked` | `10` | `0`, except `11` when manifests use an API version the target does not serve or something else it removed, or when nothing of the input was read or checked |
| `none` | `0`, except `10` when manifests use an API version the target does not serve or something else it removed | `0`, except `11` for the same case |

Nothing read is never a green check. When nothing of the input was read or
checked, `--fail-on blocked` keeps exit `11`; only `none` reports it as exit
`0`. A Kubernetes API object of the input counts as checked only on positive
evidence: the served-API list of the target line names its `apiVersion` and
`kind`, a reviewed removal matches it, or, for a custom resource, the report
lists it as evaluated. When there is no usable served list for the target line, the report
says the manifests cannot be checked against it, and objects no removal matches
do not count, even though the removal table was compared.

Chart values and custom resources usually count only when you declare them
complete: `--helm-values-complete` for the values of a declared chart,
`--resource-scope-complete` for custom resources (or the same declaration in
`prufyx.yaml`). Without it, a rule or line review that found nothing to block may
decide nothing, so an input of only those is nothing checked.

Nothing is checked when the files hold only unrendered templates, only files under
other names, hidden directories or symlinks, only documents that are not
Kubernetes objects, only files a client or a component reads from disk (a
kustomization, a kubeconfig, a component configuration), or only custom
resources that no check covers; and when no targeted component is checked at
all. A check that runs over no object of the input (a custom-resource target
with none of its objects) and a chart rule that decides nothing about the
values do not count. The JSON report then has
`summary.nothingChecked: true`, and `scan` prints on standard error:
`prufyx: note: nothing of the input was checked, so --fail-on blocked keeps exit 11; only --fail-on none reports it as exit 0. Custom resources and chart values usually count only when declared complete (--resource-scope-complete, --helm-values-complete, or prufyx.yaml); declare only what is true`.
An input in which some documents were read and checked and others were not is
not this case: the others are named under NOT CHECKED (a template document among
them keeps exit `11` all the same, see below). An input with no document at all
(an empty directory) is refused with exit `2`, as before.

- Exit `0` with `--fail-on blocked` or `none` can be a blocked or undecided
  scan, so it is **not** a pass. Whenever the flag changes a non-zero verdict
  code, `scan` prints one line to standard error:
  `prufyx: note: verdict UNKNOWN (exit 11) reported as exit 0 by --fail-on blocked; this is not a PASS`.
  Read the headline of the report for the verdict.
- A report with a gap `API_VERSION_NOT_SERVED` (manifests use an API version
  the target no longer serves, for example `batch/v1beta1` CronJob before 1.25)
  keeps its verdict exit code under every `--fail-on` value. This is the same
  gap the GitHub Action fails on.
- A report with a gap `REMOVED_IN_TARGET` (the manifests use something else the
  target removed, see [scan.md](scan.md#removed-things-other-than-api-versions))
  keeps its exit code in the same way.
- So does a report that blocks on a removed option or feature gate that the
  component was seen to refuse (rule ids `kubernetes.removed-flag.*` and
  `kubernetes.removed-feature-gate.*`): it exits `10` under every value.
- `--fail-on blocked` also keeps exit `11` when a template document or file was
  not read (`summary.unrenderedDocuments`). A partly read one (literal
  `apiVersion` and `kind`, removed-API check only) is not counted and does not
  change the exit code; the verdict stays `UNKNOWN`. It is not counted as
  checked: an input of only partly read documents is nothing checked and keeps
  exit `11` (see above).
- Usage (`2`) and integrity (`3`) errors are never changed.

## `compare`

Both forms of `prufyx compare` answer `BLOCKED` or `UNKNOWN`, never a pass.

| Exit | `compare` |
| --- | --- |
| `0` | a verdict that `--fail-on` lowered, or (`--before`/`--after` only) a change with no upgrade step and no API version the target does not serve |
| `10` | `BLOCKED` |
| `11` | `UNKNOWN`, also when something was not compared |
| `2` | command line or input not accepted |
| `3` | knowledge or input integrity failure |

`--fail-on unknown` is the default. `blocked` turns the `UNKNOWN` of a comparison
into `0`; `none` also turns `BLOCKED` into `0`. When the new side uses an API
version the target does not serve, the verdict's code stays under every value.
For `--before`/`--after`, when something was there to compare and was not, or a
changed file was not covered by the step, only `none` gives `0`. A lowered
verdict prints a note on standard error: it is not a pass.

## `--strict-exit`

```sh
prufyx check cert-manager-values --from 1.20.3 --to 1.21.1 --values values.json --strict-exit
echo $?   # 14 when the checked rules passed, 10 when one blocked, 11 when unknown
```

- Accepted by every `prufyx check` route (`batch`, `cncf`, `project`,
  `cert-manager-values`, `prometheus-mode`, `spiffe-x509-svid`,
  `cloudevents-structured-json`, `tikv-gcp-v2-wif-backup`), anywhere after
  `check`. `--strict-exit=false` is the default.
- It changes one thing: a result that would exit `0` exits `14`. Standard
  output, JSON and replay reports are byte-identical to the run without the
  flag, so a report produced with it replays without it.
- On exit `14` it prints one line to standard error:
  `prufyx: note: scoped PASS: exit 14 (--strict-exit); this is not a complete PASS, see cli/docs/exit-codes.md`.
- With the flag, `check` never exits `0` for a result. Help output
  (`prufyx check --help`) still exits `0`.
- `scan` does not take the flag: with the default `--fail-on unknown` its `0`
  already means a complete scope, and `prufyx scan --strict-exit` is refused
  with exit `2`.

In a shell step that should pass on a scoped PASS but fail on anything else:

```sh
prufyx check ... --strict-exit; rc=$?
[ "$rc" -eq 14 ] || exit "$rc"
```

Other commands (`version`, `catalog`, `prepare`, `db`) exit `0` on
success, `2` for input not accepted and `3` for an integrity failure. Three
more codes exist for them:

- `prepare` exits `11` when the preparation is unresolved.
- `db status` exits `11` when no verified database is selected (with `--format
  human` and `--format json` alike) and when the selected database is not
  current.
- `db update` exits `12` when the feed serves a package older than the one
  installed (reported as `FEED_BEHIND`): nothing was changed, retry later. See
  [knowledge-updates.md](knowledge-updates.md).
- `db update`, `db import` and `db verify` exit `15` for a package this prufyx
  cannot read (see the text on exit `15` above).

`assess` with `--scope-input` exits with the scope aggregate: `0` for
`SCOPE_COMPLETE_PASS`, `10` for `BLOCKED`, `11` for `UNKNOWN` (also when the
scope assessment and the aggregate disagree). Without `--scope-input` the
aggregate is a stated-limitation `UNKNOWN` and it exits `0`, with a note on
standard error that this is not a pass. Partial collection exits `6`; `2` and
`3` are as above.
