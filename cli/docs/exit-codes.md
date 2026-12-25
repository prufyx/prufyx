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
capability than this prufyx. For `prufyx db update`, `prufyx db import` and
`prufyx db verify` nothing was changed; the current database and the embedded
knowledge stay in use. For `scan` and `check cncf` with an explicit
`--knowledge-db` holding a too-new database, nothing was evaluated and the
embedded knowledge was not used (an invalid or tampered database is still exit
`3`). Upgrade prufyx, drop `--knowledge-db`, or wait for the feed to be republished
if this prufyx is the newer side.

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
| `blocked` | `10` | `0`, except `11` when manifests use an API version the target does not serve |
| `none` | `0`, except `10` when manifests use an API version the target does not serve | `0`, except `11` for the same case |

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
success, `2` for input not accepted and `3` for an integrity failure.

`assess` with `--scope-input` exits with the scope aggregate: `0` for
`SCOPE_COMPLETE_PASS`, `10` for `BLOCKED`, `11` for `UNKNOWN` (also when the
scope assessment and the aggregate disagree). Without `--scope-input` the
aggregate is a stated-limitation `UNKNOWN` and it exits `0`, with a note on
standard error that this is not a pass. Partial collection exits `6`; `2` and
`3` are as above.
