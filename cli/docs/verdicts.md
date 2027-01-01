# What the verdicts mean

One page for every answer Prufyx prints. The exit codes are the same ones as in
[exit-codes.md](exit-codes.md); if the two ever disagree, that table is the
reference.

Two rules hold everywhere:

- **`UNKNOWN` is never a pass.** It means the evidence did not decide the
  question. Prufyx does not turn a missing fact into `PASS`.
- **A pass is always about a scope.** No command certifies a whole upgrade as
  safe. `check` says so in its `Whole upgrade: not proven` line; `scan` says so in its
  `Scope limits:` line.

## At a glance

| You see | Command | Exit | Short meaning |
| --- | --- | --- | --- |
| `PASS FOR THE DECLARED SCOPE` | `scan` | `0` | Every hop is covered and nothing is missing. |
| scoped `PASS` | `check` | `0` (`14` with `--strict-exit`) | The rules this check evaluated for that exact pair passed. Nothing more. |
| `BLOCKED` | `scan`, `check` | `10` | A reviewed rule matched your input. Fix it before upgrading. |
| `UNKNOWN` (also `ATTENTION`, `NOT CHECKED`) | `scan`, `check` | `11` | The evidence did not decide. Not a pass. |
| `prufyx: ...` on standard error | any | `2` | The command line or an input was not accepted. |
| `prufyx: KNOWLEDGE INTEGRITY FAILURE` or another integrity error | any | `3` | The built-in knowledge, the `--knowledge-db` database or an input failed verification. |

`check batch --exit-mode detailed` also uses `12` (stale evidence) and `13`
(evaluation clock before review time); see [exit-codes.md](exit-codes.md).

When several apply, `3` and `2` stop the command; otherwise blocked (`10`),
then not checked (`11`), then pass.

## PASS FOR THE DECLARED SCOPE (`scan`, exit 0)

- **Means:** every hop of the upgrade you declared is covered by reviewed
  records, and nothing is missing.
- **Does not mean:** the upgrade is safe. `scan` reads only the manifests you
  give it; it does not look at a live cluster, custom resources, stored
  versions, admission or component configuration, or node version skew.
- **Headline:** the headline names the scope: `PASS FOR THE DECLARED SCOPE
  (Kubernetes API versions in the supplied manifests only; not a whole-upgrade
  pass)`. Documents of custom resources or other kinds outside the Kubernetes
  API groups are listed under "Scope limits" (JSON field `omissions`) as not
  evaluated. They do not turn the answer into UNKNOWN when at least one object
  of a Kubernetes API group was evaluated. When the input holds none, a
  Kubernetes upgrade is `UNKNOWN` (exit `11`): "no object of the Kubernetes API
  groups in the input; add the manifests of your workloads". With a blocker
  elsewhere in the same scan the exit is `10`.
- **Today:** with the knowledge built into this source tree `scan` cannot reach
  this answer yet (the reviewed records it needs are not shipped; see the
  [README](../../README.md#what-scan-covers-today)).
- **Do:** treat it as one input to your own upgrade review.

Exit `0` from `scan --fail-on blocked` or `--fail-on none` is not this answer.
It can be a blocked or undecided scan; the report headline shows which.

## Scoped PASS (`check`, exit 0 or 14)

- **Means:** the reviewed rules this check evaluated for that exact version
  pair, on that input, passed. It can be one rule (one setting in one file) or
  a few. A Kubernetes step is a scoped PASS only when the kubelet version skew
  is stated (see [exit codes](exit-codes.md)).
- **Does not mean:** the rest of the upgrade is fine. The report keeps
  `Whole upgrade: not proven` next to it, always.
- **Do:** in CI add `--strict-exit`, so a scoped pass exits `14` and cannot be
  read as a complete pass.
- **Kubernetes `--native-resource`:** it takes no kubelet version, so it is
  never a scoped PASS: where its rules pass it exits `11` and names
  `prufyx scan`. In addition, a resource at an API version the target
  does not serve (removed, alpha, not in the reviewed served-API list of the
  target line, or an `apiVersion` that is not a clean lowercase
  `group/version`) is never a scoped PASS. The check exits `11` (UNKNOWN), with
  or without `--strict-exit`, and names the object types.
  - A valid `apps/v1` object also exits `11` when the target line has no
    current reviewed served-API list, as `prufyx scan` does.
  - An input with no object of the Kubernetes API groups (custom resources
    only, also inside a `List`) is not a scoped PASS either: nothing was
    evaluated. The check exits `11` (it exited `0`, or `14` with
    `--strict-exit`, before), lists no passed rule and names the next step "no
    object of the Kubernetes API groups in the input; add the manifests of your
    workloads". With a blocker the exit stays `10`. An input with at least one
    Kubernetes object is unchanged.
  - `--format json` keeps the per-claim statuses, but the result is UNKNOWN:
    consumers must honour the exit code and the `apiVersionGaps` list, not
    only the claim statuses. The same holds for the `--knowledge-db` and
    `--replay-report` routes, which judge the served list at the report's own
    evaluation time, not the wall clock.
  - Only `--native-resource` and `prufyx scan` apply this check. The two-step
    route (`prepare cncf`, then `check cncf --input`) has no raw resources and
    does not; this is a known limit.

## BLOCKED (exit 10)

- **Means:** your input matches a reviewed, pinned source condition that the
  target release enforces, such as a removed API or flag. The report names the
  object (`scan`: file, line, kind and name), the fix, and cites the upstream
  source it relies on (`scan`: with `--verbose`).
- **Does not mean:** that fixing it makes the upgrade safe. Other things may
  still be undecided.
- **Do:** apply the fix shown after `fix:` (`scan`, and under each rule in `check`),
  then run the same command again.

## UNKNOWN (exit 11)

- **Means:** Prufyx could not decide. Typical causes: a declaration is missing
  (see [declarations.md](declarations.md)), the version pair or a release
  boundary is outside what was reviewed, or a fact the rule needs is not in the
  input. `scan` lists every cause under `NOT CHECKED`; `check` prints each
  undecided rule with a `to decide:` action (the reason code is behind `-v`).
  A step that breaks an upstream upgrade order limit in
  [our list](../internal/constraintengine/order_limits_data.go), goes back to an older
  release of a listed project, or names a version that its list of releases does
  not hold, is never a PASS; the action names the limit and its source. For a
  project without a limit in the list, the order of versions is not checked. The
  list includes the oldest source upstream names for etcd 3.6 and 3.7, Harbor
  2.15 and 2.16, Contour 1.20 and 1.24, and Ceph 18.2, 19.2 and 20.2.
  A step on which a failure is known that no rule reads is never a PASS either,
  and where a rule would have passed it, the action says `upgrade not confirmed`
  with its source:
  - Volcano into 1.14 or 1.15, and KubeMod into 0.19: applying the release
    manifests over an older install can fail on a Job that cannot be changed.
  - Strimzi into 1.0: `status.storedVersions` is not checked, and 1.0.0 removes
    a version that earlier releases stored.
  - KEDA into 2.18: the `type` setting of the cpu and memory scaler triggers is
    refused from 2.18.0 (use `metricType`), and no check reads the triggers. A
    rule that would pass such a step says this, also where no trigger uses the
    setting. Where no rule would pass it (for example `check cncf` from 2.17 to
    2.18, or a chart step with no chart rule), the answer may not name it. A
    step of the `keda` chart from `https://kedacore.github.io/charts` is read by
    the chart versions, whose minor line is that of KEDA.

  A chart version is not the release such a matter is about, so for a component
  in this list a chart rule that would pass reads UNKNOWN, whatever the chart
  versions are. The `keda` chart above is the one exception.

  This is a short list of what was seen, not a check of every project.
- **Does not mean:** the upgrade is fine, and does not mean it is broken. It
  means the evidence did not decide, so the answer is "do not assume".
- **Do:** read the `to decide:` line or the `NOT CHECKED` entries. Add a missing
  declaration only if it is true. If the pair itself is not reviewed, check each
  minor step on its own, or check by hand.

`check` can also print `ATTENTION` (also exit `11`): a finding that is not a
block but needs a person to look at it (for example a removed cert-manager
value with `--schema-validation disabled`, which the target templates ignore).
It is not a pass.

## NOT CHECKED (`scan`)

A section of the `scan` report that lists each area the scan could not decide
and what to do about it. Any entry here makes the answer at best `UNKNOWN`
(exit `11`); with a blocker present the headline stays `BLOCKED` (exit `10`)
and the entries are still listed.

## Whole-upgrade status

- `check` prints a `Whole upgrade: not proven` line after the findings (`-v`
  adds `aggregate UNKNOWN (whole-upgrade compatibility: UNKNOWN)` and
  `network used: false`). It is `UNKNOWN` even next to a
  scoped `PASS` or a `BLOCKED` result, because the checked rules are a part of
  the upgrade, not all of it.
- `scan` prints `Scope limits:` and the count of areas not checked.
- In JSON, `check cncf` and `check project` write the same status as `assessment`, `check batch` as `aggregateCategory`, and `check prometheus-mode` and `assess` as `aggregate`; the JSON of `scan` has no such field.

## Errors (exit 2 and 3)

- `2`: the command line, a flag value or an input file was not accepted (for
  example a file readable by other users for a `check` command, or a flag in
  the wrong place). Nothing was evaluated; fix the call and run it again.
- `3`: integrity failure of the built-in knowledge, of the database given with
  `--knowledge-db`, or of an input. Prufyx does not fall back to other
  knowledge silently. Do not use the result.
