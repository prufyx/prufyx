# The "tested in kind" record

A record is a small, display-only JSON document. It says one thing: this exact
claim list ran against this exact pinned install on a kind cluster, and the
cluster's API server answered as the claims said.

It is checked by the package `cli/internal/maintainer/recordcheck`, which has no
dependency on any other package of this repository.

## What a record is, and is not

- It is its own document type. It is not a rule, not a basis, and never counts
  as required, verified or applicable evidence.
- It is display only. It is never an input of a decision. It never sets a
  tests-required flag. It can neither raise nor lower an answer, a headline, a
  grade, a count or an exit code.
- It never says that an upgrade is safe, and it is never production fidelity.
  The surface is the kind backend: the definitions of custom resources are
  installed in the API server; there are no controllers, no webhooks, no
  workloads, no data plane. The fidelity budget of every record says so (below).
- It carries no field that could hold a verdict on an upgrade, a blocker, a
  grade, an exit code, a decision or a capability. The schema is closed: a new
  field needs a new owner decision, and the checker refuses any key named like
  one at any depth, in any case.
- Only claims confirmed by execution are in a record. A refuted claim never
  becomes a record and never becomes a blocker (see Holds).

## The check

`Verify(record, firstRun, secondRun, pins)` returns one of three typed verdicts,
each with a closed reason code and no input text:

| Outcome | Meaning |
| --- | --- |
| Admit | the record may be published as a display-only side document |
| Hold | a human decides; nothing is published; nothing is written as a blocker |
| Refuse | invalid; nothing is published |

The zero value of the verdict is Refuse.

### What the checker re-derives

The inputs are the record bytes, two kind-val result files (schema
`prufyx.io/kind-val-results/v2`) and the pins. The pins are supplied by the
caller from pinned public bytes. Nothing in a pin is read from a result file.

1. **Strict decoding.** The record is one JSON value in valid UTF-8, at most
   1 MiB and 48 levels deep, with no repeated key and no two keys that differ
   only in case (anywhere in the document), no unknown field, and no
   decision-carrying field. Its bytes must equal the one canonical form: keys
   sorted, compact, no escapes beyond the standard encoder, exactly one
   trailing newline, an empty list written as `[]` and never `null`.
2. **Record digest.** `recordDigest` is the hex sha256 of the canonical bytes
   with `recordDigest` set to the empty string. It is recomputed and compared.
3. **Both runs are v2 results.** Version 1 results, any other schema, a result
   file with a repeated or case-variant key, or a malformed field is refused.
   Free server text (`detail`, `evidence`, `install_error`, `apply_ladder`,
   finding messages) is never read into a field and so cannot reach a record.
4. **Independence.** The two files differ and come from two distinct runner
   identities. The record carries the sha256 of both files, sorted.
5. **Refuted is a hold.** A refuted claim in either run is a Hold that names the
   claims by display id (and counts refuting claims that are not in the pinned
   list). Both runs must first parse as well-formed v2 results; a malformed run,
   including a refuting claim with a reason outside the closed list, is a
   Refuse, not a Hold. The Hold is taken before the independence, claim-list and
   pin checks, so it is a stop signal for a human, not evidence that a claim is
   refuted.
6. **Pinned claim list.** The claims of each run are exactly the pinned list
   (id and kind). The claim list digest is recomputed from the pinned entries
   and compared with the record's `claimListSha256`.
7. **Pinned binary and node images.** Each run reports the pinned release
   binary digest, exactly the pinned lines, and for each line the node image
   digest the caller pinned. The digests in the record are recomputed from the
   pins, not taken from either run. Any drift is a Hold.
8. **Equal runs.** The two runs are equal on a canonical projection: per claim
   id, kind, verdict, reason and node image digest; per line the server version
   and node image digest; the control results and control group summaries; the
   totals; the binary digest. The generation time, the log digest, the runner
   and the file digest are excluded. Any difference is a Hold.
9. **Complete controls.** The expected control set is expanded from the
   reviewed controls file for the lines of the run and the kinds of the pinned
   claims (a removal claim also needs the served-API controls). Both runs must
   report exactly those control ids and exactly those control groups with the
   same true and false counts; every control and every group is ok; every group
   has a true and a false control. A missing, added or failed control refuses.
10. **No findings.** No finding of high or medium severity (severities are the closed set HIGH, MEDIUM, INFO; any other word refuses), and zero high and
    medium totals.
11. **Every claim confirmed.** An undetermined or error verdict refuses.
12. **Record equals what was derived.** Pair, repo, commits, manifest digest,
    node image digests, tooling digests, lines, control group states, totals,
    results digests, attempts (2, or 4 with one retry pair), timestamps and the
    verdict list all equal the derived values. Claim ids are written as display
    ids, `claim-` and the first 32 hex digits of the sha256 of the real id, and
    the verdict list is rebuilt from the real claims through that function, so a
    list that is consistent with itself but names other claims does not match.
13. **Fidelity budget.** The budget must equal the constant below. It cannot be
    widened.

### Fidelity budget

| List | Content |
| --- | --- |
| reproduced | `crd-definitions-installed` |
| approximated | `kind-node-kubernetes-version` |
| stubbed | none |
| omitted | `controllers`, `conversion-webhooks`, `dataplane`, `provider-infrastructure`, `stored-objects`, `webhooks`, `workloads` |

The scope is `crd-definitions-only`, the backend is `kind`.

### Wording

The only sentence a record may be shown with is this template, byte for byte,
filled with the display id of the claim, the `from` version and the `to`
version:

```
API-server check in kind (definitions only; no controllers, webhooks, workloads): <claim>, <from> -> <to>; not production fidelity
```

It belongs in a detail section only, never in a headline, summary, grade, count
or exit code, and only for an exact `from` and `to` match: no line, range or
nearest version. `CheckWording` verifies a rendered sentence byte for byte.

### Holds

A Hold is for a human. It never produces a blocker. The reasons are a refuted
claim, a disagreement between the two runs, drift of a pinned value, and a cap
breach.

### Caps

Caps are constants of the format. `AdmitSet` applies them to one change:

- one active record per pair (project, from, to), with a leading `v` of `from`
  and `to` ignored;
- at most 25 records in one change;
- zero blockers.

Any member that is not admitted keeps the set from being admitted; an excess is
a Hold.

## Schema

Schema `prufyx.io/test-record/v3`, family `tested-in-kind`, backend `kind`,
state `confirmed`.

| Field | Content |
| --- | --- |
| `pair` | `project`, `from`, `to` (catalogue version strings) |
| `claimListSha256` | digest of the pinned claim list (below) |
| `subjects` | `repo`, `fromCommit`, `toCommit`, `manifestSha256`, `nodeImageDigests` (sorted, unique) |
| `tooling` | `prufyxSha256` (a signed release), `kindVersion`, `kindSha256`, `clusterConfigSha256`, `harnessSha256`, `projectionVersion` |
| `lines` | per release line: `line`, `serverVersion`, in ascending numeric order (major, then minor: 1.9 before 1.10); a line is `major.minor`, digits only, no leading zero, at most three digits each |
| `controls` | per control group: `kind`, `line`, `state` (always `ok`), sorted by kind, then by line in numeric order (an empty line first); `kind` is one of the claim kinds |
| `totals` | `confirmed`, `high` (0), `medium` (0) |
| `resultsSha256` | digests of both result files, sorted, distinct |
| `fidelityBudget` | the constant above |
| `scope` | `crd-definitions-only` |
| `verdicts` | per claim: `id` (display id), `kind`, `verdict` (always `confirmed-by-execution`), `nodeImageDigest`; sorted by id |
| `attempts` | 2, or 4 |
| `timestamps` | the generation times of the two result files; facts for display, not compared between runs |
| `recordDigest` | see above |

A project with no custom-resource claim in the list has no record: a run with
only Kubernetes claims is refused.

Claim list digest: the sha256 of the line `prufyx.io/claim-list/v2`, a newline,
and for each claim sorted by id the canonical JSON `{expect,id,kind,subject}`
followed by a newline. Harness digest: the sha256 of `prufyx.io/harness/v1`, a
newline, and for each path in sorted order the path, a zero byte, the sha256 of
the file and a newline.

## Golden vector

`cli/internal/maintainer/recordcheck/testdata/golden-v3.json` holds a synthetic
vector: the pins, the harness files, the claim list digest, two result files and
the record bytes. Every producer of records must reproduce the record, the claim
list digest and the harness digest from the same inputs.

## What the checker does not do

- It does not run anything. The second execution is done by the gate runner,
  started on the gate side on another box with other credentials, from the same
  pinned inputs. The checker only compares the two files. What the API server
  answered is covered only by that second run.
- It does not derive the pinned claim list, the node image pins, or the signed
  binary digest. The caller supplies them from pinned public bytes; the checker
  re-derives everything that follows from them.
- It does not decide whether a project, pair or repository is in the
  catalogue, and it does not apply a kill switch.
- It does not show anything. Display placement is the caller's duty.
- It never reads a result file, record or pin from disk and has no network or
  file access.
