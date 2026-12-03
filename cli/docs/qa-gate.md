# Batch QA gate

`scripts/qa-auto/batch_gate.sh HEAD BASE` compares an exact data-only head with
its base. A green result requires a successful runner and a summary bound to
that invocation, head and base. A timeout or failed runner stays inconclusive
even if it wrote a zero-error summary first.

Each required changed rule needs its own reachable control. A blocked exit
counts only when the report names that rule in one `BLOCKED` claim with current
or pinned evidence; a withdrawn rule needs its own supported withdrawn `UNKNOWN`
claim. Missing, malformed, stale or unrelated claims leave the gate inconclusive,
even when another rule's control succeeds.

The CRD inventory helper buffers the entire input before emitting results. A
`List` document, repeated definition or malformed CRD refuses the inventory,
including any earlier valid definitions. Unsupported input cannot prove absence.
Like the extractor, the helper treats a mapping that is not a
`CustomResourceDefinition` and not in the `apiextensions.k8s.io` group as another
object, even when it has no `kind`: a definition damaged in that way is not
detected.

The CRD and Kubernetes oracles compare each removed group/version/kind with
its synthetic object's removal-rule finding in the same component. A scoped
family PASS is wrong when that family's input contains a removed object, including under an
aggregate UNKNOWN or BLOCKED. Unrelated findings cannot cover a missing object.
UNKNOWN without the expected finding is a mismatch, never evidence of safety.
Historical mismatch baselines cannot waive mismatches in a publication gate.
Persistent review and rules allow-lists apply only to diagnostic runs. Batch mode
ignores them, so an actual failure remains in publication totals.

## Gate base

The base is not a free choice. For every form (explicit head with or without a
base, `--trust-operator`, `--poll`) the gate reads the tip of exactly
`refs/heads/main`, fetches the full history of main and the head into a new
repository, and runs only when the base is the single merge base of head and
tip, is that tip itself, and differs from the head. A head behind main must be
rebased first. A failed lookup, fetch or Git command, a main that moved between
lookup and fetch, a shallow source, no or several merge bases, or any other
base ends with exit 3: no run, no record, no fallback. The record stores the
tip read before the run. On the next poll a green record stays green only while
that tip is still the tip of main and equals its base; otherwise, or when the
tip cannot be read, it becomes `STALE`. A `run.sh` call with `QA_BASE` set
directly is a diagnostic and writes no gate record.

## Removed targets

Every CRD version target present at the base
(`cli/internal/extract/crdversions/target-*.json`) must be a regular file with
mode 100644 at the same path at the head. A deletion, rename, mode change,
symlink or directory in its place is refused, whether or not the changed list
names it; a signed batch or `QA_GATE_REPOS` does not admit it. There is
currently no route that admits removing a target through this gate. A changed
target that cannot be read at the head is refused, not treated as deleted.

## Target repositories

A target names the repositories the CRD oracle clones: `target.repo` and, when
present, `target.remote.repo`. A base target keeps both: changing, adding or
removing either is refused, and a signed batch or `QA_GATE_REPOS` does not admit
it. A new target may use a repository that a base target already uses in the same
role (primary for primary, remote for remote), one listed in `QA_GATE_REPOS`, or
one covered by a signed onboarding batch that lists the target's exact bytes.
Each refusal names every uncovered repository of the target.

## Strict target files

The gate scripts read target files only through `target_json.py`, so that they
and the Go extractor cannot read different targets from the same bytes: UTF-8
without a byte-order mark, at most 2 MiB, ASCII keys, no two keys equal in lower
case, no unpaired surrogate, no number, and only the known keys with their types.
A new field of the Go target structure is refused until it is listed there. Every
base target must load, or the gate refuses.

The CRD oracle loads the checkout's target file before any clone; a frozen batch
binding is refused when its target or the digest of the file's bytes differs, or
the digest is missing. A project clone, cached or just made, is used only when its
origin is exactly `https://github.com/<repo>.git`, also by the kind probe; a
remote clone is held to its declared repository in the same way. A reviewed
repository change, or a host Git rule that rewrites that URL, therefore errors
until the cached clone or the rule is corrected by hand.

## Sandbox and run directory

Gate mode refuses an unset or blank `QA_RUNBOX` before it builds or runs
anything, and `target_repos.py --maintainer` requires a non-blank `--runner`.
`run.sh` refuses a run directory that already exists.

## Installing the runtime

Install every script of `scripts/qa-auto/` together; `crd_inventory.py` is
required by `target_repos.py` and `qa_batch_scope.py`, and `target_json.py` by
every script that reads a target. Installing changes the oracle digest, which
resets the stored rise baselines. Green records written by
an earlier runtime were made under a weaker base rule: when installing, remove
the green records in `$QA_STATE/gate/` or mark them `STALE`, then gate those
heads again.

## Verdicts and scope

Failed Git reads, incomplete YAML, missing requested release lines and invalid
scan responses fail closed. A read document count is insufficient when any
document was omitted, templated or unparseable. The gate
intentionally omits kind probes; this omission does not validate live behavior.

Both removal oracles declare `prufyx.io/qa-scope/v2` before candidate scans.
The `kubernetes-api-removals-v2` and `crd-removals-v1` inventories record every
requested, executed, omitted and excluded target, required targets, and their
head, base and invocation identity. The summary and gate require both bound
inventories. Older Kubernetes-only receipts cannot validate this scope.

Kubernetes plan checks use a companion scan of the same synthetic file and exact
range. Its complete intake and matching input digest are required. Each expected
removal must have an exact object/removal-rule finding in that scan at the same
hop, and that rule must appear in the plan stage. Each stage must have a known
verdict matching its expected removals and no gaps or unsupported findings.
An UNKNOWN stage, including one without expected removals, an empty stage list,
a missing finding or incomplete input stays erroneous and omitted from executed
plan scope. Release-line endpoints and explicit patch-zero endpoints identify
the same requested minor hop.

Kubernetes range scans retain alpha objects and aggregate checks. Unsupported
single-alpha probes have explicit exclusions. A swagger HTTP 404 is insufficient
to exclude a version: a bounded lookup of the fixed official Kubernetes Git
repository must succeed, report the requested release ref absent, and report
the preceding release ref present with a valid Git object ID. Only then may targets
depending on that unavailable version be excluded before execution. Requested
maximum versions remain in the inventory. Timeout, HTTP 503, malformed JSON,
existing refs or failed/ambiguous ref lookups remain errors. Consecutive future
versions without a published preceding ref conservatively remain errors.

CRD inventories retain selected projects, release-line pairs and exact tag
pairs. All source plans are read before scans. Failed source reads leave their
requests in the omitted inventory. A complete served-set read proving an empty
source produces an explicit exclusion and next bounded test. Every exclusion
identifies missing evidence and a next test; it supplies no PASS claim.

Required targets are derived from the exact base/head data diff before scans.
Unreadable or ambiguous data makes every single-object target required.
In batch mode every selected CRD project and pair is conservatively required;
an excluded empty-source pair therefore remains an error for publication.
`QA_REQUIRED_TARGETS` may name a JSON list of additional target identifiers;
`QA_REQUIRED_CRD_TARGETS` adds CRD requirements. Neither can remove inferred
requirements. A required excluded or unrequested target, incomplete inventory,
changed declaration or stale identity makes the gate inconclusive.
In batch mode `QA_PROJECTS` can only add CRD projects to the inferred scope; a
full selection stays full. Changed rule IDs determine rules scope independently
of that diagnostic filter.

The entrypoint regression controls use synthetic upstream responses and scan
reports. The paired `run.sh` admission test stubs trusted build/oracle companions
while testing the actual data-only guard. These controls prove harness behavior;
they do not establish product compatibility or sandbox runtime fidelity.
