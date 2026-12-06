# Generator backtest (report only)

`prufyx-maintainer target-draft backtest --manifest FILE --mirrors DIR --out DIR`

The backtest asks one question: does the draft generator, run offline on a
pinned local mirror, reproduce a reviewed target file byte for byte? It only
reports. It never fetches, never writes a target, and is not a merge gate.

## Manifest

`testdata/backtest-manifest.json` shows the shape (strict JSON, unknown
fields refused). `count` must equal the number of entries; shrinking it is a
manifest edit, never a flag. Each entry names a slug, tags, a mirror directory
name below `--mirrors`, an optional rules file, the reviewed target file
(`expected`) and the half to compare (`A` or `B`). Paths are relative to the
manifest directory and must stay inside it. A missing mirror is the typed stop
`mirror-missing`, never a skip.

Optional entry fields default to off: `multiPrefix` (internal; there is no
CLI flag, two prefixes in one run are the stop `tag-prefix-mixed`) and
`collapseDirectories` (`--collapse-directories`). The former
`deriveDuplicateSources`, `skipPatchFragments` and `escalateAny` keys no longer
exist and a manifest that carries them is refused. `oraclePaths` copies the reviewed target's
paths into `installPaths` (a directory entry as `dir/`); it is refused when the
entry's rules file already carries `installPaths` or `installSurface`.

`inferInstallPaths` lets the generator derive the
install directory itself; `checkInstallPathCopies` checks every definition file outside the
install paths (it needs installPaths, an `oraclePaths` run, or
`inferInstallPaths`; otherwise the generator stops). `inferInstallPaths` is a
harness error when the entry's rules file carries `installPaths`,
`installSurface`, `pathFilter` or exclusions, or when `oraclePaths` is also set
(the generator refuses inference with exclusions). An inference run is a
normal result: inference is a recipe, not an oracle, so `reproduced` counts in
`strict`, and `install-path-ambiguous`, `install-path-hides-crd` and
`install-path-copy-differs` are `typed-stop` entries (listed in `stops`, counted
in `stops=`). Seeds run on a reproduced inference entry like any other.

`escalate` (default off) makes the entry stop-driven: it runs first without
inference (the entry's own flags, for example `collapseDirectories`,
`deriveDuplicateSources`, `multiPrefix`, `checkInstallPathCopies`). Any result
of that plain run other than a listed stop (`reproduced`, `differs`, another
typed stop, ...) is the entry result with `escalated: false`. Only when the plain
run ends in any typed stop of the generator (not the harness's own
`mirror-missing`) does the harness run the entry again with
`inferInstallPaths` and `checkInstallPathCopies`; that second result is the entry
result with `escalated: true` and the plain stop code in `plainStop`. The
plain stops stay in `plainStops` and `plainStopSubjects`; `mirror-missing` is
the result as is. `escalate` is a harness error together with `oraclePaths`,
`inferInstallPaths`, or rules that carry `installPaths`, `installSurface`,
`pathFilter` or exclusions. An escalated reproduction counts in `strict` like
any inferred recipe (it is a recipe, not an oracle); seeds run on the final
result only. When at least one entry escalated, the per-entry line gains
` escalated=true plainStop=CODE` and the summary line gains ` escalated=N` after
`digest=`; `backtest.json` gains `escalated` only when N is above 0.

Identical copies (always on, no flag): when the rules carry no `installPaths`
and no `installSurface`, definition files with byte-identical content are one
source. The one whose path is first in byte order is read; the others are not
listed in the target and appear in the report as `identical-copy` decisions.
The window keeps only tags that read the same paths as the newest tag. Two
files that define the same group and kind and differ in any byte still end in
the stop `duplicate-crd`.
The path read is chosen by byte order only; it need not be the copy users
install. If the copies drift apart at a later tag, only a new `generate` run
with that tag stops (`duplicate-crd`); a difference limited to the schema or
storage flag of a copy that is not read is not detected by derive or
`verify-pr`.

Patch fragment handling (always on, no flag) sets aside
kustomize patch fragments as non-install, non-definition files. A fragment is
only a file whose own content has the extractor's patch-fragment shape (strictly
decoded `CustomResourceDefinition` documents of `apiextensions.k8s.io/v1` or
`v1beta1` that carry only `metadata.name`, labels, annotations,
`spec.conversion` and `spec.preserveUnknownFields`; no template syntax, no
JSON-patch list) and that lies below a directory holding a kustomization file.
Fragments are listed per tag in `patchFragments` of the report (part of the
facts digest), never rank and never count as install files. Everything else,
and any fragment reached through a symbolic link, stays the typed stop
`unreadable-shape`. With the option off the output is unchanged.

A reviewed directory entry (keys `path`, `directory`, `match`, `guard` with the
one default match and guard) is compared by bytes, but only reproduces when
the generator also emits it as a directory entry (use `collapseDirectories`);
an emitted exact-file list against a shipped directory entry is `differs`. A
directory entry with another match or guard, or any other key, stays a
`format-gap`.

## Result per project

| class | meaning |
|---|---|
| `reproduced` | generated bytes equal the reviewed file, no reviewed exclusions fed in |
| `reproduced-circular` | equal, but the rules file carried exclusions (reviewed text supplied, not derived); not counted as strict |
| `differs` | `fields` names every differing field; `cause` is `format-gap` (the reviewed file uses fields the generator cannot emit, such as `directory`, `match`, `guard`, `optional`), `window` (only minFrom or tagPrefixes) or `inference` |
| `reproduced-oracle` | equal, with the reviewed target's own paths fed to the generator as `installPaths` (entry field `oraclePaths: true`); it shows only that the generator compiles a given path set deterministically, not that the set can be inferred. Reported apart (`oracle=n`), never in `strict`; it wins over `reproduced-circular` |
| `typed-stop` | the generator refused (`stops` lists the codes); never a pass |
| `harness-error` | unreadable input, unknown stop code, bad path; exit 2 |

Summary line: `BACKTEST strict=a/N reachable=b/M circular=c stops=s differs=d errors=e seeds=k/K-failed digest=...`
`strict` is reproduced over all N entries and is the headline number.
`reachable` removes the format-gap entries from the denominator, so it shows
inference quality apart from the output-format gap.

## Wrong-target seeds

Seeds feed a deliberately wrong reviewed file (`swap` with another entry's
file, `path` flipped, `min-from` off by one, `attest` toggled,
`drop-exclusion`; for an entry with `"multiPrefix": true`: `swap-prefixes`,
`drop-prefix`, `extra-prefix`) to an entry that reproduced. Every seed must be rejected. A
seed that reproduces exits 1; a seed that cannot run (entry did not
reproduce, nothing to flip or drop) exits 2. A green percentage without
`seeds=K/K-failed` means nothing.

## Exit codes and determinism

0 only when all seeds failed and no harness error occurred (the percentage
does not change the exit code); 1 a seed reproduced; 2 usage, I/O, manifest or
harness error. The run is done twice and `backtest.json` must be
byte-identical, otherwise exit 2.

## Measurement layer (report only)

None of this changes what the generator emits; it changes what the report says.

- Escalation (entry key `escalate`) reruns after any typed stop; the report
  keeps the plain stops (`plainStops`, `plainStopSubjects`); the final `stops`
  of an escalated entry are the second-level stops. The rerun ends in the typed
  stops `install-path-ambiguous` or `install-path-copy-differs` where the
  install directory is not unambiguous or a copy differs.
- `half`: every line and record names the compared half (`half=A` or `half=B`).
  The chosen half is unchanged.
- `half-b-vs-attestless` (cause of `differs`, informational): half B was
  compared and the shipped file is byte-equal to half A (no attest, no
  exclusions). Never strict; the fix is the choice of half in the manifest.
- Every non-reproduced entry also prints `generatedMinFrom` (when a file was
  generated) and `stopSubjects` (`code:subject`, sorted) for typed stops.
- Totals: `strict (no oracle)=a/N` counts only `reproduced`; `oracle-assisted=b/N`
  counts only `reproduced-oracle`. A reviewed input is never added to the strict
  number. `HISTOGRAM` lists `class:`, `cause:`, `stop:`, `second-level-stop:` and
  `escalated-from:` counts (also `histogram` in `backtest.json`).

Lines that assert the whole per-entry line must use a prefix match: the new
fields are appended at the end.
