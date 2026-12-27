# Explicit knowledge downloads

This Community capability, available from `v0.1.0-beta.0`, downloads a complete signed package
from an operator-selected HTTPS URL, retains it locally, and imports it through
the existing TUF verifier. Checks and historical replay continue to run offline.
There is no startup refresh, account, telemetry, or upload API. The Prufyx trust
root is pinned in the build and the official feed is published. The Community source preview is public.

## Download and verify

Obtain the initial public TUF root and verify its digest through your own trusted
process, independently of the package endpoint. HTTPS authenticates a transport
endpoint; it cannot choose the package's trust anchor.

Before importing a retained package, inspect it offline without creating or
reading a knowledge store:

```sh
prufyx db verify ./packages/first.tar --profile cncf \
  --bootstrap-root ./root.json \
  --bootstrap-root-digest sha256:<independently-verified-root-digest> \
  --expected-package-digest sha256:<expected-package-digest> \
  --expected-revision 1 --expected-bundle-digest sha256:<expected-target-digest> \
  --format json
```

`db verify` always requires a root and digest obtained through an independent
trusted process. Calculating the digest of a root received with the untrusted
package does not make that root trusted. Verification authenticates the package,
checks current TUF expiry and fixed semantic admission, and reports exact
identities. It uses no store and therefore does not check a retained rollback
floor, replay against previous imports, current selection or import eligibility.
Import re-verifies the package and can still reject it if trust or time has
advanced. Verification is not a configuration or upgrade result.

Use an existing private `0700` directory for retained packages, separate from the
store. `--package-out` must be a new filename and is created with mode `0600`.
The illustrative URL below is a placeholder, not a Prufyx service.

```sh
umask 077
mkdir -m 700 packages
prufyx db update --profile cncf \
  --source https://metadata.example.org/knowledge.tar \
  --package-out ./packages/first.tar --db-root ./cncf-store \
  --bootstrap-root ./root.json \
  --bootstrap-root-digest sha256:<independently-verified-root-digest> \
  --format json
prufyx db status --profile cncf --db-root ./cncf-store --format json
prufyx check cncf --project kyverno --input ./kyverno-input.json \
  --knowledge-db ./cncf-store --format json
```

For the CNCF publisher path, a local canonical release plan can replace manual
transcription of the URL, package digest, revision, target digest, capability,
and verified TUF role identities:

```sh
prufyx db update --release-plan ./cncf-1.release-plan.json \
  --package-out ./packages/cncf-1.tar --db-root ./cncf-store \
  --bootstrap-root ./root.json \
  --bootstrap-root-digest sha256:<independently-verified-root-digest> \
  --format json
```

`prufyx.io/knowledge-release-plan/v1` is an unsigned, closed canonical JSON
routing and assertion file. It supports only profile `cncf`, the fixed
`knowledge/constraints.v1.json` target, and one unrotated publisher root. The
publisher no longer writes release plans; existing plans remain readable. The
per-project `cncf-projects` layout has no release-plan format. Its
authority value is `UNSIGNED_ROUTING_AND_ASSERTIONS_NOT_TRUST`. The plan has no
root bytes, credentials, local configuration, issuer, or signature and cannot
authorize bootstrap. An empty store still requires the independently obtained
root path and digest shown above. An initialized store uses its retained trust;
omit bootstrap flags on later updates. Rotated root histories continue through
the existing manual import/update path.

Plan mode is mutually exclusive with `--source`, `--profile`,
`--expected-revision`, and `--expected-bundle-digest`. The plan is read locally
before an output is reserved or a fetch begins. Its package digest is checked
before the store is opened. Its root history, role identities and expiries are
compared with material actually authenticated by TUF, and its target purpose and
capability are compared after semantic admission. A later assertion mismatch can
advance authenticated trust, but cannot select the mismatched revision; the
failure receipt reports trust and selection separately.

Provide a private minimized input as described in the [CNCF guide](CNCF-SOURCE-PREVIEW.md).
Select the updated store explicitly with `--knowledge-db`. Updating a store
does not change the embedded rules or the default selection used without that flag.
Use `prufyx db status --profile cncf --db-root ./cncf-store` to inspect the
selected store; the status command does not import packages or change the
selection, but it advances the existing local clock floor after a successful
clock check. The status fields distinguish authenticated TUF metadata freshness
from source-review freshness. A selected pack with a future earliest source
expiry is `not_expired`; a past earliest expiry is `some_or_all_expired` because
the receipt summary cannot establish that every rule is expired. `not_expired`
does not establish that the source is currently reviewed or usable. `READY` means the
selected store passed its local integrity checks and does not make every rule
usable or every claim known.

For the next update, use a new package filename and omit the bootstrap flags.
Keep the same profile and store so that trust history and rollback protection
remain effective. Optional `--expected-revision` and `--expected-bundle-digest`
assert the semantic revision and target digest; they are checked locally.
The default profile is `cert-manager`; it requires a separate store and a
package containing its fixed target. A URL must return a complete canonical
package directly; release URLs that redirect are rejected. Closed targets use
USTAR except for the CloudEvents profile's deterministic GNU LongLink target.

There is one bounded GET, with no retries, redirects, cookies, authorization,
environment proxy, or compression. Only absolute HTTPS URLs without credentials,
queries, fragments, whitespace, or percent escapes are admitted, up to 4096 bytes.
TLS uses the
system trust configuration. Transfer has a 30-second total deadline and a 4 MiB
body limit; with `--profile cncf-projects` the limit is 8 MiB (see
[Per-project CNCF knowledge targets](cncf-knowledge-per-project.md)). Nothing runs automatically when a check, replay, help or version
command starts. For an offline environment, transfer the package separately and
use `db import`.

## Update with no arguments

```sh
prufyx db update
```

With no `--source` and no `--release-plan`, `db update` fetches the official
`cncf-projects` feed (`https://prufyx.github.io/prufyx/knowledge/cncf-projects.tar`,
overridable with `--source`, which takes an HTTPS URL only), verifies it against the root pinned in this build
and installs it into the default store, where `check` and `scan` find it. The
trust logic is the same verifier as for every other update; only the defaults
change. Giving `--source` or `--release-plan` keeps the rules described above
(`--package-out FILE` alone, without `--source`, also targets the official feed; `--source` alone still means the `cert-manager` profile and a mandatory
`--package-out`).

- **`--package-out` on an empty store.** The root embedded in the build is used
  only when `--package-out` is omitted. On a store that holds no trust yet, also
  pass `--bootstrap-root ./root.json`; for the pinned `cncf-projects` profile
  `--bootstrap-root-digest` is optional. A profile without a pinned root needs
  both flags, and every profile other than `cncf-projects` needs `--db-root`.
  Without the root, `db update` still downloads and keeps the package, then
  rejects the import (`KNOWLEDGE_PACKAGE_IMPORT_REJECTED`, exit `2`) and selects
  no knowledge. Retry with the root flags and a new `--package-out` filename. A
  store that already holds trust takes no root flags.
- **Package directory.** Without `--package-out` the package is kept in
  `$XDG_DATA_HOME/prufyx/knowledge/packages/` (`~/.local/share/prufyx/knowledge/packages/`
  when `XDG_DATA_HOME` is not an absolute path), created with mode `0700`, as
  `<revision>-<sha256>.tar` with mode `0600`. The two newest packages by revision
  stay; older ones and leftovers of failed runs are removed after a successful
  update. A package that fails import under its temporary `incoming-*.tar` name is
  kept for recovery until the next successful update.
- **Output.** The report names the current revision, the new revision, the expiry
  of the signed trust metadata and of the source evidence, and prints
  `already up to date` (exit `0`) when the revision and the bundle digest equal the
  installed ones. In `--format json` these are `currentRevision`, `newRevision`,
  `expiresAt`, `evidenceExpiresAt` and `upToDate`.
- **Feed behind (exit `12`).** After a publish a CDN can serve the previous package
  for a few minutes. A fetched package older than the installed revision is
  reported as `FEED_BEHIND`, exits `12`, changes nothing and is not kept; retry in
  about ten minutes. It is not an integrity failure. A package with the same
  revision but a different digest is still refused as before (exit `3`).
- **Too new for this prufyx (exit `15`).** A package that the pinned root signed
  but this build cannot read (an unknown index format, or a `minClientVersion`
  above this build) is reported as `KNOWLEDGE_TOO_NEW_FOR_THIS_CLIENT` and exits
  `15`. `db update` and `db import` install nothing and persist no trust state (only
  the clock floor of the database may move forward); `db verify` uses no database:
  `scan` and `check` use what they used before, and a later readable package
  imports normally. The one exception is a database with a stopped update or a
  stopped first import: `scan` and `check` that use it stay refused until
  the import is finished or replaced; `prufyx db status` says how (see the table under
  [Automatic use of the local database](#automatic-use-of-the-local-database)).
  The message names the minimum version when
  the package states one; upgrade prufyx. A package that fails signature, hash or
  digest checks is still an integrity failure (exit `3`).
- **What you miss while refused.** A prufyx below a package's minimum version
  refuses the whole package, including renewals and withdrawals. It keeps using
  the knowledge it already has, so an older answer, including a `PASS`, may be
  wrong until the rule behind it expires (up to 90 days from that rule's review;
  a [pinned lease](knowledge-gate.md#pinned-leases) rule, read from
  `v0.1.0-beta.2`, has no such end). Upgrade prufyx to keep receiving updates.
  A development build (built from source without a release version) accepts any
  minimum version.
- **Built for another engine capability (exit `15`).** A package whose index was
  built for a different engine capability than this build compiles (the fact
  registry, policy or engine contract differ) is reported as
  `KNOWLEDGE_CAPABILITY_MISMATCH`, also with exit `15`, and changes nothing. The
  message does not say which side is newer: upgrade prufyx if it is older than
  the feed (the message names the release page,
  https://github.com/prufyx/prufyx/releases/latest), otherwise the feed has not
  been republished for this release yet. `scan` and `check` use what they used
  before, with the same exception for a stopped update or first import as for
  exit `15` above.
  The capability and every other manifest field are read only after the package
  size and format bounds, the expected archive digest, the signed metadata under
  the pinned root and the signed length and digest of every project target have
  passed. A package altered after signing is therefore an integrity failure
  (exit `3`) even when it would also be a capability mismatch; exit `15` is only
  for a correctly signed package this build cannot read.
  The capability changes when a project is added to the supported table, when a
  fact is registered, or when the engine changes; rule and attestation updates for
  existing projects do not change it.
  From the build that carries forward-compatible reading (`baseCapabilityDigest`
  in an explicitly selected new export), the legacy profile may read additional
  facts or projects only under a base contract that also binds admission,
  ownership, reserved identities and namespace policy. The canary profile
  remains exact only. Rules needing unknown facts are listed as `deferredRules`
  and cannot authorize PASS; independent BLOCKED findings remain visible.
  Known fact-definition collisions, reserved-ID substitutions and malformed
  known schemas reject before deferral. Unknown definitions validate and hash
  the complete signed rule structure only, never becoming evaluator authority.
  Whole-target semantic digests must match the signed index even when only a
  subset can be evaluated. Opaque newer schemas remain unreadable, with no
  target-derived claim and no embedded fallback. Signed lengths, raw hashes,
  revision, expiry and exact remote index-to-target capability still bind.
  The knowledge publisher writes `baseCapabilityDigest` into the index of every
  package it publishes, and it refuses to build a package when it cannot compute
  it. A client whose engine capability differs from the package, but whose own
  base capability is equal, reads the package as described above.
  `v0.1.0-beta.1` and `v0.1.0-beta.2` read such a package, import it and answer
  from it. A package published without the marker, as the ones before this
  change, is read only by a client of the same engine capability. A build
  that does not contain this reader, such as `v0.1.0-beta.0`, refuses the package
  with exit `15`. A project that a client does not know is reported as
  unknown for that client. No publication, channel replacement or signature
  authority follows from this reader or export API.
  So `prufyx db update` delivers feed updates to a build that contains this
  reader as long as the base capability is equal. If the base capability
  changes, or the build is older than the reader, the build reports the
  mismatch until it is upgraded. If a database from the old feed is installed and you
  upgrade prufyx, run `prufyx db update` first: until then `scan` and `check` may
  stop with exit `3` instead of using the embedded knowledge (addressed in
  `v0.1.0-beta.1`). Since `v0.1.0-beta.1`, `prufyx db status`, the import output and the scan
  report's `knowledgeStore` say when the database holds a feed of a later
  release (`compat`, `unreadableProjects`), so such a database is no longer
  only an `INTEGRITY_FAILURE`; `scan` and `check cncf` with `--knowledge-db`
  still tell the cases apart: exit `15` means too new (upgrade prufyx), exit
  `3` means an integrity failure (replace the store with `db update`).
- **Store from another root.** A store whose initial root is not the pinned root is
  refused with the message to remove the store directory
  (the path is printed) and run `db update` again. Removing the directory
  deletes the database and the protection that keeps older knowledge out (the
  trust state and clock floor inside it), so an older signed package is accepted
  again. It is safe when you made the database yourself with `db update` on this
  machine. If you do not know where it came from, keep a copy of the directory
  first. There is no reset command.

The official root is pinned in `cli/internal/knowledgepin`, so a no-argument
`db update` on an empty store downloads from the official feed and admits only
a store whose initial root is that pinned root. To use a feed you operate, pass
`--source`, `--bootstrap-root` and `--bootstrap-root-digest` as above.

## Pinned root for official profiles

A profile can carry a product-pinned root: the SHA-256 of its initial TUF root is
compiled into the binary (`cli/internal/knowledgepin`). For such a profile,
`db update` trusts only that root.

- First install: pass only `--bootstrap-root ./root.json`. The file must hash to the
  pin; `--bootstrap-root-digest` is optional and, if given, must equal the pin. A
  build that also embeds the root file (added with the pin in one reviewed change)
  needs no flag on an empty store when `--package-out` is omitted; the embedded
  bytes are used only if they hash to the pin.
- Later updates: no root flags. A store whose initial root is not the pin is refused
  and left unchanged.
- Rotation: a new root version is accepted only through the signed root chain that
  starts at the pinned root, exactly as for any other store.

An empty pin means the profile has no pinned root. Then an explicit
`--bootstrap-root` and `--bootstrap-root-digest` are required, as described above.
Only `cncf-projects` is pinned (the pin was set in a reviewed source change); `db verify`
and `db import` are not affected by pins, while `scan` and `check cncf` check the pin of
the default store too: a default store of another trust root ends with exit `3` (see the
tables below).

Two labels do not describe this pin. `trustRootDigest "UNPINNED"` in
`prufyx version` is the release build-identity placeholder, and
`trust source: OPERATOR_PROVISIONED` is a constant in every knowledge receipt.

To set a pin, compute the digest of the offline-created version 1 `root.json`
(`shasum -a 256 root.json`, written as `sha256:<hex>`), put it in the `pins` table of
`cli/internal/knowledgepin/pin.go`, and submit it as a reviewed change.

## Automatic use of the local database

`prufyx db update --profile cncf-projects` may
omit `--db-root`; the database is then installed in the default store location:
`$XDG_DATA_HOME/prufyx/knowledge/cncf-projects` when `XDG_DATA_HOME` is an absolute
path, otherwise `~/.local/share/prufyx/knowledge/cncf-projects`. Missing directories
are created private to you (mode 0700), whatever your umask is.
`prufyx db status --profile cncf-projects` without `--db-root` inspects that same default store.

`prufyx check cncf` and `prufyx scan` choose their knowledge in this order:

| Command line and store | Knowledge used | Shown |
| --- | --- | --- |
| `--knowledge-db DIR` | that database, verified as before | as before |
| `--knowledge-db DIR`, database signed by the pinned root but too new for this build | none: exit 15, `KNOWLEDGE TOO NEW FOR THIS PRUFYX` (`check cncf` words it "the knowledge is too new for this prufyx"), nothing evaluated, no embedded fallback; upgrade prufyx or drop `--knowledge-db` | standard error |
| `--now TIME` (replay form) | embedded | as before |
| `--knowledge=embedded` | embedded, evaluated at the current time | standard error |
| nothing given | by the state of the default store: see the next table | standard error, human output |

`--knowledge=embedded` never reads the store, so it gives the same answer in
every state below. A store that cannot be used is refused (exit `3`) or replaced
by the embedded knowledge with a warning, never without a word, because that
could hide tampering. Prufyx never removes a store itself. `prufyx db status`
shows the state in the first column.

| State of the default store (`db status`) | `scan`, `check cncf`, nothing given | `--knowledge-db DIR` on that store | Your next step |
| --- | --- | --- | --- |
| No store: no directory, an empty one, or the leftovers of a first import that recorded nothing (`db status`: exit `11`, "no verified knowledge database is selected; checks use the embedded knowledge") | embedded: `knowledge source: embedded, no local knowledge database installed` | exit `3` (`scan`: "no knowledge database directory at that path") | `prufyx db update` |
| Good (`READY`) | the newer of the store and the embedded knowledge, named on standard error | the store | none |
| Expired, after it was good (`EXPIRED`): the signed metadata ended | embedded, with the warning "the local database's signed metadata has expired; run `prufyx db update`"; `store-expired` in the scan report | exit `3` (`trust metadata expired`) | `prufyx db update`. Nothing is lost |
| Waiting for a newer package (`TRUST_ADVANCED`): an expired package was refused after its newer signatures were recorded, or a newer prufyx moved the trust state | embedded, with a warning that names the cause (see below); `store-trust-advanced` | exit `3` (`trust state advanced beyond the selection; run prufyx db update again`) | `prufyx db update` when a newer package is published. Nothing is lost |
| An update stopped half way over a good store (`RECOVERY_REQUIRED`, `trust source` not `none`) | none: exit `3`, `an interrupted import needs recovery`; the embedded knowledge is not used | exit `3`, same reason | `prufyx db update` again; it finishes the update with the same package while that is current, or with a newer one. Or `--knowledge=embedded` meanwhile |
| A first import stopped half way (`RECOVERY_REQUIRED`, `trust source: none`) | none: exit `3`, same reason | exit `3`, same reason | `prufyx db update` again. The embedded root is used, so no root file is needed. Or `--knowledge=embedded` meanwhile |
| Signed by the pinned root but written by a newer prufyx than this build can read | embedded, with the warning "the local database cannot be used: a newer prufyx is needed for this knowledge (min version X)" (the version when the knowledge names one); `store-too-new` | exit `15`, nothing evaluated | upgrade prufyx, then `prufyx db update` |
| Damaged, rolled back, clock rolled back, not private (mode `0700`), not a store, wrong profile layout, or rooted in another trust root than the pin of this build | none: exit `3`, "KNOWLEDGE INTEGRITY FAILURE: the local knowledge database in the default store is present but cannot be used (reason); nothing was evaluated and the embedded knowledge was not used" | exit `3`, except a store of another trust root: the pin applies to the default store only | `prufyx db update` first: it replaces a store made by another prufyx version and refuses a damaged one. Else see "Removing the store" |

A package that `db update` or `db import` refuses as too new (exit `15`) leaves
the store as it was, so its row applies as before.

The warning for a trust state that is ahead of or differs from the selection
names an ordinary cause first: a package with expired signed metadata, which is
not used, so run `prufyx db update` later, when a newer package is published.
A newer prufyx, or a selection changed by hand, looks the same. A selection file
restored to an older, validly signed copy too, so the warning says: "if no
`prufyx db update` for this store, an automatic one included, reported an
expired package, and no other prufyx used this store, treat this as tampering". The pin is checked before any fallback: a
store of another trust root exits `3` even when it has expired. When the build
pins a root, only a store whose initial root is that root is used; with no pin,
any store the normal verification accepts is used.

### Removing the store

Remove the store directory only when `prufyx db update` cannot repair it. It
deletes the database and the protection that keeps older knowledge out (its
trust state and clock floor): afterwards an older signed package is accepted
again. It is safe when you made the store yourself with `prufyx db update` on
this machine and nobody else could write to the directory. If you do not know
where the store came from, keep a copy of the directory first. The refusal
message names `--knowledge=embedded` first, and says that after the removal the
program forgets which knowledge was the newest it had, so an older signed
package is accepted again. For a first
import that `prufyx db status` says cannot be finished (it names the removal),
nothing earlier is lost: there was no earlier database.

The newer knowledge wins: the latest evidence review date in each pack is compared;
on a tie the embedded knowledge is used (identical content) unless the store differs,
which is a correction (`store-corrected`). A store is used only when no compared project
has older evidence in it than in the embedded knowledge; the line for an older store
names that project. The embedded side counts only the rules a store can carry: the
built-in removal rules of a project (which no store holds, and which apply with every
store) do not make a store look older. The line on standard error names both dates and which one was
used. The store is fully verified before this comparison, so a verified store is
never used or rejected on its date alone. A correction that only removes a rule and
keeps the review date is indistinguishable from an older store; a rule removal
therefore carries a new review date. `--now` always selects the embedded knowledge, so historical replays
stay byte-identical whether or not a store is installed. Check routes that read the
embedded knowledge only (such as the Argo CD ConfigMap and custom-resource modes) still
need `--now`. The source line is not part of the `check cncf` JSON report; the report's own origin,
revision and digest fields already state the source. Human output adds a
`knowledge source:` line. The `scan` JSON report carries `knowledgeSelection` with
`chosen`, `reason` (`store-newer`, `store-corrected`, `store-older`, `identical`, `no-store`, `forced`,
`store-expired`, `store-too-new`, `store-trust-advanced`) and, when compared, `embeddedEvidenceAt` and `storeEvidenceAt`.

A withdrawal built into the binary also binds a database that is used, whether
it was chosen automatically or named with `--knowledge-db`, in `check cncf`,
`check batch` and `scan`. A database rule whose id the binary holds as
withdrawn stays active only when its `evidence.reviewedAt` is strictly later
than the one of the withdrawn rule in the binary. With an equal or earlier date
it is evaluated as withdrawn, so the claim is `UNKNOWN`
(`RULE_EVIDENCE_WITHDRAWN`). A later revision number, import time or
`validUntil`, or changed rule content, does not re-activate it, so restoring a
withdrawn rule needs a new review date. The stored database is not changed.
Historical replay applies the withdrawals of the running binary too: a report
that an earlier build made from such a rule does not replay on this build, and
the replay ends as a knowledge integrity failure.

## Use the database with `prufyx scan`

A CNCF store filled by `db update` or `db import` (`--profile cncf` or
`--profile cncf-projects`) can be read by `prufyx scan` with
`--knowledge-db DIR`. The scan verifies the selected revision exactly as
`check cncf --knowledge-db` does, is evaluated at the current time, and stops
with exit 3 on any verification failure, or with exit 15 (`KNOWLEDGE TOO NEW
FOR THIS PRUFYX`) on a database too new for this build, instead of using the
knowledge built into the binary. This is how renewed or withdrawn rules reach `scan` without
a new binary. See [`prufyx scan`](scan.md#knowledge-database).

## Privacy and failure behavior

The downloader accepts only the explicit URL and cancellation context. It
receives no configuration, component/version selections, input hashes, local
paths, report, cluster credentials, or installation identifier. The request
method, path and fixed headers are independent of evaluated inputs. The host
still sees ordinary connection information, including IP address and timing.
Choose a public-data package URL; text you put into that URL is sent to its host.

Update JSON records whether a network operation was attempted, whether transfer
completed, the downloaded package's SHA-256 and the separate import receipt or
rejection. It does not include the URL, local paths, raw remote errors or bodies.
A download is not a compatibility result. `synthetic_test_only` and
operator-provisioned trust remain visible in imported knowledge and reports.

A package that is validly signed but too new for this build (exit `15`) is
rejected before any trust state is written, so it cannot block later updates.
It is not a verdict about your upgrade.

Transport failure does not invoke the importer or modify the store. Normal
transfer/write failure removes the incomplete output; interruption can leave an
untrusted partial file. If cleanup fails, `partialCleanupRequired` explicitly
requests local inspection. A changed or replaced retained file causes an
integrity failure; any completed import receipt still reports actual selection
changes. The importer pins the fetched archive digest and verifies the same
in-memory bytes throughout its transaction. Existing files are never overwritten. A fully retained
package remains available even when import rejects it. Preserve that exact file
and use **`db import`** for recovery, with the original assertions and bootstrap
arguments when the rejection requires them. Fetching a mutable URL again cannot
guarantee the same bytes.

Verified metadata can advance durable trust before semantic admission rejects a
target. The rejection reports this separately from selection changes. Follow
the [shared recovery contract](knowledge-database.md); do not edit store files
or reset rollback floors. A failed update does not authorize a stale selected
revision for current checks. Source review expiry remains independent of freshly
signed TUF metadata. New fact types and engine behavior still require a binary
release. For a newly reviewed exact pair, a data-only rule over existing canonical
facts can use the current binary when those facts are declared manually. Optional
`prepare cncf` adapters support only documented pairs, so extending raw-input
preparation can require a CLI update even without a new fact type.

Manual imports retain the existing v1 pending and trust-receipt bytes. A plan
import opts into v2 records that bind a digest of its verified assertions. If a
valid selection was originally imported manually, a plan for the same exact
revision re-verifies it and creates an assertion-bound v2 receipt; it does not
claim the old receipt checked the plan. Recovery requires the same plan
assertions. Older binaries fail closed on these opt-in v2 records, so finish or
recover a plan transaction with a plan-capable binary before rolling back, or
restore a prior local store backup.

`expectedVerificationAssertionsDigest` is the SHA-256 of the compact JSON
encoding returned by the typed plan's `VerificationAssertions`; package,
revision, and target digests remain separate pending-record fields. This digest
is a recovery consistency identity and does not authenticate the plan.

## Prepare a signed package

The offline maintainer workflow is implemented; the official root is pinned and
the official feed is published. From the `cli` directory, export the project
index and compatible project targets:

```sh
go run ./cmd/prufyx-maintainer export-knowledge \
  --profile cncf-projects --revision 1 --oldest-client vX.Y.Z --output /absolute/targets
```

`--oldest-client` takes the `version=` line of
`cli/knowledge/oldest-supported-client.txt`.

Then follow the [publisher preparation and finalization
workflow](knowledge-publisher.md). It emits exact sequential targets, snapshot,
and timestamp payloads, accepts signature envelopes, and verifies the complete
package through the existing consumer verifier. The [offline signer
workflow](knowledge-signer.md) can initialize four encrypted role keys and sign
those exact payloads for a single operator; key custody, root bootstrap,
hosting, and publication remain separate operator gates. The [export
contract](knowledge-export.md) and `db capabilities --profile cncf` describe
the legacy single-target reader contract. New publication uses the project
layout; single-target export/publication and new release plans are retired.
Existing single-target packages, plans and stores retain their reader behavior;
use a separate store for the project layout.

The older `package-knowledge` helper can still assemble an
operator-prepared tree of signed metadata and content-addressed target bytes
into the bounded canonical archive. It does not sign, validate signatures,
change review dates, or establish that source rules are correct.

The existing [contributor workflow](upstream-contributions.md#workflow-and-authority)
names maintainer Spas Atanasov (`@airstand`) for maintainer acceptance and
publication review. Production key custody, root distribution and reviewed rule
publication remain maintainer responsibilities; the official feed is operated by
the maintainer, see [knowledge-publisher.md](knowledge-publisher.md).
Existing examples use ephemeral
test keys and synthetic review dates solely to exercise the protocol; they are
not evidence of a production feed or a comprehensive release-note corpus.
