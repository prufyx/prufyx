# Renewal procedure approval

The [knowledge gate](knowledge-gate.md) can restrict what automation may do to
the published knowledge, and admit renewals (moving a record's dates later)
from one automation only. The restriction is **off by default**: this
repository ships no switch and no approval. It only ever refuses. Every change
still needs the proof any change needs.

## What it enforces, and what it does not

The owner signs this text, and the gate accepts no other:

> This approval enforces the pinned gate and derivation code, the listed renewal classes and the expiry on pull requests authored by automation. It does not prove which run produced a change. Pull requests of other authors and repository administrators are not bound by it.

Also not enforced:

- **Image and chart source data are not judged.** The renewal checks look at the
  changes the gate classifies in the rule packs. The image and chart source data
  are not among them: no switch, approval or class applies to them.
- An account counts as automation when it is the configured factory login, a
  login ending in `[bot]`, or an identity the base's switch or approval names. A
  machine account that is none of these is taken for a person.

## Files (read from the base only)

| File | Content |
|---|---|
| `cli/knowledge/renewal/switch.json` | `schema` (`prufyx.io/renewal-switch/v1`), `enabled`, `factoryIdentity`, `renewalIdentity` |
| `cli/knowledge/renewal/approval.json` | `schema` (`prufyx.io/renewal-procedure-approval/v1`), `record`, `keyId`, `signature` |
| `cli/knowledge/renewal-pins.json` | every pinned file with its sha256 and executable bit |

All four switch members are required. The renewal identity is an application
account (it ends in `[bot]`), distinct from the factory identity and not shared
by every workflow. No identity is an owner. A switch that is off turns nothing
on and its factory identity is ignored. A switch that is present and cannot be
read counts as on.

The record holds, in this order, `classes`, `decidedAt`, `decision`
(`approve` or `revoke`), `factoryIdentity`, `identity`, `notAfter` (at most 90
days after `decidedAt`), `pinsDigest`, `renewalIdentity` and `statement`. The
Ed25519 signature, by an owner key of the pinned web-approval key file, covers
`prufyx.io/renewal-procedure-approval/v1`, one zero byte, and the record's
compact JSON. No command in this repository makes that signature.

The pins are written with
`prufyx-maintainer gate renewal-pins --tree DIR --out FILE`, where `DIR` is the
tree of one commit as `gate export` writes it. The gate decides which files
belong: every file, other than tests, of every package directory that
`prufyx-maintainer` imports from this module, and every file those packages
embed (except the rule packs and corpus attestations, which a renewal writes);
`go.mod`, `go.sum` and workspace files; `scripts/` and `cli/scripts/`;
`cli/vendor/`; and `.github/`. A pins file that differs from what the gate
computes on the base is refused, so any change of a pinned file ends the
approval until new pins are signed. Files the code reads at run time without
embedding them are not pinned.

## While the switch is on

| Producer of a loosening change | Result |
|---|---|
| The factory automation: author and sender its own, every commit its own and verified, the list ending at the checked commit | as before the switch, except that it renews nothing (below) |
| The factory automation mixed with a person or an unidentified commit | refused |
| Another `[bot]` account, or a producer whose author, sender or commits cannot be identified | refused, whatever the change is |
| The renewal automation: author, sender and every commit its own, every commit verified, the list ending at the checked commit | only a renewal, and only with a usable approval, a re-derived proof and an approved class |
| The renewal automation mixed with any other account | refused |
| A person | unchanged; the approval gives nothing |

Tightening changes (a withdrawal, an earlier expiry, a removed line attestation
or served list) are not affected.

### What the factory automation may add, and what it may not renew

The switch routes renewals only. Everything the factory automation may do
before the switch it may do after it, on the proof any change needs, except
what this section refuses.

- An addition must be re-derived and new: a rule whose ID no pack of the base
  holds, or a line attestation or served list whose record ID never appeared
  in any commit reachable from the base. The gate reads this from the history
  of the rule pack at its present path (`--history-git-dir`,
  `--history-base`). A record that was removed in one change therefore cannot
  be added again in a later one. Without that history, or when it is shallow,
  does not match the base tree or holds a version that cannot be read, no
  record is admitted.
- A change of an existing mechanical record that differs from the base in its
  times and in nothing else, under the same extractor build or under a new
  one, is a renewal, and the factory automation makes none: whether the record
  is still in force or lapsed, and whether a class admits the change or not.
- Anything else that is not a renewal passes as before the switch: an existing
  line attestation that lists a new rule or cites a moved span, a re-pinned
  rule, and the pack member an onboarding batch moves with it.

Still refused: reactivations, changes of a record that is not mechanical and
in force on both sides under one extractor, removals of rules, reviewed
additions, changes of other pack members and of other record sections. A
person has to propose those.

### Renewal classes

Both classes apply to an existing mechanical record in force on both sides, and
need a later `derivedAt` (not ahead of the gate's clock) equal to `reviewedAt`
and a later `validUntil` at most 90 days after it.

- `mechanical-time-only`: a rule, line attestation or served list in which only
  `derivedAt`, `reviewedAt` and `validUntil` move, under the same extractor
  build.
- `mechanical-new-build`: a `crd.version-removal.*` or `changelog.listed.*`
  line attestation of a component other than Kubernetes, re-derived by a new
  build of the same extractor. The code digest changes, the version is a numeric
  `x.y.z` equal or higher, and nothing else differs but the three times; the
  sources are equal. Rules, served lists, other families and Kubernetes are not
  renewed under a new build.

The renewal automation changes no file other than the packs, their attestations
and the generated files, is never eligible for automatic merging, and counts as
automation for trust material and for the daily limit.

## Before the switch is turned on

**Main must have no merge queue, and automated changes are merged directly.** A
merge queue run has another sender and a commit list that ends at the pull
request head, not at the queue commit. While the switch is on, the gate
therefore refuses every automated loosening change in a queue run, including one
that passed on its pull request. The gate cannot read the repository's merge
settings, so check them before switching on, and keep the queue off while the
switch is on. A repository that enables a merge queue sees these changes fail in
the queue; nothing is admitted by it.

An approval is usable only while it is signed by a pinned, unexpired owner key,
decides `approve`, has not expired, names the switch's identities (the factory
identity being the one the gate is configured with), lists exactly the gate's
classes, binds the base's pins, and `factory/PAUSE` is absent. While the switch
is on, every gate run (the scheduled one too) raises a `renewal-approval` alarm
from 21 days before the approval stops being usable, and whenever it is
unusable.

## Changing the files

Only a person may change them, or anything at their places, and while the switch
is on only a person may remove `factory/PAUSE`. The switch goes on, or changes
while on, only under a usable approval the base already holds, and never goes
off. An approval is never removed; it is replaced only by a signed record with a
later `decidedAt`, which is also how it is revoked. A change of pinned code, of
the pins or of the approval needs no usable approval, so none can lock the
others out. Before the switch is on, changes by the factory automation are
unaffected and none counts as covered; loosening changes by a renewal identity
that the base's switch or approval names are refused.
