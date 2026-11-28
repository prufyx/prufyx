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
| The factory automation, another `[bot]` account, or a producer whose author, sender or commits cannot be identified | refused, whatever the change is: new rules and records included |
| The renewal automation: author, sender and every commit its own, every commit verified, the list ending at the checked commit | only a renewal, and only with a usable approval, a re-derived proof and an approved class |
| The renewal automation mixed with any other account | refused |
| A person | unchanged; the approval gives nothing |

So while the switch is on, automation adds no knowledge. A record that was
removed, or that lapsed, cannot come back through an automated pull request.
Tightening changes (a withdrawal, an earlier expiry, a removed line attestation
or served list) are not affected.

Classes: `mechanical-time-only` (only `derivedAt`, `reviewedAt` and
`validUntil` move, under the same extractor build) and `mechanical-new-build`
(a new build of the same extractor, so the extractor stamp and sources may
differ too). Both apply to an existing mechanical rule, line attestation or
served list in force on both sides, and need a later `derivedAt` equal to
`reviewedAt` and a later `validUntil` at most 90 days after it. The renewal
automation changes no file other than the packs, their attestations and the
generated files, is never eligible for automatic merging, and counts as
automation for trust material and for the daily limit.

A merge queue run has another sender and a commit list that ends at the pull
request head, not at the queue commit, so the renewal automation's loosening
changes are refused there.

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
