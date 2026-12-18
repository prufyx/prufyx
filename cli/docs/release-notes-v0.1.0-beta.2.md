# Prufyx Community v0.1.0-beta.2

This prerelease is for testing. A passing
claim covers only the rules and declared inputs evaluated; it does not establish
that a whole upgrade is safe.

This build reads the official knowledge feed that was republished for the
current engine capability. `v0.1.0-beta.0` and `v0.1.0-beta.1` cannot read that
feed (`prufyx db update` refuses it); upgrade to receive newer knowledge.

## Changes

- New mechanical release-line attestations for the custom-resource version family: onepassword-operator, mariadb-operator, radius, Operator Lifecycle Manager and percona-server-mysql-operator. They cover only which custom-resource versions a line serves, not field changes and not the safety of a whole upgrade.
- KubeVela: four mechanical rules block an upgrade from the `1.8` line to the `1.9` line while manifests still use the removed `core.oam.dev/v1alpha2` kinds. Other KubeVela upgrades stay `UNKNOWN`.
- Seven Kyverno rules are withdrawn because their scoped `PASS` was wrong for an installation from YAML manifests. Those transitions now answer `UNKNOWN`, including cases they used to report as blocked.
- The custom-resource version extractor and the Helm values extractor are more precise about test trees, legacy copies of a definition and chart metadata placeholders; unclear cases stay refused.
- The release-line snapshot is refreshed from the upstream tags: more projects carry a known release list. A known release list is not tested coverage.
- Reference tooling (not part of the scan or plan commands): `kindval` can run an add-on upgrade hop on a kind cluster and has scenario files for several charts. No test record from it is published.

## Known limitations

- Results depend on the selected knowledge, its validity, and the completeness
  of the supplied inputs. Missing evidence remains unknown.
- Declared-state plans describe caller-supplied reference states. They do not
  establish that an upgrade or remediation was executed.
- Application ordering and runtime behavior require separate evidence.
- The MariaDB Operator project check uses embedded knowledge by default. An
  explicit local knowledge store may be selected for supported rules.
- This release cannot read later knowledge packages that require a newer version
  (`db update` refuses them as too new), including renewals and withdrawals. It
  keeps using the knowledge it already has until those rules expire (up to ninety
  days from their review). During that time an older stored answer, including a `PASS`, may be wrong.
  Upgrade to keep receiving updates.
- A knowledge package that this build cannot read, for example one that names a
  newer minimum client or was built for another engine capability, is refused by
  `prufyx db update` and `prufyx db import`. The embedded knowledge and the
  current local database stay in use. Upgrade prufyx.
- `v0.1.0-beta.0` and `v0.1.0-beta.1` cannot read the current official feed.
  Upgrade to this release to receive newer knowledge.
- Embedded rules are time-limited. After a rule ends, a run that uses the
  embedded knowledge answers `UNKNOWN` for it.

## What changed in this release

<!-- release-notes:begin -->

<!-- release-notes:end -->
