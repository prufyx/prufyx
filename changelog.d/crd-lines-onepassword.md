### Added

- Mechanical release-line attestations for the `crd.custom_resource_versions` family: mariadb-operator 0.35 to 0.38, radius 0.57 to 0.60 and 0.62, and Operator Lifecycle Manager 0.43 to 0.46. No rules are added.
- Release-line attestations of the served custom-resource versions for onepassword-operator (1.8, 1.9) and percona-server-mysql-operator (1.1, 1.2, 1.3), derived mechanically from the upstream tags. No rule is added.
- Limits: these attestations cover only which custom-resource versions each release line serves, not field or schema changes and not the safety of an upgrade as a whole. Not attested: radius 0.61 (the `recipes.radapp.io` definition is absent in v0.61.x; the effect on upgraded clusters is not established), Operator Lifecycle Manager 0.42, onepassword-operator 1.10 to 1.12, mariadb-operator 25.x and 26.x, and percona-server-mysql-operator 0.12 and 1.0.
