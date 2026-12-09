### Added

- Mechanical release-line attestations for the `crd.custom_resource_versions` family, derived with `crd.version-removal` 2.18.0: Istio 1.27, 1.28, 1.29 and 1.32 (four lines, one project). No rules are added.
- Limits: these attestations cover only which custom-resource versions each release line serves, not field or schema changes and not the safety of an upgrade as a whole. Not attested: Istio 1.30 and 1.31 (a templated golden test file under the operator test data changes between the lines and the scan cannot read it).
