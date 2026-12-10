### Added

- kindval: hop scenarios (chart-defaults) for argo-cd 3.3 to 3.5, external-dns 0.22 to 0.24, velero 1.16 to 1.18 and keda 2.19 to 2.21.
- cert-manager: typed refusal chart-requires-values (judgement, not tested: the chart does not install its definitions under defaults, so the controller cannot work; the packages were not downloaded) for 1.19 to 1.20 and 1.20 to 1.21.
- Object names come from the chart naming helpers and are not confirmed by a render.
