### Added

- KubeVela: four mechanical rules block an upgrade from the 1.8 line to the 1.9 line while manifests still use `core.oam.dev/v1alpha2` of Application, ApplicationRevision, ComponentDefinition or TraitDefinition, which 1.9 no longer serves. Upgrades from 1.7 to 1.8 stay `UNKNOWN`: the CRD sources do not show whether EnvBinding was removed or moved.
