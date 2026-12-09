### Fixed

- `kindval hop` records definitions that a release registers at run time and removes them at cleanup, so such a hop is no longer cleanup-failed; six more cluster-scoped kinds are refused as seeds.
- The runner tests cover a server dry run of an object that a create made; the docs say that on a chart digest mismatch the name, version and `appVersion` recorded are the claim's.
