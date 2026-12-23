### Added

- `scan` gives a named answer for a patch upgrade inside one reviewed release line of a custom-resource project: every custom-resource version served at the earlier release is also served at the later one, in the reviewed install paths. Manifests are not judged by it and the exit code does not change.
