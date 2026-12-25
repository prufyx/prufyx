### Added

- `prufyx compare` takes `--project-image COMPONENT=REPOSITORY`, as `prufyx scan` does, so that the rules of cortex, prometheus or thanos are asked about images from your own registry. A result resting on the declaration says so, the declaration never removes a finding or counts an application as checked, and another project's own repository is refused.

### Fixed

- `prufyx compare` no longer says "not written" of a side a finding is not read from, or "no check judges them" of a label that lies in a field a finding is about.
