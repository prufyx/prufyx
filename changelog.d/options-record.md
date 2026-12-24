### Added

- `prufyx compare --option-records DIR` holds each option set on a container
  against a record of the options its program takes, per release. An option the
  new version does not start with and the old one takes is BLOCKED. Without the
  flag nothing changes. No records ship with this release
  ([options record](cli/docs/options-record.md)).
