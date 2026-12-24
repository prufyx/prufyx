### Added

- `prufyx compare` can hold each option set on a container against a record of
  the options its program takes, per release. An option the new version's record
  lists as refused, and the old version's record as taken, is BLOCKED. The
  program has a place for such records, and this release ships none: without
  `--option-records DIR` the report says options were not checked. With the
  flag, the records of that directory are used instead
  ([options record](cli/docs/options-record.md)).
