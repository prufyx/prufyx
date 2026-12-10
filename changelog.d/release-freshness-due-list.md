### Added

- `prufyx-maintainer release-freshness --due-before <time> --json` lists every embedded evidence entry that ends before the given time (kind, identifier, end date, whether it is mechanical, reviewed or unknown, and the ISO week of its end date), read-only and from the same evidence the release gate checks; the gate mode is unchanged.
