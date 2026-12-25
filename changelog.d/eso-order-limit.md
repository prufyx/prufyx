### Fixed

- `scan` now says that External Secrets Operator older than `0.16.0` cannot go to 3.x in one step: upstream's 3.0 migration guide says such a release must upgrade to 2.x first, and the source is cited. A step from such a release to a major after 3 is reported as not confirmed. Such a jump is never `STEPWISE_PASS`, and a version that cannot be compared is never taken as allowed. The verdict stays `UNKNOWN` or `BLOCKED`.
