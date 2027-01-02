### Fixed

- The scheduled knowledge-gate re-derivation compares the facts of a line attestation instead of the extractor build that made it, names records that only lack newer releases (of the line or of the line before it) on a line of their own in the log, and prints every failure in the log with the fields that differ (a log line is cut at 512 bytes; the report file holds the counts and the first ten failures).
