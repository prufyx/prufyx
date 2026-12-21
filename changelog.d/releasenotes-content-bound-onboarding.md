### Fixed

- Release notes snapshot: a content-bound onboarding file (`cb-<change digest>.json`, no `batchId`) is now read as the batch `cb-<first 12 of the digest>` from the change its name names; before, the first such file on main made the snapshot fail with "no batchId". A content-bound file with no change for its name, or an unreadable one, is still an error.
