### Changed

- `extract apply --renew-attestations` now renews a mechanical rule at the same extractor build when only `derivedAt`, `reviewedAt` and `validUntil` differ. The sources and everything else must be equal, the new `derivedAt` and `validUntil` must be later than the stored ones, `reviewedAt` must equal `derivedAt`, and the lease must not be longer than the stored one. Any other difference refuses the whole merge, as before.
