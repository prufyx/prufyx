### Fixed

- Wrong answer fixed: `check project` and `check batch` could end with a scoped PASS (exit `0`) for a pair of versions that the project does not support as one step, for example Ceph `15.2.17` to `20.2.4` or mariadb-operator `25.8.4` to `25.10.4`, because their rules cover settings of an exact pair and not the order of versions. The released `0.1.0-beta.2` has this fault. The answer is now UNKNOWN (exit `11`) with the limit and its source; BLOCKED is unchanged. Limits are known for the projects in `scripts/qa-auto/source_floors.json` only.
