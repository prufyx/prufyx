### Coverage since the previous release

previous = tag `v0.1.0-beta.0`, commit 0123456789ab, counts sha256 `f2f2d879d00685bdff0e54b359baec028e50dd6c7066fda0e40ec6b8b4e8862c`; current counts sha256 `28f56dbe20472ef3a8ef8fb6d7265bdaf3732b9ee842013637d63c07c5e1cae5`.

The counts carry the number of valid rules per project, not rule ids, so rules added are the per-project change of that number.

Projects added with at least one decided upgrade (1): `newone`

Projects added to the release-line snapshot: release list known, no decided upgrade, not tested coverage (1): `zcomm (community)`

Projects removed (1): `gone`

In projects present in both releases: upgrade pairs added 1, removed 0, decided pairs gained 1, lost 1. Valid rules in all projects: 4 -> 4 (0).

| Project | Pairs added | Pairs removed | Decided gained | Decided lost | Valid rules |
| --- | --- | --- | --- | --- | --- |
| `alpha` | 1 | 0 | 1 | 0 | 1 -> 2 (+1) |
| `beta` | 0 | 0 | 0 | 1 | 1 -> 1 (0) |

- `alpha` gained a decision: 1.0 -> 1.1 (G -> B)
- `beta` lost a decision: 1.0 -> 1.1 (B -> G)

