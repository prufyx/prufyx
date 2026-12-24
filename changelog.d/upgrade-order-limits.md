### Fixed

- Wrong answer fixed: `check project` and `check batch` could report PASS (exit `0`) for a pair of versions that the project does not support as one step, or for a step to an older release (also one with a higher number that was released earlier), because their rules cover settings of an exact pair and not the order of versions. The released `0.1.0-beta.2` has this fault. The answer is now UNKNOWN (exit `11`) with the limit and its source; BLOCKED is unchanged. `scan` already answered UNKNOWN for these pairs.
