### Added

- hoprecord: a reference-only format and checker for upgrade-test records of add-on hops on a kind cluster. It is display-only and never an input of a decision. One run alone is a hold, a record needs two runs from two distinct runners, and readiness is derived from the stage and probe results, never read from a word in the run file. Nothing calls it yet and no record is published.
