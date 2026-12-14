### Changed

- The pinned release-line snapshot has a fixed path, `coveragereport/data/lines-pinned.json`. The merge gate admits a change of it only as a re-pin it reproduces itself: the same projects, no date moved back or past the gate's date, and every project with a later capture date equal to the base entry united with the tags of its repository. Anything else is refused.
