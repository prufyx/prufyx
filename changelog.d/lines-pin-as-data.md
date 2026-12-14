### Changed

- The pinned release-line snapshot has a fixed path, `coveragereport/data/lines-pinned.json`. The merge gate admits a change of it only as a re-pin it reproduces itself: no project removed, no date moved back or past the gate's date, every project with a later capture date equal to the base entry united with the tags of its repository, and every new project listed in the base branch's CNCF landscape list and equal to what its repository's tags give. Anything else is refused.
- `prufyx-maintainer coverage repin` builds such a re-pin from captured tag listings.
