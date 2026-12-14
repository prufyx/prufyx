### Changed

- The pinned release-line snapshot has a fixed path, `coveragereport/data/lines-pinned.json`. The merge gate admits a change of it only as a re-pin it reproduces itself: no project removed, no date moved back or past the gate's date, every project with a later capture date equal to the base entry united with the tags of its repository, and every new project listed in the base branch's CNCF landscape list and equal to what its repository's tags give. Anything else is refused; projects that only lag their tags are all named in one run.
- `prufyx-maintainer coverage repin` builds such a re-pin from captured tag listings. With `--recheck-tags-dir` it holds back the projects released between the two listings and reports them as late.
- The README coverage block and the coverage report state the decided upgrades as counts, with the number of projects and upgrades that have a known release list and no decided upgrade. A known release list is not tested coverage.
