### Documentation

- The example pages under `cli/examples` and three guides (quickstart, community checks, CNCF source preview) pin `--now 2026-12-25T00:00:00Z`, so the commands on them give the answers the pages state. The old September and October times fell before the last review of the embedded knowledge and gave `UNKNOWN` where the pages said `BLOCKED`. The printed-commands test now also runs the commands of every example page and fails when an example page pins a time before the one in its list.
