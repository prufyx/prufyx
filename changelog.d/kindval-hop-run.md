### Added

- `kindval hop` runs the add-on upgrade hops of a v4 claims file on a kind cluster: it installs the from chart, seeds objects, probes readiness, upgrades the release in place with the same values, probes again and writes the hop run file that `evaluate` reads.
- It refuses a chart repository that is private, numeric, wildcard-DNS or resolves to a non-public address before any fetch to the named host, requires both chart packages pinned by sha256 (a mismatch is `chart-digest-mismatch`), passes helm and kubectl a closed environment, and redacts every free text before the run is written.
- The eight add-on hop controls now have their chart: nine small packages carried by the tool, built the same way every time.
- The runner was tested with fakes of kind, helm and kubectl only and has never been run on a cluster.
