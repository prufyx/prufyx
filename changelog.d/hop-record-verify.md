### Added

- kindval: a `kindval verify` subcommand that asks the hop record checker whether a written record holds, over local files only, and prints one line (ADMIT, HOLD or REFUSE with a closed reason, exit 0, 3 or 4). The runner names come from a registry kept by the operator of the boxes, looked up by the digest of each run file; it shows that two run files were registered to two box instances, not a proof of two machines. Reference-only and display-only; no real run was verified, nothing is published.

### Changed

- kindval record: `--out` is created and never replaced, and the command refuses to start when it exists. The cases the record checker refuses print REFUSE and the checker's reason instead of HOLD, and exit 4.
