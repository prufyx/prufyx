### Fixed

- `scan` now names the upgrade order limit of a project it holds no knowledge for, as `check project` does. For Ceph from `15.2.17` to `20.2.4` it says that upstream's steps to `20.2` start at `18.2.0` or later and cites the source, besides saying that it knows nothing about Ceph. For a project whose limit the route breaks at a step in between, such as mariadb-operator, the reason now speaks of the step you asked for, from and to as you gave them, not of the version where the route stops. The answer stays UNKNOWN and the exit code does not change.
