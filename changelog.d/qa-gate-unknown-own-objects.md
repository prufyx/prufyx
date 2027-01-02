### Fixed

- The release check now also scans an object of a project's own API group that the target release does not have (an unknown Kind, an unknown version, or a removed older version), and reports any pass claim for such input as a wrong pass.
- The release check now compares the rise of unowned removals with the last accepted count even when the check itself has changed.
