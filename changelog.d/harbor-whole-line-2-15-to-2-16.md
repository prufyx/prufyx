### Added

- One reviewed target-line rule for Harbor 2.15 to 2.16 (docker-compose installer `--with-chartmuseum` rejected), backed by a read of `make/install.sh` at every release tag of both lines (byte-identical at v2.15.0 to v2.15.5 and at v2.16.0). It is a target check that says nothing about when the option was removed, keeps its configuration predicate, and any version outside the two lines stays UNKNOWN. The coverage report also records that the Harbor core project defines no custom resource definitions (family applicability, read at tag v2.16.0 only).
