### Changed

- The CRD version extractor (2.20.0) clears the test and example trees of a project by location. An `external` finding under a default-excluded test or example directory no longer refuses the attestation of a line: the tree clears, and the verdict of the tree records the class of every cleared file. A symbolic link named like an install file blocks the clearing only outside the default-excluded directories. A link on a listed path, a link that the install-surface guard reads as a referrer of a tree, and an `external` finding in the open tree keep blocking.
