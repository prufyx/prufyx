### Changed

- Renewed 27 line attestations by re-deriving them with the current extractor builds against the same pinned tags (the extractor build changed since the earlier attestations: the code digest changed for all 27 lines and the extractor version for 7 of them): CoreDNS 9, python-tuf 11, AWX Operator 5 and Cyclops 2. Each run was re-derived byte for byte before it was applied. The new end dates are 16 February 2027 (Cyclops), 3 March (AWX Operator), 9 March (python-tuf) and 16 March (CoreDNS).
