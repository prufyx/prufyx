### Changed

- The KIND-VAL CRD check now compares every manifest file it fetches with the sha256 pin the claim carries in `evidence.manifestPins` (`tag`, `path`, `sha256`; one pin per file, exact member names, no other evidence member; the reviewed controls are pinned by `controls.json`). Before the first cluster call, each cited file is fetched once and its digest checked; a file with no pin, another digest, or that cannot be read refuses the run.
