### Changed

- The KIND-VAL CRD check now hashes every manifest file it fetches, in the same process that parses it, and compares the digest with the sha256 pin the claim carries in `evidence.manifestPins` (`tag`, `path`, `sha256`; one pin per file, exact member names, no other evidence member). A file with no pin, another digest, or that cannot be read refuses the claim before any cluster work. The run record lists the files used with their digests.
