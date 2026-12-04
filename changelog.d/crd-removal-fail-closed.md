### Fixed

- CRD removal extractor 2.17.0: a release line is no longer attested when a definition or served version can be lost without the extractor seeing it: in a file outside the listed paths, inside a string or nested object, under a reviewed exclusion, at the listed paths, or within the line's patch releases. The remaining limits are listed in the extractor documentation. Attestations made by earlier versions are not changed by this fix.
