### Changed

- The custom-resource version extractor (`crd.version-removal` 2.22.0) reads definitions whose kind starts with a lower-case letter, such as `postgresql`. Known limit: an object of such a kind in your manifests is not read, so a scan that holds one reports `UNKNOWN` instead of passing any project's custom-resource versions.
