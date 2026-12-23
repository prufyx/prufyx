### Changed

- `scan` again decides custom-resource versions on the Crossplane upgrade from 2.3 to 2.4, and now also from 2.4 to 2.5: the extractor derives both release lines from upstream source and finds no version that stops being served. The answer covers that family only, so the upgrade as a whole stays `UNKNOWN`. The pinned release-line snapshot now holds Crossplane 2.5.0 and the newest patch releases, and the decided figure goes from 115 to 116 of 1216 upgrades: 2.3 to 2.4 and 2.4 to 2.5 are newly counted, and 1.20 to 2.0 leaves the window of the last five upgrades.
