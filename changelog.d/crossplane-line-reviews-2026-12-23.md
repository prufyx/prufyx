### Changed

- `scan` again decides custom-resource versions on the Crossplane upgrade from 2.3 to 2.4, and now also from 2.4 to 2.5: the extractor derives both release lines from upstream source and finds no version that stops being served. The answer covers that family only, so the upgrade as a whole stays `UNKNOWN`. The coverage figures do not change, because the pinned release-line snapshot does not yet hold the newest Crossplane releases.
