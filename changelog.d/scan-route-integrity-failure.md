### Fixed

- `prufyx scan` and `prufyx plan` no longer stop with `KNOWLEDGE INTEGRITY FAILURE` (exit 3) for a custom-resource project whose declared versions equal the reviewed pair of one of its rules that reads no fact of the custom-resource set, for example Velero 1.16.2 to 1.18.0. The route is reported as for any other pair. Such rules are still decided only by `check cncf`.
