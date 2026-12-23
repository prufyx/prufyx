# own-metrics

Which metrics and label names does a released program serve at start, and
which of them are gone in the next release line?

- `run PROGRAMS OUT RELEASES... --reader IMAGE@DIGEST` starts every release
  twice (no network, read-only, no capabilities, user 65534, 512 MB, 128
  processes, no host mounts) and reads `/metrics` from a second container that
  shares only its network namespace. Config files are written into a named
  volume, writable directories are tmpfs.
- `report PROGRAMS OUT RELEASES... --notes DIR` compares neighbouring lines. A
  name that differs between two starts of one release is left out. A rename
  counts only when help text or release notes say so.
- `clean OUT` removes the images the run pulled.

`RELEASES` are tables written by `tools/own-flags` (`resolve`). Nothing is
pulled from Docker Hub without `--hub-not-before` and `--hub-max`.

What this cannot see: a metric that appears only under traffic or with a
cluster behind the program. "gone" therefore means "not served at start".

Tests: `python3 -m unittest discover -s tools/own-metrics`.
