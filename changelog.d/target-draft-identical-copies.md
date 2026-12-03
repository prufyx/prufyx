### Changed

- `prufyx-maintainer target-draft generate` reads byte-identical copies of a definition file as one source (the path first in byte order) when the rules carry no `installPaths` or `installSurface`, and reports the others as `identical-copy`. Copies that differ in any byte still end in the stop `duplicate-crd`.
