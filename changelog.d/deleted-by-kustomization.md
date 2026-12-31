### Fixed

- `scan` blocked on a removed API version of an object that the input's own kustomization deletes with a `$patch: delete` file. When the kustomization names both files, the object and the patch are left out and the answer is `UNKNOWN`.
