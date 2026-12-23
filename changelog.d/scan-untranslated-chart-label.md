### Fixed

- `prufyx scan` no longer reports an ordinary installation as `VERSION_CONFLICT` when its `helm.sh/chart` label names a chart of the project that the reviewed chart table cannot translate into an application version (for example external-secrets, with labels and image all at the same version). Such a label now says nothing, neither confirming nor contradicting; a chart label that is translated, and an image or label that disagrees, are still judged and still conflict.
