### Fixed

- `compare` no longer calls a removed option or feature gate of a Kubernetes component a refused API version: the finding names the option, and its BLOCKED line says that a program does not start. A thing the target removed that no rule blocks is now listed under Findings; before, it held the exit code without being printed.
