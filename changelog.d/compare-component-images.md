### Added

- `prufyx compare` says BLOCKED when a container of an upstream Kubernetes component image sets an option or feature gate that the component was seen to refuse on that release or an earlier one. It looks at no other option of that container and never counts it as checked.
