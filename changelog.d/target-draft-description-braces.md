### Fixed

- `prufyx-maintainer target-draft` reads a CustomResourceDefinition whose only `{{` text is quoted in schema descriptions. A file with `{{` anywhere else is still unreadable as `template syntax`.
