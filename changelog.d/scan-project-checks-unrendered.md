### Changed

- The `scan` project checks give no blocker when a template action among the inputs may write YAML that is not read: any `{{` in a document that is left out; in a comment, any action but a single word or a `.Release` or `.Chart` name; and in a document that is read, any action but a name with its fields (not under `.Values` or `.Files`) or a rule variable with functions that take no argument. The result is then unknown; pass rendered manifests.
