### Fixed

- `scan --chart` passed a removed-values rule on a parent chart's values that hold a removed key under the chart's name. A values set with a root key equal to the chart name, or with a key the rules name under another key (an alias, `global`), is no longer complete: its values rules are `UNKNOWN` unless a key at the top level blocks.
