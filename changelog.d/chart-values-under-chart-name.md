### Fixed

- `scan --chart` passed a removed-values rule on a parent chart's values that hold a removed key under the chart's name. When the values have a root key equal to the chart name, or a key the rules name under another key (an alias, `global`), no values rule passes: it is `UNKNOWN`. A refused key at the top level still blocks, and so does a required key that stands nowhere in the values. With a one-word key name (for example `enabled`), the same word below another key makes the values rules `UNKNOWN`.
