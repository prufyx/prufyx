### Changed

- `prufyx-maintainer evidence repin` accepts `--chart-sources`, `--chart-sources-out` and `--pinned-lines` to renew the reviewed rows of `cli/internal/chartidentity/data/chart-sources.json` when every cited line span is byte-identical at a strictly newer patch release on the pinned release line of the cited commit. The weekly evidence renewal workflow hands the table to the tool and carries a renewed table into its pull request, outside the signed statement chain, so that pull request keeps its human review.
