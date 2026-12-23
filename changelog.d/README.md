# Changelog fragments

Each pull request that changes user-visible behaviour adds one file
`changelog.d/<short-slug>.md` instead of editing `CHANGELOG.md`. This keeps
parallel pull requests from conflicting on the changelog.

Format:

```markdown
### Added

- What a user can now do, in one or two sentences.
```

The first line is `### ` plus one of `Added`, `Changed`, `Fixed`, `Security`,
`Documentation`, or `Added (workflows)`. The rest is one or more bullets
written as in `CHANGELOG.md`. The slug is lowercase letters, digits and `-`.

At release cut, `prufyx-maintainer release-prepare` (see
`cli/docs/releasing.md`) runs `scripts/changelog-assemble.sh`, which moves the
fragments into `CHANGELOG.md` below the generated block, grouped by section, and
deletes them. It then merges repeated headings and renames the entry to the
version. `scripts/changelog-assemble.sh --check` validates the format of the
fragments without changing anything.

That check does not read the text. The release docs check does, at the cut: a
line that speaks of projects, pairs, versions, coverage, attestations or CNCF
must not carry a bare number. Versions such as `1.30` or `v1.2.3`, dates, exit
codes, sizes with a unit and inline code are allowed; a count such as "seven
projects" must not be written with digits. Otherwise `release-prepare` refuses
and names the line.
