### Fixed

- `prufyx catalog checks --project NAME` no longer calls a project unknown when it is listed in the community catalog but has no rules yet. It now says the project is listed and has no rules yet, with exit code 0, like any other listed project without rules. A name that is not listed is still refused.
