# Options record

`prufyx compare` has one check, "options of the program". It holds each option
you set on a container against a record of what that program takes.

## Which records are used

| Run | Records |
|---|---|
| without the flag | the records built into the program |
| `--option-records DIR` | only those of `DIR`; the built-in ones are not used |

This version ships no records. Without the flag the check does not run, and the
report says under "Not checked" that options were not checked.

A record is not signed. With `--option-records`, use only records you trust.

Where built-in records exist, the report names for each record used its basis,
"seen by starting the released program", and the two sightings: linux/amd64 and
linux/arm64, each with its date. A container of a program or release without a
record leaves the check not done. A record from your directory states no basis
and no date, and the report says so.

## What the check answers

For each option of a container in the new render:

| New version | Old version | Answer |
|---|---|---|
| refuses it | takes it | BLOCKED, with the new name when the record gives one |
| refuses it | refuses it or not known | a finding: is `--old` the version you run? |
| takes it | any | in order |
| neither taken nor refused | any | not done for this option, with a command to try it |

A deprecated option is a finding. The check is done only when every option is
decided and each command line was read in full. It is not done when the image
does not match a record (the pinned digest, or the same repository and version
tag), the container starts a wrapper or another path, or no record is of its
subcommand. It never passes.

The command of the container must be the program's name, or the image's
entrypoint when that entrypoint is the program alone. Without a command the
record must give such an entrypoint.

A program may stop reading options at a word that is no option. After such a
word, or a separate word following an option that the new record does not say
takes its value there, no later option is BLOCKED: it is at most a finding and
the check is not done.

Option values, options that exclude each other, the configuration file and
environment variables are not checked. Variables are listed by name only. No
value of an option or of a variable is printed. A word of a command line may be
a value, even when it starts with a dash, so it is printed only when a record of
that program holds it as an option name. For any other word the report gives its
place among `command` and `args`, the first word being 1, and writes `NAME` in
the command to try it. Only linux/amd64 records are used.

A BLOCKED comes only from a name in a record's `refused` list. A name that is
merely absent from the help of a program never blocks.

## Built-in records

One file, `cli/internal/optionsrecord/shipped/records.json`, pinned by its
digest in the code. Its schema is `prufyx.io/shipped-program-options/v1`: an
object with `records` and `schema`. Each entry holds `basis`, `record` (a record
of the form below, of a linux/amd64 image) and `seen`: two objects with `date`,
`digest` and `platform`, linux/amd64 first with the record's image digest, then
linux/arm64 with another. The fields stand in this order and the entries in
ascending order of project, version, program and subcommand. Anything else
refuses the whole file, and `compare` stops with exit status 3.

## Form

`DIR/PROJECT/RELEASE/PROGRAM[.SUBCOMMAND].OS-ARCH.json`, schema
`prufyx.io/program-options/v1`, with the fields `schema`, `project`, `release`,
`program`, `subcommand`, `image` (`repository`, `digest`, `platform`),
`accepted` (`name`, `takesValue`, `default`, `allowed`, `proof`), `refused`
(`name`, `newName`), `deprecated` (`name`), `forms`, `start` (`entrypoint`,
`args`), `moving` and `tool` (`reader`, `version`). Names are written without
dashes. `null` means not known. `release` is the release's published tag. It
may carry the project's own name before the version (`mimir-2.11.0`,
`PROJECT-v1.2.3`) and one `v`. An image tag matches when both name the same
version with those taken off; nothing else is taken off. The folder is the
release, with or without the `v`. A project name may hold `_`.

Object keys and name lists are in ascending order, lines end in LF and the file
ends in one newline. An unknown or missing field, a control character, a file
over 4 MiB, a record at another path, a symlink or a path writable by group or
other refuses the whole directory, and the error names the file.
