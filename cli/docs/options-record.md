# Options record

`prufyx compare --option-records DIR` adds one check, "options of the program".
It holds each option you set on a container against a record of what that
program takes. Without the flag the check does not run. No records are included,
and a record is not signed: use only records you trust.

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

Option values, options that exclude each other, the configuration file and
environment variables are not checked. Variables are listed by name only. No
value of an option or of a variable is printed. Only linux/amd64 records are
used.

## Form

`DIR/PROJECT/RELEASE/PROGRAM[.SUBCOMMAND].OS-ARCH.json`, schema
`prufyx.io/program-options/v1`, with the fields `schema`, `project`, `release`,
`program`, `subcommand`, `image` (`repository`, `digest`, `platform`),
`accepted` (`name`, `takesValue`, `default`, `allowed`, `proof`), `refused`
(`name`, `newName`), `deprecated` (`name`), `forms`, `start` (`entrypoint`,
`args`), `moving` and `tool` (`reader`, `version`). Names are written without
dashes. `null` means not known.

Object keys and name lists are in ascending order, lines end in LF and the file
ends in one newline. An unknown or missing field, a control character, a file
over 4 MiB, a record at another path, a symlink or a path writable by group or
other refuses the whole directory.
