# own-flags

Asks a released program which command-line flags it has, and compares two
releases. For people who write their own manifests and want to know which of
their options a newer image no longer accepts.

This is a measurement tool, not part of the `prufyx` command.

```
python3 own_flags.py resolve programs.tsv OUT
python3 own_flags.py run OUT/releases.tsv OUT --notes OUT/notes
python3 -m unittest test_own_flags
```

`python3 own_flags.py names LIST.tsv OUT.tsv` takes a list of flag names with
two image digests each (columns `project name kind from to image digest_from
digest_to binary subcommand`) and says what the two programs show for each
name. `testdata/flag-names.tsv` is such a list, made of public release facts.

`digest IMAGE TAG...` prints image digests, and `one` asks about a single flag
with everything on the command line (`--project --name=--x --old --new --raw
--ledger`, optionally `--entry-old/new` and `--words-old/new`). Pulls are
counted and paced in the ledger file, and `clean LEDGER` removes the pulled
images. `one` pulls from Docker Hub only with `--hub-ledger PATH`, which never
counts more than 30 pulls. `tags IMAGE PATTERN` lists tag names; it and
`digest` pull nothing.

`resolve` takes the newest release of each of the last six release lines from
the project's release list and records the image digest. `run` prints the help
of every release twice, compares each release with the one before, and starts
the newer release with every flag that disappeared.

A flag counts as BLOCKED only when the newer program refuses to start with it
and the older one does not refuse it. A flag that is missing from the help but
accepted is not blocked: programs can hide flags from their help.

The programs run here are not trusted. Run this on a throwaway machine. Images
are pulled by digest and run without network, mounts, capabilities or
environment from the host, as an unprivileged user, with limits on time,
memory, processes and output.

A rename is reported only when exactly one flag disappeared and exactly one
appeared with the same name apart from punctuation, or with the same help text.
