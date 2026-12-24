### Fixed

- `prufyx scan` with a knowledge database (`--knowledge-db`, or the database found by itself after `prufyx db update`) no longer answers "KNOWLEDGE INTEGRITY FAILURE" for a healthy database when every component of the call is set aside, for example only `--to linkerd=edge-24.11.8` (a version of another scheme). The database is verified as in every other scan and the answer is UNKNOWN with the gap of the component, exit `11`. A damaged, foreign, expired or rolled back database is still refused with the same reason as before.
