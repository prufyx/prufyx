### Added

- For a project that `scan` does not evaluate and has no change list for, the reports name the upstream release pages inside your step and the date they were last read. They say nothing about what the pages contain, and the verdict stays UNKNOWN.
- Knowledge packages carry these addresses only for clients from `v0.1.0-beta.5` on. A community project can be named as owner/repository; the list ships empty.
- The knowledge gate admits a new or changed release notes address record only with an owner approval (subject `releaseNotes`) on top of the git check; a renewal of its dates alone needs none.
