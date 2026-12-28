### Fixed

- The Grafana check now reads `grafana.ini` as Grafana does. Earlier versions could answer `PASS` for a file with a quoted key, a byte order mark or a value over several lines that hid a section header, although legacy alerting was on, and `BLOCKED` for a header with spaces inside it or for lines inside a multi-line value, where it was not. A byte order mark at the start is now skipped. A child section such as `[alerting.x]` can set a key of `[alerting]` and was ignored. Child sections of `alerting`, quoted keys, padded headers and multi-line values now answer `UNKNOWN`.
