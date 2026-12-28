### Fixed

- The Grafana check now reads `grafana.ini` as Grafana does. Earlier versions could answer `PASS` for a file with a quoted key, a byte order mark or a value over several lines that hid a section header, although legacy alerting was on, and `BLOCKED` for a header with spaces inside it or for lines inside a multi-line value, where it was not. A byte order mark at the start is now skipped. Quoted keys, padded headers, multi-line values and the other forms the check cannot read for certain now answer `UNKNOWN`.
