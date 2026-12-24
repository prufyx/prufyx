### Fixed

- Wrong sentence fixed: `scan` called finished rendered output "unrendered templates" when a ConfigMap or a Prometheus rule held literal `${...}` or a dashboard placeholder such as `{{pod}}`. These are now read: string values directly under `data` of a ConfigMap may hold `${...}` and a bare `{{name}}`; the `expr`, `annotations` and `labels` of a PrometheusRule may hold `${...}`, and annotations and labels also Prometheus alert templates. Keys, names, labels and every other field are still left unread, and the answer now says which field it was.
- This changes exit codes for pipelines: an input held back only by such text can now exit 0 where it exited 11.
- Wrong sentence fixed: `scan` said a project "is not in the catalog" when the catalog lists it without a component identity (`curiefense`). It now says the project is in the catalog and that scan reads no knowledge about it yet.
