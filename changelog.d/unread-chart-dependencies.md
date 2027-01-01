### Security

- The CRD version extractor no longer attests a release line when a Helm chart file names a dependency whose definitions it does not read. This now covers dependencies in `requirements.yaml`, repositories given as `@name` or `alias:name`, any other repository that is not a `file://` path, `file://` paths that lead outside the repository, and a `Chart.yaml` or `requirements.yaml` that cannot be read. Three ways are still not covered: a `file://` dependency that leads into a submodule, one that goes through a symbolic link, and one that names a packed chart archive (`.tgz`).
