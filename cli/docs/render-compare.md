# Comparing two renders

**Not available in a released program.** The command is built and switched off.

You render your chart for the installed and for the proposed version with your
own Helm and your own values. Prufyx reads the files and runs no template and
no network request.

```sh
helm template RELEASE CHART --version OLD --namespace NS -f values.yaml \
  --is-upgrade --include-crds --kube-version 1.34 > old.yaml
helm template RELEASE CHART --version OLD --namespace NS -f values.yaml \
  --is-upgrade --include-crds --kube-version 1.34 > old-again.yaml
helm template RELEASE CHART --version NEW --namespace NS -f values.yaml \
  --is-upgrade --include-crds --kube-version 1.34 > new.yaml

prufyx compare --old old.yaml --old-again old-again.yaml --new new.yaml \
  --to kubernetes=1.34.0 --rendered-for 1.34 --renders-include-crds \
  --cluster-matches-old \
  --current-kubernetes 1.33 --distribution official_upstream
```

`--old`, `--old-again` and `--new` each take a file or a folder. Of a folder the
`*.yaml`, `*.yml` and `*.json` files are read; any other entry leaves the checks
over that side not done.

Give `--api-versions` to Helm too if your chart chooses objects by the APIs the
cluster serves.

## What you declare

| Flag | Meaning | Without it |
|---|---|---|
| `--old-again` | a second render of the installed version | no field finding is BLOCKED |
| `--cluster-matches-old` | the cluster holds what `old.yaml` shows | no field finding is BLOCKED |
| `--rendered-for` | the Kubernetes version the files were rendered for | the report says it is not known |
| `--renders-include-crds` | the renders were made with `--include-crds` | the definitions check is not done |
| `--current-kubernetes`, `--distribution` | what the cluster runs now | no API version finding is BLOCKED |

You also declare by running the command that `new.yaml` is everything that will
be applied.

## The answer

The first line is the verdict, BLOCKED or UNKNOWN; the line under it says how
many checks were done. A check counts as done when it could have found the
break; otherwise the reason is given. If you have fixed files and render
nothing, you may give the old file again as `--old-again`; the report says so.
If you do that with a rendered chart, a random value in a fixed field can give a
wrong BLOCKED.

The exit status is 10 with a BLOCKED finding and 11 otherwise; 2 for a usage or
input error and 3 when the knowledge fails its integrity check. It is 0 only
through `--fail-on blocked` or `--fail-on none`, with a note on standard error,
and not while the new side uses an API version the target does not serve without
a BLOCKED finding for it.

The report names objects, field paths and line numbers. From your files it
copies no value except image references. `--redact` replaces names, namespaces,
images and file names with digests; field paths stay.

1. **Fields that may not change**: in built-in kinds, for a normal update.
2. **API versions the target serves**: the answers of `prufyx scan` over
   `new.yaml`.
3. **Custom resource definitions**: added, removed, changed, or a version that
   is served no longer, and whether the file came from `crds/`.
4. **Container images**: before and after, for built-in workloads.

## What it does not check

- How the application itself behaves.
- Whether your cluster holds what the old render shows.
- Values you set that the new version no longer reads.
- Options in container arguments and in configuration files.
- Custom resources: their fields and their served versions. They are counted by
  kind.
- Images named in custom resources, in arguments or in environment variables.
- Objects created by hooks, and others that are created anew and not updated:
  their fields are not compared.
- What an operator creates from your objects.
- Whether a definition that a release no longer holds is deleted by it.
- Documents holding unrendered template text such as `{{` or `${`: they are not
  read, and the checks over that file are not done.

A render is at most 8 MiB and 256 documents. Large charts can exceed this.
