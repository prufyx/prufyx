# Comparing what you run with what you would run

`prufyx compare` reads two sides, the manifests of the installed version and of
the proposed version, and says what the step between them would break, as far as
its checks reach. It runs no template, starts nothing and makes no network
request. The answer is BLOCKED or UNKNOWN. It never says that an upgrade is
fine.

## Run it on two renders

Render both sides with your own Helm and your own values, and the installed
version a second time:

```sh
helm template RELEASE CHART --version OLD --namespace NS -f values.yaml \
  --is-upgrade --include-crds --kube-version 1.34.0 > old.yaml
helm template RELEASE CHART --version OLD --namespace NS -f values.yaml \
  --is-upgrade --include-crds --kube-version 1.34.0 > old-again.yaml
helm template RELEASE CHART --version NEW --namespace NS -f values.yaml \
  --is-upgrade --include-crds --kube-version 1.34.0 > new.yaml
chmod go-w old.yaml old-again.yaml new.yaml

prufyx compare --old old.yaml --old-again old-again.yaml --new new.yaml \
  --to kubernetes=1.34.0 --rendered-for 1.34 --renders-include-crds \
  --from kubernetes=1.33.0 --distribution official_upstream \
  --cluster-matches-old
```

A file that is writable by group or others is refused with exit 2, and with
umask 002 a redirected file is; hence the `chmod go-w`. It applies to the values
files and the `.tgz` packages too.

Give `--api-versions` to Helm too if your chart chooses objects by the APIs the
cluster serves.

To have the chart packages checked as well:

```sh
helm pull CHART --version OLD
helm pull CHART --version NEW
prufyx compare ... --old-chart CHART-OLD.tgz --new-chart CHART-NEW.tgz \
  --helm-values values.yaml --helm-values-complete
```

For a chart kept in your own git, `--version` is ignored for a directory and
`helm pull` does not work on one. Check out the installed revision, render the
directory (`helm template RELEASE ./chart ...`) and run
`helm package ./chart -d old/`; do the same for the proposed revision with
`new.yaml` and `-d new/`, and give the two `.tgz` files to `--old-chart` and
`--new-chart`.

## Run it on plain files

If you write your manifests yourself and no tool renders them:

```sh
prufyx compare --old now/ --new next/ --plain-files \
  --to kubernetes=1.34.0 --cluster-matches-old
```

`--old`, `--old-again` and `--new` each take a file or a folder. Of a folder the
`*.yaml`, `*.yml` and `*.json` files are read; any other entry leaves the checks
over that side not done. A file that is writable by group or others is refused
(`chmod go-w FILE`).

## What you declare

The report repeats every declaration. The files cannot show these things.

| Flag | Meaning | Without it |
|---|---|---|
| `--old-again` | a second render of the installed version | no field finding is BLOCKED |
| `--cluster-matches-old` | the cluster holds what the old side shows | no field finding is BLOCKED |
| `--rendered-for` | the Kubernetes version the renders were made for | the checks of fields and API versions are not done |
| `--renders-include-crds` | the renders were made with `--include-crds` | the definitions check is not done |
| `--plain-files` | no tool rendered these files; replaces the three above | |
| `--from kubernetes=`, `--distribution` | what the cluster runs now | no API version finding is BLOCKED |
| `--from NAME=`, `--to NAME=` | versions of cortex, prometheus or thanos | they are read from the workload labels, when the image agrees |
| `--helm-values-complete` | the values files are all the values you set | the values checks stay not done |

You also declare by running the command that the new side is everything that
will be applied.

## The answer

The first line is the verdict. The line under it says how many checks were done:

```text
Checks done: manifests 2 of 3, chart 1 of 3, application 0 of 1 image.
```

A check counts as done when it could have found the break. Otherwise it is "not
done", with the reason. Without the two chart packages the chart checks are "not
asked". The application count is over the containers whose image, command or
arguments change, and those of a component whose version changes although the
image is written the same way (a mutable tag).

The application rules are "not done" when an image that is not an image
reference is written differently on the two sides, when the old image's tag
names another cortex or thanos version than the one the step is asked from, when
containers are not written as a list, and when a custom resource changes its
image or version field, or changes while it holds a pod template.

The exit status is 10 with a BLOCKED finding and 11 otherwise; 2 for a usage or
input error and 3 when the knowledge fails its integrity check. It can be 0
through `--fail-on blocked` or `--fail-on none`, with a note on standard error,
though not while the new side uses an API version the target does not serve without
a BLOCKED finding for it.

The report names objects, field paths, line numbers, image references, values
key paths and the names of environment variables and ConfigMap entries. It
prints none of your values except image references. `--redact` replaces names,
namespaces, images, file names, values key paths and entry names with digests;
field paths stay, with the names you chose in them (map entries such as data,
label and annotation keys) replaced too.

## The checks

| Check | Needs | Can say BLOCKED |
|---|---|---|
| Fields that may not change, in built-in kinds | both sides and the second render | yes, with `--cluster-matches-old` |
| API versions the target serves | the new side | yes, the answers of `prufyx scan` |
| Custom resource definitions the renders hold | renders with `crds/` | no |
| The Kubernetes version the new chart needs | both packages | yes |
| Keys the new values schema does not allow | packages and values | yes, with `--helm-values-complete` and one values file |
| Values you set that the new chart no longer reads | packages and values | no |
| Reviewed rules on removed container arguments and configuration keys | both sides | yes, as the rule says |

The check of the values schema compares key names, and the check of values that
are no longer read reads the chart as text without rendering it. Both can name a
problem and can never say that there is none, so they stay "not done".

The Prometheus configuration keys are read from the file of the installed
version. The answer holds for the new side when the file, the way it is mounted
and the container's command and arguments stay the same; otherwise it is "not
done".

The report also lists the container images before and after. That list is
information and is not counted.

## What it does not check

- How the application itself behaves.
- Whether your cluster holds what the old side shows.
- Options, their values, defaults and start settings of an image, beyond the
  reviewed rules for cortex, prometheus and thanos.
- Environment variables. Their names are listed; their values are not read.
- Configuration files, beyond the reviewed Prometheus configuration keys. A
  ConfigMap entry that changes is named, and so is a ConfigMap that only one
  side writes (a new name is one of each).
- The command line an operator makes from a custom resource. An image named in a
  custom resource is listed.
- Custom resources: their fields and their served versions. They are counted by
  kind.
- The application version that comes with a chart.
- Objects created by hooks, and others that are created anew and not updated:
  their fields are not compared.
- Whether a definition that a release no longer holds is deleted by it.
- That the chart packages you give are the ones your renders were made from.
- Documents holding unrendered template text: they are not read, and the checks
  over that side are not done.

A render is at most 8 MiB and 256 documents. A chart package is at most 32 MiB,
and a values file 1 MiB. Large charts can exceed the render limit. A chart with a
file nested beyond the limits is not read: its chart checks are not done.
