# Comparing what you run with what you would run

`prufyx compare` reads two sides, the manifests of the installed version and of
the proposed version, and says what the step between them would break, as far as
its checks reach. It runs no template, starts nothing and makes no network
request. The answer is BLOCKED or UNKNOWN. It never says that an upgrade is
fine.

This page is about that form, `--old` and `--new`. The other form of the
command, `--before DIR --after DIR`, takes a repository before and after a change
and does run `helm` and `kustomize`: see
[compare-repository.md](compare-repository.md). The flags of the two forms cannot
be mixed.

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
helm template RELEASE CHART --version NEW --namespace NS -f values.yaml \
  --is-upgrade --include-crds --kube-version 1.34.0 > new-again.yaml
chmod go-w old.yaml old-again.yaml new.yaml new-again.yaml

prufyx compare --old old.yaml --old-again old-again.yaml --new new.yaml --new-again new-again.yaml \
  --to kubernetes=1.34.0 --rendered-for 1.34 --renders-include-crds \
  --from kubernetes=1.33.0 --distribution official_upstream \
  --cluster-matches-old
```

A file that is writable by group or others is refused with exit 2, and with
umask 002 a redirected file is; hence the `chmod go-w`.

Give `--api-versions` to Helm too if your chart chooses objects by the APIs the
cluster serves.

If `helm template` stops with an error about the values or the Kubernetes version, that is already the answer.

## Run it on plain files

If you write your manifests yourself and no tool renders them:

```sh
chmod -R go-w now next
prufyx compare --old now/ --new next/ --plain-files \
  --to kubernetes=1.34.0 --cluster-matches-old
```

`--old`, `--old-again` and `--new` each take a file or a folder. Of a folder the
`*.yaml`, `*.yml` and `*.json` files are read; any other entry leaves the checks
over that side not done, except a file that cannot hold an object (README,
LICENSE, CHANGELOG, an ignore file, a markdown or image file) and the `.git`
folder; both are only skipped. A file that is writable by group or others is
refused (`chmod go-w FILE`).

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
| `--from NAME=`, `--to NAME=` | versions of cortex, prometheus or thanos | they are read from the workload labels, when the image agrees, or from the image tag |
| `--project-image NAME=REPOSITORY` | this image repository is your build or mirror of cortex, prometheus or thanos | its images are not known to be that project's (see below) |

A version is read from the tag only for the project's own repositories
(`quay.io/cortexproject/cortex`, `quay.io/prometheus/prometheus`,
`quay.io/thanos/thanos` and their Docker Hub names) and for those you declare
with `--project-image`, when the tag is a plain X.Y.Z without a digest; the report then says "read from the image tag". Any
other tag or repository gives no version. A flag that contradicts the tag of
one of the project's own repositories is refused with exit 2. One run takes one
version of each project: where the workloads of one run two versions, compare
each version's objects in a run of their own.

## Images from your own registry

If you run cortex, prometheus or thanos from a mirror or as your own build,
declare the repository, without tag or digest, as with `prufyx scan`:

```sh
prufyx compare --old old/ --new new/ --plain-files --to kubernetes=1.34.0 \
  --project-image thanos=registry.example.com/thanos
```

The flag takes the same names as in scan and may be repeated; one repository
belongs to one of them. The rules of that project are then asked about the
containers of that image. Without `--from` and `--to`, a plain X.Y.Z tag of it
is read as the version, and the report says it was read from an image you
declared. A tag of your own build may name anything, so a flag stands against
it and is never refused for it. The rules still need the tag to be the version
in the image they read (cortex and thanos: the new one; prometheus: the old
one, whose configuration is judged), and the report says where an application
was not checked.

A declaration can be wrong, so it only adds to the answer. The containers are
read without your declarations too: every finding of that reading stays, and
only that reading makes an application count as checked. An image that rests on
your declaration alone is asked about, and is listed as not counted. A finding
or a rule that holds on the strength of the declaration says "rests on your
--project-image declaration, not on a recognised image". The verdict of the
whole comparison is never a pass: it is BLOCKED or UNKNOWN.

A repository that compare knows to be published by another project is refused
with exit 2, and a declared repository that no container of a built-in workload
has an image of is named in the notes. A declared image pinned by a digest with
no tag is not read.

A finding in one workload does not make another one count as checked: a
workload whose arguments or configuration file were not read is named, with the
next step.

Without the flag, `--from` and `--to` alone do not make a rule read an image
of your own repository.

You also declare by running the command that the new side is everything that
will be applied.

## The answer

The first line says what differs between the two sides. The line under it is the
verdict, and the next one says how many checks were done:

```text
With your files this step changes only: image example/web:1.0.0 becomes example/web:2.0.0; version and chart labels and checksum annotations in 7 objects.
UNKNOWN: 1 of 1 application NOT checked.
Checks done: manifests 2 of 3, applications 0 of 1.
```

The first line is a fact about the two sides, not a promise that the step works.
It says "only" when every difference is one it names (images of containers in
built-in workloads, the `version`, `chart`, `helm.sh/chart` and
`app.kubernetes.io/version` labels of objects, and `checksum/` annotations) and
nothing was left unseen. Anything else is counted as "other changes in N
objects", a changed selector among them. "only" is also not said when a document
was not read, the data of a Secret differs between the two sides or cannot be
compared (one written the same way on both sides does not count), a tag that
can move is written the same way on both sides, an object is written twice or
has no name, or `--renders-include-crds` is not given.

Under "Changed" the report names, for each of those objects, the fields that
differ (of a container: `ports`, the probes, `env`, `securityContext`,
`volumeMounts` and the rest; of the pod: `volumes` and the rest; labels and
annotations by name), and objects that are new or gone. Under a changed field
it writes, at most three differences for a field, what differs and, where the
value is on the list below, the old and the new value, for example
`ports changed ([http].containerPort 8989 -> 3001)` or
`env changed ([MODE].value changed)`.

A value is printed only if it is an image reference in the image field of a container (containers, initContainers, ephemeralContainers), an apiVersion or a kind, or, in a field the Kubernetes API itself defines, a number, true or false, a quantity (10Gi, 500m) or one of the words the API allows there (ClusterIP, Recreate); never a value from env, command, args, annotations, labels, custom resource fields, StorageClass or driver parameters, ConfigMap, Secret, webhook addresses or a field the API does not define.

No option switches other values on, and `--redact` leaves changed values out.
The fields on the list are written in the program: a field that is not there is
only said to have changed. A text that a Secret of any of the renders holds
(`stringData`, or `data` decoded or not) is not written in the report when,
once the whitespace at its ends is trimmed, it has four bytes or more: a value
equal to it, or holding one of six bytes or more; elsewhere such a text reads
`[withheld]`. A shorter text is not withheld, nor is a value in a field that
is left as it is: the schema, the verdict, the id and the state of a check,
the apiVersion and the kind, the target, the input files and what was
declared. A part of a longer value of a Secret is not known as one.
The names of objects, keys, variables and containers are written as they are,
so read the report before you pass it on. What is added or removed is named
without its value; an entry of a list without names, such as a rule of a role,
is counted.
The list holds 30 entries and says how many more there are. Where the two sides
differ, "nothing found" is not said.

Some charts make a certificate, a password, a name or a time anew on every
render. A field that differs between two renders of one version (`--old` and
`--old-again`, `--new` and `--new-again`) is not compared between the versions:
the first line names it once, as something that was not seen. The other fields
of the same object are compared. Without `--new-again`, a value the new version
alone makes anew reads as a change.

An application is one image repository. While any was not checked, the line with
the verdict says how many, and "nothing found" is not said; nor is it when no
image or option changes, since no application was checked then.

An image written the same way on both sides is not taken as the same when its
tag can move: no tag, `latest`, `stable`, a major or major.minor tag, or any
other tag without a full version or a date, and no digest.

A check counts as done when it could have found the break. Otherwise it is "not
done", with the reason, or "done in part" when the only thing left out is
objects of a built-in kind the fields table does not know (for one, a
NetworkPolicy): they are counted under "Not covered", and the check is not
counted as done. Where neither side holds a definition, the definitions check
says "nothing to compare" and is not counted as done; definitions applied by
hand, outside the files, are not seen. The application count is over the images
whose container changes image, command or arguments, those of a component whose
version changes although the image is written the same way, and those whose tag
can move.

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

`blocked` lowers only the UNKNOWN of a comparison. When nothing was compared,
it does not: the exit status stays 11, and only `none` gives 0. The report and
standard error say "nothing was compared". That is the case when something
differs, or was not read, and no check held an object that changes against the
other side, by its fields, its definition or a program rule: for a change of
custom resources only, also beside objects that stay the same, or with no object
that both sides write. An object that does not change, or that differs only in
labels and annotations, a Secret (no check reads its data), the list of images
and what one side alone holds do not count. Two sides that were read in full and
in which nothing differs were compared; version and chart labels are no
difference by themselves, and neither is an entry of a Secret, or a checksum
annotation, that the old, the second old and the new render all hold and the two
renders of the installed version write differently. When nothing was compared,
the JSON report holds
`"nothingCompared": true`, under `comparison` in the folder form; otherwise the
field is absent.

An object whose name is made anew on each render is held against the other
side's by kind, namespace and content, without the name and what else is made
anew; where they differ or cannot be matched one to one, that is a difference
that was not compared. A core Secret of that kind never matches.

Where something changes and the fields that may not change were not checked for
it, the report says `fixed fields not checked`, on the line of checks done, on
standard error and in the JSON field `fixedFields`. The exit status does not
change with it. Two narrow cases are not covered and print no such words: a
field that is made anew on each render when nothing else changed, and a folder
that holds only JSON or flow-style manifests.

The report names objects, field paths, line numbers, the image references of
containers, the names of environment variables and ConfigMap entries, and the
names of the entries of these lists only: containers, init and ephemeral
containers, their env, ports, volume mounts and volume devices, a pod's volumes,
a Service's ports and webhooks. The entries of any other list are written `[?]`.
Of your values the report prints only those of the list above.
`--redact` leaves changed values out, replaces names,
namespaces, images, file names and entry names with digests;
field paths stay, with the names you chose in them (schema properties, map keys
such as data, label and annotation keys) left out, not as digests: a digest of a
short name can be guessed. Flag and variable names are digests, and in a custom
resource only `spec` or `status` and the image field stay.
The kinds and API groups of custom resources are written as they are.

## A program compare has no rule for

The checks of fields, API versions and definitions do not depend on the program.
The report names at the top what was checked, what no rule answered, and the
images and ConfigMap entries that changed, each with a next step.

## Next steps

Every finding has a "do:" line and every reason of a check that is not done has
a "next:" line. The program runs none of them. A command that changes a cluster
is marked as your own upgrade action, and no step deletes a volume, a claim or a
definition. Names and namespaces are filled into commands; with `--redact` they
are not.

Advice about `helm template` is given only where the files carry Helm's
`# Source:` lines.

No command is printed for a definition from `crds/`: update it as the project's
upgrade notes say. A refused upgrade can be partly applied.

## The checks

| Check | Needs | Can say BLOCKED |
|---|---|---|
| Fields that may not change, in built-in kinds | both sides and the second render | yes, with `--cluster-matches-old` |
| API versions the target serves | the new side | yes, the answers of `prufyx scan` |
| Custom resource definitions the renders hold | renders with `crds/` | no |
| Rules on removed container arguments and configuration keys | both sides | yes, as the rule says |

The Prometheus configuration keys are read from the file of the installed
version. The answer holds for the new side when the file, the way it is mounted
and the container's command and arguments stay the same; otherwise it is "not
done".

The report also lists the container images before and after. That list is
information and is not counted.

A field that the two renders of the installed version write differently is not
compared, and it leaves its check not done. One case does not: an entry of the
annotations of an object or of its pod template that no check reads, such as a
checksum of a random value. The check of fields names it in a note, without its
value. The annotations of a Pod and those under `helm.sh/`,
`argocd.argoproj.io/`, `kustomize.toolkit.fluxcd.io/` and
`volume.beta.kubernetes.io/` are not such entries.

## What it does not check

- How the application itself behaves.
- Whether your cluster holds what the old side shows.
- Options, their values, defaults and start settings of an image, beyond the
  rules for cortex, prometheus and thanos.
- Environment variables. Their names are listed; their values are not read.
- Configuration files, beyond the Prometheus configuration keys of the rules. A
  ConfigMap entry that changes is named, and so is a ConfigMap that only one
  side writes (a new name is one of each).
- The command line an operator makes from a custom resource. The field of an
  image named in a custom resource is listed, not the image.
- Custom resources: their fields and their served versions. They are counted by
  kind.
- The application version that comes with a chart.
- Values you set that a new chart version no longer reads.
- Objects created by hooks, and others that are created anew and not updated:
  their fields are not compared.
- Whether a definition that a release no longer holds is deleted by it.
- Documents holding unrendered template text: they are not read, and the checks
  over that side are not done.

A key written twice in the labels or annotations of an object or template is
read as Helm reads it, the last one, and a note names the file and line. Every
other repeated key is refused.

YAML anchors and aliases are written out within the bounds a render without them
has; an alias that refers to itself and merge keys (`<<:`) are refused.

A side is at most 16 MiB and 400,000 YAML nodes, one document of it 8 MiB and
200,000 nodes, and a render at most 256 documents. Compare one release at a time.
