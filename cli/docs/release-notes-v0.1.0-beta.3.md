# Prufyx Community v0.1.0-beta.3

**`v0.1.0-beta.1` and `v0.1.0-beta.2` can say PASS for a Kubernetes upgrade although they did not understand your files.** Please upgrade the program: new knowledge alone does not correct this.

A PASS covers only the rules and the inputs that were evaluated. It never means that a whole upgrade is safe.

## Correct these first

- `scan` said PASS for a Kubernetes upgrade although it had seen no Kubernetes object at all, for example only custom resources. It now says UNKNOWN and asks for the files that hold your workloads. The same holds for `check cncf --project kubernetes --native-resource`.
- `scan` left out a document that looked like its own configuration even when it held other content, for example a list with an object of a removed API. It is now named, and the answer is not PASS. What is wrapped inside such a document is still not judged: supply it as a list or as documents of its own.
- A second, different `ScanConfig` (the kind of document in a `prufyx.yaml` file) among the files was left out without a word. It is now named, and the answer is not PASS. An exact copy of the chosen one changes nothing.
- `scan` said PASS when a declared kubelet was newer than the control plane you run now. Kubernetes does not support that, even before the upgrade begins. The answer is now UNKNOWN and names both versions. **`--kubelet-version-min` and `--kubelet-version-max` now mean the versions your nodes run now**, not the ones you plan for after the upgrade.
- `scan` said PASS for upgrades to Kubernetes `v1.32` and earlier although a declared kubelet was too old for the new control plane. The answer is now BLOCKED, by one rule for all targets: a kubelet may be at most three minor versions older than the new control plane, and at most two when it is older than `v1.25`. Exactly three behind is UNKNOWN: Kubernetes supports it, but asks for at most two before the control plane is upgraded. The same holds for an upgrade over several minors that ends there, and for `check cncf --input` when the file itself says that the kubelet is outside the supported range.
- Without a kubelet version, `scan` said PASS for these upgrades and named the missing check only among the limits. It now says UNKNOWN and asks you to state the version, as it already did for later targets.
- `check cncf --native-resource` said PASS for a Kubernetes upgrade although it cannot know your kubelet version. When nothing blocks, it now says UNKNOWN and points to `prufyx scan` with `--kubelet-version-min` and `--kubelet-version-max`. A BLOCKED answer stays BLOCKED.
- `scan` looked at API versions, but not at other things that Kubernetes removes: volume types such as `rbd`, `cephfs` and `glusterfs`, the `PodSecurityPolicy` admission plugin, options such as `--insecure-port`, or, on the step to `v1.24`, the path to the Docker socket of a node. It said PASS although a file used one of them. When your files use something from [our list](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.3/cli/docs/scan.md#removed-things-other-than-api-versions) that the target release no longer has, the answer is now UNKNOWN. It names the thing, the place in your files, the release that removed it and the source. Feature gates set for a Kubernetes component also give UNKNOWN when the minor version changes: check those by hand.
- `scan` could say PASS for a Kubernetes upgrade over several minor versions, for example `v1.29` to `v1.32`, as if it were one step. The control plane moves one minor version at a time. The answer is now UNKNOWN and its first line names the versions to go through, or BLOCKED when one of the steps breaks.

**What to do:** if a PASS came from files that hold any object that is not built into Kubernetes, or from any upgrade to Kubernetes `v1.32` or earlier, or if you declared a kubelet version, run the scan or the check again with this release, with the same files and options as before.

**How to get it:** the [install command for Linux](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.3/README.md#see-it-in-a-minute) checks the download before it installs.

## Changed exit codes

For `scan`, zero is a PASS for the declared scope, ten is BLOCKED, eleven is UNKNOWN. For `check`, zero says only that the rules it ran passed; with `--strict-exit` that answer ends with fourteen instead.

| Input | beta.2 | beta.3 |
|---|---|---|
| Kubernetes upgrade, no Kubernetes object in the files | zero | eleven |
| a `ScanConfig` with other content in it, or one inside a list | zero | eleven |
| a second, different `ScanConfig`, or `--config` naming one file while another is among the files | zero | eleven |
| a declared kubelet on a newer minor than the control plane you run now, and not too new for the target | zero, when all else passed | eleven |
| a declared kubelet too old for the target, on steps to `v1.32` and earlier | zero, when all else passed | ten |
| no kubelet version stated, on steps to `v1.32` and earlier | zero, when all else passed | eleven, with the request to state it |
| `check cncf --native-resource` for a Kubernetes upgrade, where no kubelet version can be stated | zero, when all else passed | eleven, with the way to state it in `prufyx scan` |
| a declared kubelet of `v1.25` or newer, exactly three minors older than the target | zero, when all else passed | eleven, naming both upstream sentences |
| the files use a volume type, plugin, option or other part that the target release no longer has | zero, when all else passed | eleven, naming it, whatever `--fail-on` says |
| a Kubernetes upgrade over several minor versions | zero, when all else passed | eleven, or ten when one of the steps breaks |
| the version comes from a label alone, and no container image confirms it | judged from the label: ten or eleven | eleven, with the request to state `--from`. **A BLOCKED can be lost here until you state it** |
| the version label and the image disagree | judged from the label | eleven, naming both versions |
| a project that Prufyx lists but `scan` knows nothing about, for example `traefik`, `loki` or `grafana` | two, the whole call refused | eleven; the other components are answered as usual, so ten when one of them is BLOCKED |
| a healthy knowledge database, and every component of the call set aside | integrity failure | eleven |

With `--fail-on blocked` or `none` an UNKNOWN still ends with zero, with a note that this is not a PASS. One exception: when the files use an API version or another part that the target release no longer has, the exit code stays. The GitHub Action fails on these too, unless `fail-on` is `none`. A pipeline with `--fail-on blocked` that failed on a version taken from a label alone can now go green. State your versions with `--from NAME=VERSION`.

## Also new

- The GitHub Action takes `kubelet-version-min` and `kubelet-version-max`. **If you use the Action for a Kubernetes upgrade, set the first one to the lowest kubelet version your nodes run now.** Without it the answer is UNKNOWN, and the Action fails on UNKNOWN unless you changed `fail-on`.
- A version that `scan` finds by itself now says in which workload and file it was read.

## Projects and coverage

- New comparisons of release lines for cert-manager, CloudNativePG, Istio, Kuberhealthy, Longhorn, OpenKruise, Rook and Velero. Each can only say that custom-resource versions stay served.

<!-- release-notes:begin -->

<!-- release-notes:end -->

## A correction in our own words

Until now the README and the site said that a person had read the evidence of the rules marked `reviewed`. We looked through our own records, and they do not show that. What is true: every rule cites a commit, a file and lines, and for these rules the cited source was checked in our own process, mostly by automated programs. We cannot show for each rule that a person read it. One sentence near the top of the README is written by our own generator and still says the old thing in this release; it will be corrected in a later one. No verdict changes with this correction.

## Known limits

- `scan` does not find a version when the image comes from a mirror under another path, for example `registry.example.com/team/controller`. State it with `--from NAME=VERSION`.
- Our list of removed parts was made from the Kubernetes changelogs by keyword, so it can miss one. `scan` sees only the files you give it: not the kubelet options in a systemd unit, the operating system or the container runtime of a node, nor your CI scripts. The [scan guide](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.3/cli/docs/scan.md#removed-things-other-than-api-versions) names what it does not find.
- Finished helm output that holds a literal `${...}`, for example a Grafana dashboard in a ConfigMap, is called an unrendered template, and the answer is UNKNOWN. We know no way round it yet.
- If a `prufyx db update` is stopped in the middle, for example by a power cut, or if it meets an expired package because our feed stood still or your clock is wrong, the local database can stay unusable: every scan and every later update then ends with exit three. Remove the database directory and update again, or use `--knowledge=embedded`. A removed directory also forgets which knowledge was the newest you had.
- Built-in rules end by date, at most ninety days after their check. After that the answer for them is UNKNOWN until you run `prufyx db update`.
