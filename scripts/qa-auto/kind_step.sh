#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# One decided upgrade step on a kind cluster of its own: install the old release, apply the sample objects, upgrade in
# place to the new release, compare with our answer. Run by hand or by a queue; it publishes nothing.
#
#   kind_step.sh --step ID --out DIR [--steps FILE] [--kindval BIN]
#   kind_step.sh --step ID --dry-run [--steps FILE]   (prints the plan; no cluster tool is needed or called)
#
# Steps file (stable): {"schema": "prufyx.io/kind-step-steps/v1", "steps": [STEP, ...]}. STEP members:
#   required  id, project, repo (github.com/o/n), answer ("ready", or "observe" for the caller's own step), answerSource,
#             line ("1.33"), release, namespace, timeoutSeconds (60..1800), from, to
#
# An OWN step ("observe"; manifests only, no seed and no conditions) is compared with nothing: its last line is
# "verdict: starts" (exit 0), "verdict: does not start (why)" (exit 5) or "verdict: could not run (why)". Judged are only
# the deployments, stateful sets and daemon sets that Y's files name, and one at least has to want a pod. Ready, they
# are watched for settleSeconds (10..600, default 60). "does not start" needs a new pod whose container ran and failed or
# cannot be configured; an image not pulled, a pod not scheduled or an old pod kept is "could not run". A step judged by
# this script saves its pods' logs, the end of a long one, in OUT/logs/from and OUT/logs/to before the cluster goes.
#   from, to  both a chart {chartRepository (https:// or oci://), chartName, chartVersion, appVersion, chartSha256?},
#             both a chart package {chartArchive (https://), appVersion, chartSha256?} (judged by this script, without
#             the harness controls)
#             or both a manifest {manifestUrl (https://), appVersion, manifestSha256?}; manifestUrl may be a list of
#             addresses, applied in that order, and manifestSha256 then a list of as many ("" for no pin). A digest given
#             must match; the digest of what was fetched is always printed and written to OUT/fetched.txt.
#   optional  values (object, chart only, the same for both), seed (objects; none: at best agree-definitions-only),
#             conditions [{apiVersion, kind, name, type, when: from|after, timeoutSeconds}], nodePackages [names],
#             nodeImages {amd64, arm64} (else the pin of the line below), definitionsBy (how the chart itself updates
#             the definitions in its crds/ folder; without it such a chart is "could not run"), or else definitionsApply
#             {when: before|after, source (https:// address of the project's own upgrade instruction)}: the project has
#             them applied by hand. This script then applies the new chart's definitions before or after `helm upgrade`
#             and judges the step itself, as a manifest step, without the harness controls.
#
# SHARED mode (--cluster-kubeconfig FILE --namespace NS): the step runs inside a cluster the caller made and will delete.
# FILE must be a kind cluster of our own (context kind-kind-upgrade-<id>, server on 127.0.0.1, no exec or auth plugin) of
# the step's line; it is copied, never changed. NS replaces the step's namespace. The step creates and deletes no cluster
# and uninstalls nothing. kindval needs a cluster to itself, so both chart and manifest steps are judged here, without
# its controls; only the definitions this release ships and the workloads in the namespaces it installs into are looked
# at. The caller must keep two steps of one project, and any project with a webhook over all kinds, out of one cluster,
# and run a step that did not agree ALONE before calling it anything.
#
# A chart step runs `kindval hop` (install, sample objects, `helm upgrade`, probes, controls) and `kindval evaluate`;
# kind_step_compare.sh reads that outcome. A manifest step is server-side applied, old then new, and judged here.
# Needs python3, kind, kubectl, docker, timeout; a chart step helm and kindval (cli: go build ./internal/tools/kindval);
# a manifest step curl.
#
#   last line  "verdict: agree" | "verdict: agree-definitions-only (why)" | "verdict: disagree (why)"
#              | "verdict: could not run (why)"
#   exit       0 agree or starts (or a dry run), 4 agree-definitions-only, 1 disagree, 5 does not start, 3 could not run,
#              2 usage
# Anything unknown is "could not run". The only cluster touched is the one this run creates, through its own kubeconfig;
# the EXIT trap deletes it, also on failure.
set -euo pipefail
# nothing inherited may name a cluster or a container host
unset KUBECONFIG KUBECONTEXT HELM_KUBECONTEXT HELM_KUBEAPISERVER HELM_KUBETOKEN DOCKER_HOST DOCKER_CONTEXT KIND_CLUSTER_NAME

usage() { echo "usage: kind_step.sh --step ID (--out DIR | --dry-run) [--steps FILE] [--kindval BIN] [--cluster-kubeconfig FILE --namespace NS]" >&2; exit 2; }
here=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
step=""; out=""; steps="$here/kind_step.json"; kindval="kindval"; dry=0; given=""; given_ns=""
while [ $# -gt 0 ]; do
  case "$1" in
    --step) [ $# -ge 2 ] || usage; step="$2"; shift 2 ;;
    --out) [ $# -ge 2 ] || usage; out="$2"; shift 2 ;;
    --steps) [ $# -ge 2 ] || usage; steps="$2"; shift 2 ;;
    --kindval) [ $# -ge 2 ] || usage; kindval="$2"; shift 2 ;;
    --cluster-kubeconfig) [ $# -ge 2 ] && [ -n "$2" ] || usage; given="$2"; shift 2 ;;
    --namespace) [ $# -ge 2 ] && [ -n "$2" ] || usage; given_ns="$2"; shift 2 ;;
    --dry-run) dry=1; shift ;;
    *) usage ;;
  esac
done
[ -n "$step" ] || usage
# a cluster made by someone else comes with the namespace this step may use in it, and only then
[ "${given:+set}" = "${given_ns:+set}" ] || usage
[ "$dry" = 1 ] || [ -n "$out" ] || usage

final="could not run (stopped early)"
answer=""; cluster=""; tmp=""; kubeconfig=""; log=/dev/null
finish() {
  set +e
  trap - EXIT
  if [ -n "$cluster" ] && ! timeout -k 30 300 kind delete cluster --name "$cluster" --kubeconfig "$kubeconfig" >>"$log" 2>&1; then
    echo "cluster $cluster was not deleted: delete it by hand"
    case "$final" in agree*|starts*|"does not start"*) final="could not run (cluster $cluster was not deleted)" ;; esac
  fi
  # beside the result, never part of it: whatever happens here leaves the verdict as it is
  [ -z "$tmp" ] || [ ! -e "$tmp/render-state" ] || render_record 2>>"$log" || echo "render: not recorded"
  [ -z "$tmp" ] || rm -rf "$tmp"
  [ -z "$answer" ] || echo "our answer: $answer; this run: ${final%% (*}"
  echo "verdict: $final"
  case "$final" in agree|starts*) exit 0 ;; agree-definitions-only*) exit 4 ;; disagree*) exit 1 ;; "does not start"*) exit 5 ;; *) exit 3 ;; esac
}
stop() { final="could not run ($1)"; exit 3; }

# plan_or_write MODE [DIR]: reads the step strictly. "plan" prints it; "write" refuses anything empty or unknown and
# writes the claim, the cluster configuration and the facts of the run into DIR.
plan_or_write() {
  python3 -I - "$steps" "$step" "$arch" "$@" <<'PY'
import json, re, sys

steps_path, step_id, arch, mode = sys.argv[1:5]

# node pins of cli/docs/kind-val.md (amd64); 1.21 to 1.24 as kind's release notes of v0.20.0 and v0.22.0 give them
PINS = {image.split(":")[1][1:].rsplit(".", 1)[0]: image for image in ("kindest/node:" + pin.replace("@", "@sha256:") for pin in """
v1.21.14@8a4e9bb3f415d2bb81629ce33ef9c76ba514c14d707f9797a01e3216376ba093
v1.22.17@f5b2e5698c6c9d6d0adc419c0deae21a425c07d81bbf3b6a6834042f25d4fba2
v1.23.17@14d0a9a892b943866d7e6be119a06871291c517d279aedb816a4b4bc0ec0a5b3
v1.24.17@bad10f9b98d54586cba05a7eaa1b61c6b90bfc4ee174fdc43a7b75ca75c95e51
v1.25.16@6110314339b3b44d10da7d27881849a87e092124afab5956f2e10ecdb463b025
v1.26.15@c79602a44b4056d7e48dc20f7504350f1e87530fe953428b792def00bc1076dd
v1.27.16@2d21a61643eafc439905e18705b8186f3296384750a835ad7a005dceb9546d20
v1.28.15@a7c05c7ae043a0b8c818f5a06188bc2c4098f6cb59ca7d1856df00375d839251
v1.29.14@8703bd94ee24e51b778d5556ae310c6c0fa67d761fae6379c8e0bb480e6fea29
v1.30.13@397209b3d947d154f6641f2d0ce8d473732bd91c87d9575ade99049aa33cd648
v1.31.14@6f86cf509dbb42767b6e79debc3f2c32e4ee01386f0489b3b2be24b0a55aac2b
v1.32.11@5fc52d52a7b9574015299724bd68f183702956aa4a2116ae75a63cb574b35af8
v1.33.12@3f5c8443c620245e4d355cfe09e96a91ead32ceaa569d3f1ca9edf0cb2fe2ff4
v1.34.11@44e222ee2132dab25ff87301682f89eb82c7880ea3a1bf543bfe9708fd08d67d
v1.35.8@07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0
v1.36.4@099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
v1.37.0@a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
""".split())}

def die(msg):
    print(msg)
    sys.exit(1)

try:
    with open(steps_path) as f:
        doc = json.load(f)
    if set(doc) != {"schema", "steps"} or doc["schema"] != "prufyx.io/kind-step-steps/v1":
        die("unknown steps file schema or member")
    found = [s for s in doc["steps"] if s.get("id") == step_id]
except (OSError, ValueError, TypeError, AttributeError, KeyError):
    die("steps file cannot be read")
if len(found) != 1:
    die("no step, or more than one, with id " + step_id)
s = found[0]

bad = []
text = ["id", "project", "repo", "answer", "answerSource", "line", "release", "namespace"]
need = text + ["timeoutSeconds", "from", "to"]
optional = ["values", "seed", "conditions", "nodePackages", "nodeImages", "definitionsBy", "definitionsApply", "settleSeconds"]
bad += ["missing field " + k for k in need if k not in s]
bad += ["unknown field " + k for k in sorted(s) if k not in need + optional]
bad += ["empty field " + k for k in text if k in s and not (isinstance(s[k], str) and s[k])]
if s.get("id") and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", str(s["id"])):
    bad.append("field id is not a file name")
if s.get("answer") and s["answer"] not in ("ready", "observe"):
    bad.append("answer %s is not one this script compares" % s["answer"])
if s.get("repo") and not str(s["repo"]).startswith("github.com/"):
    bad.append("field repo is not github.com/<owner>/<name>")
if s.get("line") and not re.fullmatch(r"[0-9]+\.[0-9]+", str(s["line"])):
    bad.append("field line is not major.minor")
if s.get("namespace") and not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", str(s["namespace"])):
    bad.append("field namespace is not a namespace name")
timeout = s.get("timeoutSeconds")
if not (type(timeout) is int and 60 <= timeout <= 1800):
    bad.append("field timeoutSeconds is not 60 to 1800")

images = s.get("nodeImages", {"amd64": PINS.get(str(s.get("line")), "")})
image = ""
if not isinstance(images, dict) or set(images) - {"amd64", "arm64"}:
    bad.append("field nodeImages has no known form")
else:
    image = images.get(arch) or ""
    if not image:
        bad.append("no node digest for %s on line %s" % (arch, s.get("line")))
    elif not re.fullmatch(r"kindest/node:v[0-9.]+@sha256:[0-9a-f]{64}", str(image)):
        bad.append("node image for %s is not pinned by digest" % arch)

values = s.get("values", {})
if not isinstance(values, dict):
    bad.append("field values is not an object")

forms = {"chart": ["chartRepository", "chartName", "chartVersion", "appVersion"], "manifest": ["manifestUrl", "appVersion"],
         "archive": ["chartArchive", "appVersion"]}
digests = {"chart": "chartSha256", "manifest": "manifestSha256", "archive": "chartSha256"}
methods = []
for side in ("from", "to"):
    end = s.get(side)
    if not isinstance(end, dict):
        bad.append("empty field " + side)
        continue
    method = "manifest" if "manifestUrl" in end else "archive" if "chartArchive" in end else "chart"
    methods.append(method)
    ends = forms[method]
    bad += ["unknown field %s.%s" % (side, k) for k in sorted(end) if k not in ends + [digests[method]]]
    several = method == "manifest" and isinstance(end.get("manifestUrl"), list)  # files applied in the order given
    for k in ends + [digests[method]]:
        v = end.get(k)
        if k == digests[method] and v in (None, ""):
            continue
        values_of = [v]
        if several and k in ("manifestUrl", "manifestSha256"):
            if k == "manifestSha256" and not (isinstance(v, list) and len(v) == len(end.get("manifestUrl") or [])):
                bad.append("field %s.%s is not one digest, or \"\", for each manifestUrl" % (side, k))
                continue
            values_of = v or [""]
        for v in values_of:
            if k == digests[method] and v == "":
                continue
            if not (isinstance(v, str) and v):
                bad.append("empty field %s.%s" % (side, k))
            elif v.startswith("-") or any(c.isspace() for c in v):
                bad.append("field %s.%s is not one argument" % (side, k))
            elif k == digests[method] and not re.fullmatch(r"sha256:[0-9a-f]{64}", v):
                bad.append("field %s.%s is not sha256:<64 hex>" % (side, k))
            elif k == "chartRepository" and not v.startswith(("https://", "oci://")):
                bad.append("field %s.%s is not https:// or oci://" % (side, k))
            elif k in ("manifestUrl", "chartArchive") and not v.startswith("https://"):
                bad.append("field %s.%s is not https://" % (side, k))
if len(set(methods)) > 1:
    bad.append("from and to are not installed the same way")
method = methods[0] if methods else "chart"
if method == "manifest" and values:
    bad.append("field values has no use with a manifest")
observe = s.get("answer") == "observe"
if observe:
    if methods and method != "manifest":
        bad.append("an own step (answer observe) takes manifests only")
    # nothing that would be silently left unchecked
    bad += ["field %s has no use with an own step" % k for k in ("seed", "conditions") if k in s]
if "settleSeconds" in s and not (observe and type(s["settleSeconds"]) is int and 10 <= s["settleSeconds"] <= 600):
    bad.append("field settleSeconds is for an own step, 10 to 600")
by_hand = s.get("definitionsApply")
if "definitionsApply" in s and not (isinstance(by_hand, dict) and sorted(by_hand) == ["source", "when"]
        and by_hand["when"] in ("before", "after") and str(by_hand["source"]).startswith("https://")
        and method == "chart" and "definitionsBy" not in s):
    bad.append("field definitionsApply has no known form")
    by_hand = None

seed = s.get("seed", [])
if not isinstance(seed, list):
    bad.append("field seed is not a list")
    seed = []
for o in seed:
    meta = o.get("metadata") if isinstance(o, dict) else None
    if not (isinstance(meta, dict) and o.get("apiVersion") and o.get("kind") and meta.get("name")):
        bad.append("a seed object lacks apiVersion, kind or metadata.name")
    elif "namespace" in meta or "data" in o or "stringData" in o or o.get("kind") == "Secret":
        bad.append("a seed object names a namespace or carries data")

packages = s.get("nodePackages", [])
if not (isinstance(packages, list) and all(isinstance(p, str) and re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", p) for p in packages)):
    bad.append("field nodePackages is not a list of package names")
    packages = []

# optional: status conditions that must be True, before the upgrade ("from") or after it
conditions = s.get("conditions", [])
want = ["apiVersion", "kind", "name", "type", "timeoutSeconds", "when"]
if not isinstance(conditions, list):
    bad.append("field conditions is not a list")
    conditions = []
for c in conditions:
    if not (isinstance(c, dict) and sorted(c) == sorted(want) and c["when"] in ("from", "after")
            and all(isinstance(c[k], str) and c[k] and not c[k].startswith("-") for k in want if k != "timeoutSeconds")
            and type(c["timeoutSeconds"]) is int and 1 <= c["timeoutSeconds"] <= 600):
        bad.append("a condition has no known form")

if mode == "plan":
    def get(side, k):
        end = s.get(side)
        return (end.get(k) if isinstance(end, dict) else "") or "<empty>"
    if observe:
        print("step %s: an own step, compared with no answer (%s)" % (step_id, s.get("answerSource") or "<empty>"))
    else:
        print("step %s: our answer for the upgrade is %s (%s)" % (step_id, s.get("answer") or "<empty>", s.get("answerSource") or "<empty>"))
    print("kind create cluster --name kind-upgrade-<run id> --image %s --kubeconfig <own file>" % (image or "<no digest for %s>" % arch))
    for side, verb in (("from", "install"), ("to", "upgrade in place to")):
        if method == "manifest":
            url, pin = get(side, "manifestUrl"), get(side, "manifestSha256")
            if isinstance(url, list):
                url, pin = " then ".join(map(str, url)), " then ".join(str(p) or "<empty>" for p in pin) if isinstance(pin, list) else pin
            print("%s %s from %s, %s" % (verb, get(side, "appVersion"), url, pin))
        elif method == "archive":
            print("%s %s from %s, %s" % (verb, get(side, "appVersion"), get(side, "chartArchive"), get(side, "chartSha256")))
        else:
            print("%s %s %s %s from %s, %s" % (verb, get(side, "chartName"), get(side, "chartVersion"), get(side, "appVersion"), get(side, "chartRepository"), get(side, "chartSha256")))
    for o in seed:
        if isinstance(o, dict):
            print("sample object %s %s %s" % (o.get("apiVersion"), o.get("kind"), (o.get("metadata") or {}).get("name")))
    if not seed and not observe:
        print("no sample object: the best result is agree-definitions-only")
    print("%s, then: kind delete cluster (also on failure)" % ("say whether it starts" if observe else "compare with our answer"))
    print("a real run now: " + ("could not run (%s)" % "; ".join(bad) if bad else "has every value it needs"))
    sys.exit(0)

if bad:
    die("; ".join(bad))

out = sys.argv[5]
if method != "manifest":
    def hop_end(side):
        e = s[side]
        chart = {"repository": e.get("chartRepository", ""), "name": e.get("chartName", ""), "version": e.get("chartVersion", ""), "sha256": e.get("chartSha256", "")}
        return {"chart": chart, "appVersion": e["appVersion"]}
    # without a sample object a marker lets the harness decide "ready"; it is no sample of the project
    used = seed or [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "kind-step-marker"}}]
    probes = [{"probe": "readable", "apiVersion": o["apiVersion"], "kind": o["kind"], "name": o["metadata"]["name"]} for o in used]
    probes += [{"probe": "condition", "when": c["when"], "apiVersion": c["apiVersion"], "kind": c["kind"], "name": c["name"],
                "condition": {"type": c["type"], "status": "True", "timeoutSeconds": c["timeoutSeconds"]}} for c in conditions]
    claim = {"id": "step." + s["id"], "kind": "addon-hop", "expect": "ready", "subject": {
        "project": s["project"], "repo": s["repo"], "component": "pkg:github/" + s["repo"][len("github.com/"):], "profile": "default",
        "from": hop_end("from"), "to": hop_end("to"), "release": s["release"], "namespace": s["namespace"], "values": values,
        "timeoutSeconds": timeout, "seed": used, "probes": probes}}
    with open(out + "/extra.claims.json", "w") as f:
        json.dump({"schema": "prufyx.io/kind-val-claims/v4", "claims": [claim]}, f, indent=1)
with open(out + "/step.json", "w") as f:
    json.dump(s, f)
with open(out + "/cluster.yaml", "w") as f:
    f.write("kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n  - role: control-plane\n")
with open(out + "/facts", "w") as f:
    f.write("%s\n%s\n%s\n%s\n%s\n%s\n%s\n" % (s["line"], image, "step." + s["id"]," ".join(packages), "manifest" if method == "manifest" else "chart",
                                             "objects" if seed else "none",
                                             # the harness takes a chart only by repository and leaves crds/ to helm
                                             "here" if by_hand or method == "archive" else "harness"))
    f.write("%s (%s)\n" % (s["answer"], " ".join(s["answerSource"].split())))
PY
}

# chart_pin: the digest of each fetched package goes into the claim and OUT/fetched.txt; a given pin must match, and a
# new chart with a crds/ folder needs definitionsBy, since `helm upgrade` leaves those definitions as they were.
chart_pin() {
  python3 -I - "$tmp" "$out" <<'PY'
import glob, hashlib, json, re, sys, tarfile

tmp, out = sys.argv[1:3]

def die(msg):
    print(msg)
    sys.exit(1)

step = json.load(open(tmp + "/step.json"))
doc = json.load(open(tmp + "/extra.claims.json"))
lines = []
for side in ("from", "to"):
    found = glob.glob(tmp + "/chart-" + side + "/*.tgz")
    if len(found) != 1:
        die("the %s chart was not fetched as one package" % side)
    with open(found[0], "rb") as f:
        digest = "sha256:" + hashlib.sha256(f.read()).hexdigest()
    pin = step[side].get("chartSha256")
    if pin and pin != digest:
        die("hash mismatch: the %s chart is %s" % (side, digest))
    doc["claims"][0]["subject"][side]["chart"]["sha256"] = digest
    where = [step[side][k] for k in ("chartArchive", "chartRepository", "chartName", "chartVersion") if k in step[side]]
    lines.append("fetched %s %s %s" % (side, digest, " ".join(where)))
    if side == "to" and not step.get("definitionsBy") and not step.get("definitionsApply"):
        try:
            with tarfile.open(found[0]) as t:
                names = t.getnames()
        except (OSError, tarfile.TarError):
            die("the new chart package cannot be read")
        if any(re.match(r"[^/]+(/charts/[^/]+)*/crds/.+\.(ya?ml|json)$", n) for n in names):
            die("the chart ships definitions in crds/, which helm upgrade does not update")
json.dump(doc, open(tmp + "/extra.claims.json", "w"), indent=1)
open(out + "/fetched.txt", "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
PY
}

# manifest_pin: the same record for manifests.
manifest_pin() {
  python3 -I - "$tmp" "$out" <<'PY'
import hashlib, json, sys

tmp, out = sys.argv[1:3]
step = json.load(open(tmp + "/step.json"))
lines = []
for side in ("from", "to"):
    url, pin = step[side]["manifestUrl"], step[side].get("manifestSha256")
    urls = url if isinstance(url, list) else [url]
    pins = pin if isinstance(pin, list) else [pin] * len(urls)
    parts = []
    for number, (url, pin) in enumerate(zip(urls, pins)):
        with open("%s/%s.%d.part" % (tmp, side, number), "rb") as f:
            parts.append(f.read())
        digest = "sha256:" + hashlib.sha256(parts[-1]).hexdigest()
        if pin and pin != digest:
            print("hash mismatch: the %s manifest is %s" % (side, digest))
            sys.exit(1)
        lines.append("fetched %s %s %s" % (side, digest, url))
    # one file as it came; several as documents of one, in the order given ("---" first: read as YAML, not as JSON)
    with open(tmp + "/" + side + ".yaml", "wb") as f:
        f.write(parts[0] if len(parts) == 1 else b"".join(b"---\n" + part + b"\n" for part in parts))
open(out + "/fetched.txt", "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
PY
}

# judge_hop: old release, sample objects, new release in place (a manifest, or in a shared cluster also a chart); every
# kubectl and helm call names this run's kubeconfig. The last line is the verdict.
judge_hop() {
  python3 -I - "$tmp" "$kubeconfig" "$log" "$method" "$given_ns" "$out" <<'PY'
import glob, json, os, re, subprocess, sys, time

tmp, kubeconfig, log_path, method, shared, out = sys.argv[1:7]
step = json.load(open(tmp + "/step.json"))
seed = step.get("seed", [])
budget = step["timeoutSeconds"]
observe = step["answer"] == "observe"  # the caller's own step: what happened, compared with nothing
log = open(log_path, "a")
CAP, TOTAL = 256 * 1024, 4 * 1024 * 1024  # of one saved log, and of all the logs of one side
CUT = "# cut here (size cap): the start of this log is left out\n"
CONFIG_ERRORS = ("CreateContainerConfigError", "CreateContainerError", "InvalidImageName", "RunContainerError")
yours = set()  # own step: (kind, namespace, name) of the workloads in Y's files, the only ones judged after Y
wanted = [0]  # how many of the workloads last looked at want a pod
running = [None]  # "from" or "to": the side whose pods stand and whose logs are not saved yet
restarts = {}  # side to {(pod uid, container): restarts} as its logs were saved

def end(word, why=""):
    keep_logs()
    print("verdict: " + word + (" (%s)" % " ".join(str(why).split())[:300] if why else ""))
    sys.exit(0)

def kubectl(*args, seconds=180):
    log.write("kubectl " + " ".join(args) + "\n")
    try:
        r = subprocess.run(["kubectl", "--kubeconfig", kubeconfig, *args], capture_output=True, text=True, timeout=seconds)
    except subprocess.TimeoutExpired:
        end("could not run", "timeout: kubectl " + args[0])
    log.write((r.stderr or "")[-4000:])
    log.flush()
    return r

def objects(text):
    decoder, at, found = json.JSONDecoder(), 0, []
    text = text.strip()
    while at < len(text):
        o, at = decoder.raw_decode(text, at)
        found += o["items"] if o.get("kind") == "List" else [o]
        while at < len(text) and text[at].isspace():
            at += 1
    return found

def apply(path):
    args = ("apply", "--server-side", "--force-conflicts", "-f", path)
    r = kubectl(*args, seconds=600)
    if r.returncode:  # a manifest may hold objects of a definition it has only just created
        kubectl("wait", "--for=condition=Established", "crd", "--all", "--timeout=120s")
        r = kubectl(*args, seconds=600)
    return r

def helm(*args):
    log.write("helm " + " ".join(args) + "\n")
    log.flush()
    try:
        r = subprocess.run(["helm", *args, "--kubeconfig", kubeconfig], capture_output=True, text=True, timeout=budget + 120)
    except subprocess.TimeoutExpired:
        end("could not run", "timeout: helm " + args[0])
    log.write((r.stderr or "")[-4000:])
    return r

def package(side):
    return glob.glob(tmp + "/chart-" + side + "/*.tgz")[0]

# what one side of the release ships: its definitions and the namespaces its objects name
def shipped_by(side):
    if method == "manifest":
        path = tmp + "/" + side + ".yaml"
    else:  # asked right after that side was installed, so the cluster knows every kind it renders
        texts = []
        for args in (("get", "manifest", step["release"], "--namespace", ns), ("show", "crds", package(side))):
            r = helm(*args)
            if r.returncode:
                end("could not run", "the release cannot be read: " + r.stderr)
            texts.append(r.stdout)
        path = tmp + "/rendered-" + side + ".yaml"
        with open(path, "w") as f:
            f.write("\n---\n".join(texts))
    r = kubectl("create", "--dry-run=client", "-f", path, "-o", "json")
    if r.returncode:
        end("could not run", "the %s release cannot be read: %s" % (side, r.stderr))
    found = objects(r.stdout)
    spaces.update(o.get("metadata", {}).get("namespace") or ns for o in found)
    if observe and side == "to":
        yours.update((o["kind"], o["metadata"].get("namespace") or ns, o["metadata"].get("name")) for o in found
                     if o.get("kind") in ("Deployment", "StatefulSet", "DaemonSet")
                     and str(o.get("apiVersion")).startswith("apps/"))
    return {o["metadata"]["name"] for o in found if o.get("kind") == "CustomResourceDefinition"}

def install(side):
    if method == "manifest":
        return apply(tmp + "/" + side + ".yaml")
    verb = ["install"] if side == "from" else ["upgrade"]
    create_ns = ["--create-namespace"] if side == "from" else []
    def chart():
        return helm(*verb, step["release"], package(side), "--namespace", ns, *create_ns, "--values",
                    tmp + "/values.json", "--wait", "--timeout", "%ds" % budget)
    by_hand = step.get("definitionsApply") if side == "to" else None
    if not by_hand:
        return chart()
    if by_hand["when"] == "after":
        r = chart()
        if r.returncode:
            return r
    shown = helm("show", "crds", package(side))
    if shown.returncode or not shown.stdout.strip():
        end("could not run", "the new definitions cannot be read")
    with open(tmp + "/new-crds.yaml", "w") as f:
        f.write(shown.stdout)
    applied = apply(tmp + "/new-crds.yaml")
    print("definitions applied by hand %s the upgrade, as %s has it" % (by_hand["when"], by_hand["source"]))
    return chart() if by_hand["when"] == "before" and not applied.returncode else applied

def mine(where):
    return where in spaces if shared else where not in ("kube-system", "local-path-storage")

# what is read beside the result: a command that fails or hangs gives None and never ends the run
def quiet(*args):
    log.write("kubectl " + " ".join(args) + "\n")
    try:
        r = subprocess.run(["kubectl", "--kubeconfig", kubeconfig, *args], capture_output=True, text=True,
                           errors="replace", timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None if r.returncode else r.stdout

# the workload that runs a pod, as (kind, namespace, name), or None
def owner(meta):
    for ref in meta.get("ownerReferences", []):
        if ref.get("controller"):
            kind, name = ref.get("kind"), str(ref.get("name"))
            if kind == "ReplicaSet":  # a deployment's, named for it and the pod template
                suffix = "-" + str(meta.get("labels", {}).get("pod-template-hash", ""))
                if len(suffix) == 1 or not name.endswith(suffix):
                    return None
                kind, name = "Deployment", name[:-len(suffix)]
            return kind, meta["namespace"], name
    return None

# every container of the step's pods, or None when they cannot be listed
def containers():
    text = quiet("get", "pods", "-A", "-o", "json")
    if text is None:
        return None
    try:
        found = []
        for pod in json.loads(text)["items"]:
            meta, spec, status = pod["metadata"], pod.get("spec", {}), pod.get("status", {})
            runs = owner(meta)
            if not mine(meta["namespace"]) and runs not in yours:
                continue
            unscheduled = next(("%s: %s" % (c.get("reason", ""), c.get("message", ""))
                                for c in status.get("conditions", [])
                                if c.get("type") == "PodScheduled" and c.get("status") == "False"), "")
            states = {s["name"]: s for s in status.get("initContainerStatuses", []) + status.get("containerStatuses", [])}
            for c in spec.get("initContainers", []) + spec.get("containers", []):
                s = states.get(c["name"], {})
                ended = s.get("state", {}).get("terminated") or s.get("lastState", {}).get("terminated") or {}
                found.append({"space": meta["namespace"], "pod": meta["name"], "key": (meta.get("uid"), c["name"]),
                              "name": c["name"], "image": c.get("image", ""), "restarts": s.get("restartCount", 0),
                              "exit": ended.get("exitCode"), "message": ended.get("message", ""),
                              "ready": bool(s.get("ready")), "state": s.get("state", {}), "owner": runs,
                              "unscheduled": unscheduled})
        return found
    except (ValueError, KeyError, TypeError, AttributeError):
        return None

def log_of(c, previous):
    # no --limit-bytes: the server would keep the start, and the last lines of a crash are the ones that matter
    text = quiet("logs", c["pod"], "-n", c["space"], "-c", c["name"], "--tail=2000",
                 *(["--previous"] if previous else []))
    if text is None:
        return None
    return CUT + text[-CAP:] if len(text) > CAP else text

# OUT/logs/<side>/: every container's log, and the previous start's of a restarted one, before anything changes them
def keep_logs():
    side, running[0] = running[0], None
    if side is None:
        return
    try:
        found = containers()
        if found is None:
            print("pod logs at %s not saved: the pods cannot be listed" % side)
            return
        restarts[side] = {c["key"]: c["restarts"] for c in found}
        folder = os.path.join(out, "logs", side)
        os.makedirs(folder, exist_ok=True)
        left, deadline = TOTAL, time.monotonic() + 240
        for c in found:
            names = (c["space"], c["pod"], c["name"])
            if not all(re.fullmatch(r"[a-z0-9][a-z0-9.-]*", n) for n in names):
                print("pod logs at %s: a container with an unknown form of name is left out" % side)
                continue
            for previous in ((False, True) if c["restarts"] else (False,)):
                if left <= 0 or time.monotonic() > deadline:
                    print("pod logs at %s are not all saved: size or time cap" % side)
                    return
                text = log_of(c, previous)
                head = "# pod %s/%s container %s image %s restarts %s%s\n" % (
                    *names, c["image"], c["restarts"], "" if c["exit"] is None else " last exit %s" % c["exit"])
                with open(os.path.join(folder, "_".join(names) + (".previous" if previous else "") + ".log"), "w",
                          errors="replace") as f:
                    f.write(head + ("# no log could be read\n" if text is None else text))
                left -= len(text or head)
    except (OSError, ValueError, TypeError) as e:
        print("pod logs at %s not saved: %s" % (side, type(e).__name__))

# the program's own words for a release that is not ready: exit code and first line of its log, else why it never ran.
# After the upgrade only a pod that is new, or has restarted since, speaks for the new release.
def refusal(after):
    found = containers()
    if found is None or after and "from" not in restarts:
        return ""
    old = restarts["from"] if after else {}
    bad = [c for c in found if not c["ready"] and c["restarts"] > old.get(c["key"], -1)
           and not (c["exit"] == 0 and not c["restarts"])]
    for c in sorted(bad, key=lambda c: not (c["restarts"] or c["exit"])):
        words = says(c)
        if words:
            return words
    return ""

# one container's words: "pod/container: state: line"
def says(c):
    waiting = c["state"].get("waiting") or {}
    state = ""
    if c["restarts"] or c["exit"] is not None or "running" in c["state"]:
        text = (log_of(c, True) if c["restarts"] else None) or log_of(c, False) or c["message"]
        state = "running, not ready" if c["exit"] is None else "exit %s" % c["exit"]
    else:
        text = ": ".join(filter(None, [waiting.get("reason"), waiting.get("message")])) or c["unscheduled"]
    lines = [l for l in text.splitlines() if l.strip()]
    if text.startswith(CUT):  # its first lines are gone: the last one is where it ended
        lines = lines[:0:-1]
    line = "".join(ch for ch in next(iter(lines), "") if ch.isprintable()).strip()
    if not line and c["exit"] is None:
        return ""
    return "%s/%s: %s" % (c["pod"], c["name"], ": ".join(filter(None, [state, line])))

# own step: (why Y is not up, whether that is the program's doing). Only a pod that was not there at X speaks for Y,
# and only one that ran and failed, or cannot be configured, makes "does not start". grown: keys seen restarting.
def failure(grown=()):
    found = containers()
    if found is None:
        return "the pods cannot be listed", False
    if "from" not in restarts:
        return "the pods at X were not listed, so a new one cannot be told", False
    old = {uid for uid, _ in restarts["from"]}
    new = [c for c in found if c["owner"] in yours and c["key"][0] not in old]
    failed = [c for c in new if c["key"] in grown or not c["ready"] and (
        c["restarts"] or c["exit"] not in (None, 0) or (c["state"].get("waiting") or {}).get("reason") in CONFIG_ERRORS)]
    down = [c for c in new if not c["ready"] and not (c["exit"] == 0 and not c["restarts"])]
    for c in failed or down:
        words = says(c)
        if words:
            return words, bool(failed)
    missing = yours - present
    if missing:
        return ", ".join("%s %s/%s is not there" % m for m in sorted(missing)), False
    return ("" if new else "no new pod of Y's workloads is there"), bool(failed)

# restarts of the new release, said beside "starts"
def restarted():
    found = containers()
    if found is None or "from" not in restarts:
        return "restarts not observed"
    grown = ["%s/%s %d" % (c["pod"], c["name"], c["restarts"] - restarts["from"].get(c["key"], 0))
             for c in found if c["owner"] in yours and c["restarts"] > restarts["from"].get(c["key"], 0)]
    return "restarted: " + ", ".join(grown) if grown else ""

present = set()  # the workloads of the last look

# the workloads of the step, or only the ones given: (all of them up, how many there are or None when not read)
def ready(only=None):
    r = kubectl("get", "deployments,statefulsets,daemonsets", "-A", "-o", "json")
    if r.returncode:
        return False, None
    count, ok, wanted[0] = 0, True, 0
    present.clear()
    for o in json.loads(r.stdout)["items"]:
        where = o["metadata"]["namespace"]
        key = (o["kind"], where, o["metadata"].get("name"))
        if not mine(where) if only is None else key not in only:
            continue
        present.add(key)
        count += 1
        spec, st = o.get("spec", {}), o.get("status", {})
        want = st.get("desiredNumberScheduled", 0) if o["kind"] == "DaemonSet" else spec.get("replicas", 1)
        wanted[0] += want > 0
        if st.get("observedGeneration", 0) < o["metadata"].get("generation", 0):
            ok = False
        elif o["kind"] == "DaemonSet":
            ok = ok and want == st.get("updatedNumberScheduled", 0) == st.get("numberAvailable", 0)
        else:
            ok = ok and want == st.get("updatedReplicas", 0) == st.get("readyReplicas", 0) == st.get("replicas", 0)
    return ok and (only is None or present == only), count

# own step: ready once is not started. Y is watched a while: unready, or one more restart, is not "starts".
def settle():
    base, deadline = None, time.monotonic() + step.get("settleSeconds", 60)
    while True:
        ok, count = ready(yours)
        if count is None:
            end("could not run", "the workloads cannot be read while watching the release")
        found = containers()
        if found is None:
            end("could not run", "the pods cannot be listed while watching the release")
        now = {c["key"]: c["restarts"] for c in found if c["owner"] in yours}
        base = now if base is None else base
        grown = {key for key, n in now.items() if n > base.get(key, 0)}
        if grown or not ok:
            why, failed = failure(grown)
            end("does not start" if failed else "could not run",
                "%s while watched: %s" % ("restarted" if ok else "not ready", why))
        if time.monotonic() >= deadline:
            return
        time.sleep(5)

def stable(what):
    deadline, seen, count = time.monotonic() + budget, 0, None
    after = what == "after the upgrade"
    while time.monotonic() < deadline:
        ok, count = ready(yours if observe and after else None)
        seen = seen + 1 if ok else 0
        if seen == 2:
            return count
        time.sleep(5)
    why, failed = failure() if observe and after else (refusal(after), False)
    # "does not start" only when Y's workloads could be read and a new pod of theirs failed
    end("does not start" if failed and count is not None else "could not run",
        "the release is not ready " + what + (": " + why if why else ""))

def served():
    r = kubectl("get", "crd", "-o", "json")
    if r.returncode:
        end("could not run", "the definitions cannot be read")
    return {o["metadata"]["name"]: sorted(v["name"] for v in o["spec"]["versions"] if v.get("served"))
            for o in json.loads(r.stdout)["items"] if not shared or o["metadata"]["name"] in owned}

def resource(o):
    group, _, version = o["apiVersion"].rpartition("/")
    name = o["metadata"]["name"] if "metadata" in o else o["name"]
    return ("%s.%s.%s" % (o["kind"], version, group) if group else o["kind"]) + "/" + name

def create(wanted, what):
    for o in wanted:
        with open(tmp + "/object.json", "w") as f:
            json.dump({k: v for k, v in o.items() if k != "after"}, f)
        for attempt in range(6):  # a webhook may answer a little after its deployment is ready
            r = kubectl("apply", "-f", tmp + "/object.json")
            if not r.returncode:
                break
            time.sleep(10)
        if r.returncode:
            end("could not run", "sample object refused %s: %s" % (what, r.stderr))

def conditions(when):
    for c in step.get("conditions", []):
        if c["when"] == when:
            r = kubectl("wait", "--for=condition=" + c["type"], resource(c), "--timeout=%ds" % c["timeoutSeconds"],
                        seconds=c["timeoutSeconds"] + 30)
            if r.returncode:
                end("could not run", "condition %s of %s not met %s" % (c["type"], resource(c), when))

ns, spaces, owned = shared or step["namespace"], set(), set()
spaces.add(ns)
try:
    with open(tmp + "/values.json", "w") as f:
        json.dump(step.get("values", {}), f)
    r = kubectl("create", "namespace", ns)
    if r.returncode and "AlreadyExists" not in r.stderr:
        end("could not run", "namespace not created")
    if kubectl("config", "set-context", "--current", "--namespace", ns).returncode:
        end("could not run", "namespace not set")
    running[0] = "from"
    r = install("from")
    if r.returncode:
        end("could not run", "install failed: " + r.stderr)
    if shared:
        owned.update(shipped_by("from"))
    if not stable("at from") and observe:
        end("could not run", "no deployment, stateful set or daemon set to watch")
    if shared and method == "chart":  # for render.json: every definition standing after the install
        r = kubectl("get", "crd", "-o", "json")
        if not r.returncode:
            with open(tmp + "/server-crds.json", "w") as f:
                json.dump({o["metadata"]["name"]: [v["name"] for v in o["spec"]["versions"] if v.get("served")]
                           for o in json.loads(r.stdout)["items"]}, f)
    before = served()
    if not before and method != "manifest":  # a manifest without any is still upgraded, and judged below
        end("could not run", "the run saw no custom-resource definitions")
    create([o for o in seed if not o.get("after")], "at from")
    conditions("from")
    shipped = shipped_by("to") if method == "manifest" else set()
    if observe and not yours:  # apply removes nothing, so what X left says nothing about Y
        end("could not run", "Y's files name no deployment, stateful set or daemon set to watch")
    keep_logs()
    running[0] = "to"
    r = install("to")
    if r.returncode:
        if "storedVersions" in r.stderr and not observe:
            end("disagree", "a definition with a removed stored version was refused: " + r.stderr)
        end("could not run", "upgrade apply refused: " + r.stderr)
    if method == "chart":
        shipped = shipped_by("to")
    if shipped:
        kubectl("wait", "--for=condition=Established", "crd", *sorted(shipped), "--timeout=120s")
    workloads = stable("after the upgrade")
    if observe:
        if not wanted[0]:
            end("could not run", "none of Y's workloads wants a running pod")
        settle()
        # ready is not yet Y: with an unchanged pod template, or the pods at X not listed, these may be X's pods
        found = containers()
        old = {uid for uid, _ in restarts.get("from", ())}
        if "from" not in restarts or not any(c["owner"] in yours and c["key"][0] not in old for c in found or []):
            end("could not run", "no new pod of Y's workloads")
        end("starts", restarted())
    if not before:
        end("could not run", "the run saw no custom-resource definitions")
    after = served()
    removed = ["%s %s" % (n, v) for n, versions in sorted(before.items()) for v in versions if v not in after.get(n, [])]
    if removed:
        end("disagree", "served version removed: " + ", ".join(removed))
    dropped = sorted(set(before) - shipped)
    if dropped:
        end("could not run", "definitions not in the new release: " + ", ".join(dropped))
    create([o for o in seed if o.get("after")], "after the upgrade")
    for o in seed:
        r = kubectl("get", resource(o), "-o", "name")
        if r.returncode:
            if "NotFound" in r.stderr:
                end("disagree", "sample object gone after the upgrade: " + resource(o))
            end("could not run", "sample object not read: " + r.stderr)
    conditions("after")
    if not seed:
        end("agree-definitions-only", "served versions kept, %s, no object tested" % ("controller ready" if workloads else "no controller in the release"))
    end("agree")
except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
    end("could not run", "the manifest run failed: %s" % type(e).__name__)
PY
}

# render_twice: before the install, the old chart is rendered twice with the step's values, away from any cluster (an
# empty kubeconfig of the run); the second call reads the definitions out of the first render, also without a cluster.
# A failure is only noted.
render_twice() {
  local empty="$tmp/render.kubeconfig" version release ns n
  : >"$empty"
  version=${image#kindest/node:v}; version=${version%%@*}
  { read -r release; read -r ns; } < <(python3 -I -c 'import json,sys
s=json.load(open(sys.argv[1]));print(s["release"]);print(sys.argv[2] or s["namespace"])
json.dump(s.get("values",{}),open(sys.argv[3],"w"))' "$tmp/step.json" "$given_ns" "$tmp/render-values.json")
  for n in 1 2; do
    timeout -k 10 120 helm template "$release" "$tmp"/chart-from/*.tgz --namespace "$ns" --values "$tmp/render-values.json" \
      --include-crds --kube-version "$version" --kubeconfig "$empty" >"$tmp/render-$n" 2>>"$log" || { echo "helm template failed" >"$tmp/render-state"; return 0; }
  done
  timeout -k 10 120 kubectl label --local -f "$tmp/render-1" -o json prufyx.io/render=1 --kubeconfig "$empty" >"$tmp/render-objects" 2>>"$log" ||
    { echo "the render cannot be read" >"$tmp/render-state"; return 0; }
  : >"$tmp/render-state"
}

# render_record: OUT/render.json, {schema, chart "from", renders [sha256, sha256], equal, error, onlyInRender,
# onlyInServer}: the served definition versions ("name version") of the render against those in the API server after the
# install. A list that could not be observed is null (in a shared cluster onlyInServer always is).
render_record() {
  python3 -I - "$tmp" "$out" "$claim" "${given:+shared}" <<'PY'
import hashlib, json, os, sys

tmp, out, claim, shared = sys.argv[1:5]
record = {"schema": "prufyx.io/kind-step-render/v1", "chart": "from", "renders": None, "equal": None,
          "error": open(tmp + "/render-state").read().strip() or None, "onlyInRender": None, "onlyInServer": None}
if all(os.path.exists(tmp + "/render-%d" % n) for n in (1, 2)) and record["error"] != "helm template failed":
    record["renders"] = ["sha256:" + hashlib.sha256(open(tmp + "/render-%d" % n, "rb").read()).hexdigest() for n in (1, 2)]
    record["equal"] = record["renders"][0] == record["renders"][1]

def pairs(definitions):
    return {"%s %s" % (name, v) for name, versions in definitions.items() for v in versions or ["(no version served)"]}

rendered = server = None
if not record["error"]:
    try:
        text, decoder, at, found = open(tmp + "/render-objects").read().strip(), json.JSONDecoder(), 0, []
        while at < len(text):
            o, at = decoder.raw_decode(text, at)
            found += o["items"] if o.get("kind") == "List" else [o]
            while at < len(text) and text[at].isspace():
                at += 1
        rendered = {o["metadata"]["name"]: [v["name"] for v in o["spec"]["versions"] if v.get("served")]
                    for o in found if o.get("kind") == "CustomResourceDefinition"}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        record["error"] = "the render cannot be read"
try:
    if shared:
        with open(tmp + "/server-crds.json") as f:
            server = json.load(f)
    else:
        with open(out + "/runs/hop.json") as f:
            hop, = [h for h in json.load(f)["hops"] if h["id"] == claim]
        if hop.get("stages", {}).get("install", "installed") != "installed":
            raise ValueError("not installed")
        server = {c["name"]: c["versions"] for c in hop["crds"]["from"]}
except (OSError, ValueError, KeyError, TypeError, AttributeError):
    server = None
if rendered is not None and server is not None:
    record["onlyInRender"] = sorted(pairs(rendered) - pairs(server))
    record["onlyInServer"] = None if shared else sorted(pairs(server) - pairs(rendered))
elif not record["error"]:
    record["error"] = "the definitions after the install were not observed"
with open(out + "/render.json", "w") as f:
    json.dump(record, f, indent=1)
count = lambda key: "?" if record[key] is None else len(record[key])
print("render: %s, %s definition versions only in the render, %s only in the server (%s/render.json)%s" % (
    {True: "same twice", False: "differs between two runs", None: "not rendered"}[record["equal"]],
    count("onlyInRender"), count("onlyInServer"), out, ": " + record["error"] if record["error"] else ""))
PY
}

# Refusals below happen before any cluster tool is called.
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
command -v python3 >/dev/null 2>&1 || stop "missing tool python3"
machine=$(uname -m) || stop "the machine's architecture is unknown"
case "$machine" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) stop "unknown architecture $machine" ;;
esac
if [ "$dry" = 1 ]; then
  plan=$(plan_or_write plan) || stop "$plan"
  trap - EXIT
  echo "$plan"
  exit 0
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kind-upgrade.XXXXXXXXXX") || stop "no temporary directory"
why=$(plan_or_write write "$tmp") || stop "${why:-the step cannot be read}"
{ read -r line; read -r image; read -r claim; read -ra packages; read -r method; read -r sampled; read -r definitions; read -r answer; } < "$tmp/facts"
observe=0
case "$answer" in "observe ("*) observe=1; answer="" ;; esac # an own step has no answer to repeat
if [ "$method" = chart ]; then needed=(kubectl helm timeout); else needed=(kubectl timeout curl); fi
if [ -z "$given" ]; then
  needed+=(kind docker)
  [ "$method" != chart ] || [ "$definitions" = here ] || needed+=("$kindval")
else
  [ "${#packages[@]}" -eq 0 ] || needed+=(docker)
  [[ "$given_ns" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || stop "that namespace name is not allowed"
  case "$given_ns" in default|kube-*|local-path-storage) stop "that namespace name is not allowed" ;; esac
  [ -f "$given" ] && [ -r "$given" ] || stop "the cluster kubeconfig cannot be read"
fi
for tool in "${needed[@]}"; do
  command -v "$tool" >/dev/null 2>&1 || stop "missing tool ${tool##*/}"
done

mkdir -p "$out"
out=$(CDPATH= cd -- "$out" && pwd -P)
[ ! -e "$out/runs" ] || stop "$out already holds a run"
mkdir "$out/runs"
log="$out/run.log"; : > "$log"
suffix=$(printf '%s' "${tmp##*.}" | tr 'A-Z' 'a-z')
name="kind-upgrade-$suffix"
kubeconfig=$(mktemp "$tmp/kubeconfig.XXXXXXXXXX")
export KUBECONFIG="$kubeconfig"

# call SECONDS WHAT CMD...: stdout and stderr to the log; a failure or a timeout ends the run.
call() {
  local secs="$1" what="$2" rc=0; shift 2
  timeout -k 30 "$secs" "$@" >>"$log" 2>&1 || rc=$?
  check "$rc" "$what"
}
# capture SECONDS WHAT CMD...: the same, with stdout left in $captured.
capture() {
  local secs="$1" what="$2" rc=0; shift 2
  timeout -k 30 "$secs" "$@" >"$tmp/captured" 2>>"$log" || rc=$?
  check "$rc" "$what"
  captured=$(cat "$tmp/captured")
}
check() {
  case "$1" in
    0) return 0 ;;
    124|137) stop "timeout: $2" ;;
    *) stop "$2, see $log" ;;
  esac
}
# member SIDE KEY: one string of the step, already checked to be one argument
member() {
  python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]][sys.argv[3]])' "$tmp/step.json" "$1" "$2"
}

# fetch before the cluster: an address that gives nothing costs no cluster
for side in from to; do
  if [ "$method" = chart ] && archive=$(member "$side" chartArchive 2>/dev/null); then
    mkdir "$tmp/chart-$side"
    call 300 "$side chart not fetched" curl -fsSL --proto =https --proto-redir =https -o "$tmp/chart-$side/chart.tgz" "$archive"
  elif [ "$method" = chart ]; then
    repository=$(member "$side" chartRepository); chart=$(member "$side" chartName); version=$(member "$side" chartVersion)
    mkdir "$tmp/chart-$side"
    case "$repository" in
      oci://*) call 300 "$side chart not fetched" helm pull "${repository%/}/$chart" --version "$version" --destination "$tmp/chart-$side" ;;
      *) call 300 "$side chart not fetched" helm pull "$chart" --repo "$repository" --version "$version" --destination "$tmp/chart-$side" ;;
    esac
  else
    mapfile -t urls < <(python3 -I -c 'import json,sys
u=json.load(open(sys.argv[1]))[sys.argv[2]]["manifestUrl"];print("\n".join(u if isinstance(u,list) else [u]))' "$tmp/step.json" "$side")
    [ "${#urls[@]}" -gt 0 ] || stop "$side manifest addresses cannot be read"
    for number in "${!urls[@]}"; do
      call 300 "$side manifest not fetched" curl -fsSL --proto =https --proto-redir =https -o "$tmp/$side.$number.part" "${urls[$number]}"
    done
  fi
done
pinned=$("${method}_pin" 2>>"$log") || stop "${pinned:-what was fetched cannot be read}"
printf '%s\n' "$pinned" | tee -a "$log"
[ "$method" != chart ] || render_twice || echo "the render failed" >"$tmp/render-state"

if [ -n "$given" ]; then
  # someone else's cluster: a private copy of the kubeconfig, and only a kind cluster of ours on this machine
  cp -- "$given" "$kubeconfig" || stop "the cluster kubeconfig cannot be read"
  capture 60 "the cluster kubeconfig cannot be read" kubectl --kubeconfig "$kubeconfig" config view --minify -o json
  name=$(python3 -I -c 'import json,re,sys
c=json.load(open(sys.argv[1]))
context=c["current-context"]
ours=re.fullmatch(r"kind-(kind-upgrade-[a-z0-9-]+)", context)
server=c["clusters"][0]["cluster"]["server"]
plugin=any("exec" in u.get("user",{}) or "auth-provider" in u.get("user",{}) for u in c.get("users") or [])
if not (ours and len(c["clusters"])==1 and re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", server) and not plugin):
    sys.exit(1)
print(ours.group(1))' "$tmp/captured" 2>>"$log") || stop "the kubeconfig is not a cluster of ours on this machine"
  capture 60 "the server version is not known" kubectl --kubeconfig "$kubeconfig" version -o json
  served=$(python3 -I -c 'import json,sys
v=json.load(open(sys.argv[1]))["serverVersion"];print(v["major"]+"."+v["minor"])' "$tmp/captured" 2>>"$log") || stop "the server version is not known"
  [ "$served" = "$line" ] || stop "the cluster is Kubernetes $served, the step needs $line"
  if [ "${#packages[@]}" -gt 0 ]; then
    call 300 "node package index not read" docker exec "$name-control-plane" apt-get update
    call 600 "node packages not installed" docker exec "$name-control-plane" apt-get install -y "${packages[@]}"
  fi
else

cluster="$name" # set before the create: a half-made cluster is deleted too
call 600 "cluster create failed" kind create cluster --name "$name" --image "$image" --config "$tmp/cluster.yaml" --kubeconfig "$kubeconfig" --wait 180s
capture 60 "no current context" kubectl --kubeconfig "$kubeconfig" config current-context
[ "$captured" = "kind-$name" ] || stop "the kubeconfig's context is not the cluster this run made"
# the host is shared: bound what this run's node may take
call 60 "node limits not set" docker update --cpus 2 --memory 6g --memory-swap 6g "$name-control-plane"
if [ "${#packages[@]}" -gt 0 ]; then
  call 300 "node package index not read" docker exec "$name-control-plane" apt-get update
  call 600 "node packages not installed" docker exec "$name-control-plane" apt-get install -y "${packages[@]}"
fi
capture 60 "node container not found" docker inspect --format '{{.Image}}' "$name-control-plane"
capture 60 "node image digest not observed" docker image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' "$captured"
observed="$captured"
[ -n "$observed" ] || stop "node image digest not observed"
fi

if [ -n "$given" ] || [ "$method" = manifest ] || [ "$definitions" = here ]; then
  compared=$(judge_hop 2>>"$log") || stop "the run gave no verdict, see $log"
  printf '%s\n' "$compared" | tee -a "$log"
  [ -z "$given" ] || echo "ran in a shared cluster, without harness controls" | tee -a "$log"
  [ -n "$given" ] || [ "$definitions" != here ] || echo "judged without harness controls" | tee -a "$log"
  last="${compared##*$'\n'}"
  case "$observe:$last" in
    "0:verdict: agree"*|"0:verdict: disagree"*|"1:verdict: starts"*|"1:verdict: does not start"*|[01]":verdict: could not run"*)
      final="${last#verdict: }" ;;
    *) stop "the run gave no verdict, see $log" ;;
  esac
  exit 0
fi

call 120 "kindval claims failed" "$kindval" claims --lines "$line" --crd "$tmp/extra.claims.json" --schema v4 --out "$out/claims.json"
# helm can end a wait that ran out of time with "context deadline exceeded", which the harness reads as a broken
# connection ("no answer") instead of "not ready in time", and its crash-loop control then fails by chance. For the hops
# helm is wrapped: only that exact error line is rewritten to helm's other wording of the same timeout.
mkdir "$tmp/bin"
printf '#!/bin/sh\nerr=$(mktemp) || exit 1\n%q "$@" 2>"$err"\nrc=$?\nsed -E %q "$err" >&2\nrm -f "$err"\nexit "$rc"\n' \
  "$(command -v helm)" 's/^(Error: (UPGRADE|INSTALLATION) FAILED: )context deadline exceeded$/\1timed out waiting for the condition/' >"$tmp/bin/helm"
chmod 700 "$tmp/bin/helm"
# Every hop claim runs in one hop, the controls among them: a run without its own controls decides nothing. The claims
# run in the order of their ids, and "step." sorts after "control.": the step is last, so whatever its release leaves
# behind (a finalizer nobody serves any more) harms no control; the whole cluster is deleted.
call 5400 "kindval hop failed" env PATH="$tmp/bin:$PATH" "$kindval" hop --kubeconfig "$kubeconfig" --line "$line" --image "$image" \
  --observed-digests "$observed" --cluster-config "$tmp/cluster.yaml" --claims "$out/claims.json" --out "$out/runs/hop.json"
call 300 "kindval evaluate failed" "$kindval" evaluate --claims "$out/claims.json" --runs "$out/runs" --out "$out/results.json"

only=(); [ "$sampled" = objects ] || only=(--definitions-only)
rc=0
compared=$(bash "$here/kind_step_compare.sh" "$out/results.json" "$out/runs/hop.json" "$claim" ${only[@]+"${only[@]}"} 2>>"$log") || rc=$?
printf '%s\n' "$compared" | tee -a "$log"
last="${compared##*$'\n'}"
case "$rc:$last" in
  "0:verdict: agree") final="agree" ;;
  "4:verdict: agree-definitions-only"*|"1:verdict: disagree"*|"3:verdict: could not run"*) final="${last#verdict: }" ;;
  *) stop "kind_step_compare.sh gave no verdict" ;;
esac
