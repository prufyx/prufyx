#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# One decided upgrade step on a kind cluster of its own: install the old release, apply the sample objects, upgrade in
# place to the new release, compare with our answer. Run by hand or by a queue; it publishes nothing.
#
#   kind_step.sh --step ID --out DIR [--steps FILE] [--kindval BIN]
#   kind_step.sh --step ID --dry-run [--steps FILE]   (prints the plan; no cluster tool is needed or called)
#
# Steps file (stable): {"schema": "prufyx.io/kind-step-steps/v1", "steps": [STEP, ...]}. STEP members:
#   required  id, project, repo (github.com/o/n), answer ("ready", or "observe": we have no answer, see OBSERVE),
#             answerSource (may be empty with "observe"), line ("1.33"), release, namespace, timeoutSeconds (60..1800),
#             from, to
#   from, to  both a chart {chartRepository (https:// or oci://), chartName, chartVersion, appVersion, chartSha256?},
#             both a chart package {chartArchive (https://), appVersion, chartSha256?} (judged by this script, without
#             the harness controls)
#             or both a manifest {manifestUrl (https://), appVersion, manifestSha256?}. A digest given must match; the
#             digest of what was fetched is always printed and written to OUT/fetched.txt.
#   optional  values (object, chart only, the same for both), seed (objects; none: at best agree-definitions-only),
#             conditions [{apiVersion, kind, name, type, when: from|after, timeoutSeconds}], nodePackages [names],
#             nodeImages {amd64, arm64} (else the pin of the line below), definitionsBy (how the chart itself updates
#             the definitions in its crds/ folder; without it such a chart is "could not run"), or else definitionsApply
#             {when: before|after, source (https:// address of the project's own upgrade instruction)}: the project has
#             them applied by hand. This script then applies the new chart's definitions before or after `helm upgrade`
#             and judges the step itself, as a manifest step, without the harness controls. With
#             definitionsApply.files [{url (https://), sha256}] it applies those files instead, each with
#             `kubectl apply --server-side -f`, without --force-conflicts; a refusal there is "could not run". The
#             files are fetched and checked before any cluster is made. "listed" and "says" may stand beside them: whether
#             the page at source lists these files and, if not, what it says (kind_requests.py).
#             beforeUpgrade {source, groups [[object, ...], ...]} (chart only): what the project's instruction at source has
#             run in the cluster before the upgrade; ServiceAccounts, their rights and Jobs with images pinned by digest,
#             "<namespace>" standing for the step's. The step is then judged by this script, without the controls.
#             What crds/ holds is read from the chart packages, never from `helm show crds` (Helm 3 joins the files).
#             examples [{url, sha256}] (chart, "observe" only): YAML files of the project's own repository at the commit
#             of the old version (kind_examples.py). Fetched and checked before any cluster is made. After the install,
#             only objects of a kind the installed release defines and kind_example_kinds.json beside this script lists
#             are created (each in the step's namespace; one that points outside by a field, or that the old release
#             refuses, is left out), read back after the upgrade, and OUT/objects holds their number. No value
#             of an object is ever printed or logged: of a change only its name and place. Never created: what kubectl
#             could read as a list (an items key), a kind that runs images of its own, an object with a time to live.
#             Pods, events and workloads that an example object owns, directly or not, say nothing of the release.
#
# SHARED mode (--cluster-kubeconfig FILE --namespace NS): the step runs inside a cluster the caller made and will delete.
# FILE must be a kind cluster of our own (context kind-kind-upgrade-<id>, server on 127.0.0.1, no exec or auth plugin) of
# the step's line; it is copied, never changed. NS replaces the step's namespace. The step creates and deletes no cluster
# and uninstalls nothing. kindval needs a cluster to itself, so both chart and manifest steps are judged here, without
# its controls; only the definitions this release ships and the workloads in the namespaces it installs into are looked
# at. The caller must keep two steps of one project, and any project with a webhook over all kinds, out of one cluster,
# and run a step that did not agree ALONE before calling it anything.
#
# OBSERVE (answer "observe"): the step is installed, seeded and upgraded like any other, judged by this script without
# the harness controls, and only says what happened: objects kept or lost, controller ready or not, served versions
# removed, the error. It compares with nothing, so it is never "agree" or "disagree". What stops before the upgrade is
# "could not run" as for any step.
#
# A chart step runs `kindval hop` (install, sample objects, `helm upgrade`, probes, controls) and `kindval evaluate`;
# kind_step_compare.sh reads that outcome. A manifest step is server-side applied, old then new, and judged here.
# Needs python3, kind, kubectl, docker, timeout; a chart step helm and kindval (cli: go build ./internal/tools/kindval);
# a manifest step curl.
#
#   pods       a step judged by this script says "controller ready" only when a pod was wanted and ready, else "no pod
#              scheduled"; OUT/pods then holds "ran" or "none" (absent: not observed)
#   last line  "verdict: agree" ["(... no pod scheduled)"] | "verdict: agree-definitions-only (why)"
#              | "verdict: disagree (why)"
#              | "verdict: could not run (why)" | "verdict: pull failed (why)" (exit 7: a registry refused or an image
#              could not be pulled, so nothing was seen of the upgrade); with "observe" only "verdict: observed-ok (what)",
#              "verdict: observed-failed (what)" or "could not run"
#   exit       0 agree (or a dry run), 4 agree-definitions-only, 1 disagree, 3 could not run, 2 usage,
#              5 observed-ok, 6 observed-failed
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
pull_refused='toomanyrequests|too many requests|pull rate limit|failed to pull|(status( code)?:?|HTTP(/[0-9.]+)?) *429'
finish() {
  set +e
  trap - EXIT
  if [ -n "$cluster" ] && ! timeout -k 30 300 kind delete cluster --name "$cluster" --kubeconfig "$kubeconfig" >>"$log" 2>&1; then
    echo "cluster $cluster was not deleted: delete it by hand"
    case "$final" in agree*|observed-ok*) final="could not run (cluster $cluster was not deleted)" ;; esac
  fi
  # beside the result, never part of it: whatever happens here leaves the verdict as it is
  [ -z "$tmp" ] || [ ! -e "$tmp/render-state" ] || render_record 2>>"$log" || echo "render: not recorded"
  [ -z "$tmp" ] || rm -rf "$tmp"
  # a registry that refused a fetch or a pull says nothing about the upgrade: that is a result of its own
  case "$final" in
    "could not run ("*)
      shopt -s nocasematch
      [ -f "$log" ] && [[ "$(<"$log")" =~ $pull_refused ]] && final="pull failed (${final#could not run (}"
      shopt -u nocasematch ;;
  esac
  case "$answer" in
    "") ;;
    observe) echo "no published answer; this run: ${final%% (*}" ;;
    *) echo "our answer: $answer; this run: ${final%% (*}" ;;
  esac
  echo "verdict: $final"
  case "$final" in
    agree|"agree ("*) exit 0 ;; agree-definitions-only*) exit 4 ;; disagree*) exit 1 ;;
    observed-ok*) exit 5 ;; observed-failed*) exit 6 ;; "pull failed"*) exit 7 ;; *) exit 3 ;;
  esac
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
optional = ["values", "seed", "conditions", "nodePackages", "nodeImages", "definitionsBy", "definitionsApply",
            "beforeUpgrade", "examples"]
bad += ["missing field " + k for k in need if k not in s]
bad += ["unknown field " + k for k in sorted(s) if k not in need + optional]
observe = s.get("answer") == "observe"
bad += ["empty field " + k for k in text
        if k in s and not (isinstance(s[k], str) and (s[k] or observe and k == "answerSource"))]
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
    for k in ends + [digests[method]]:
        v = end.get(k)
        if k == digests[method] and v in (None, ""):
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
by_hand = s.get("definitionsApply")
def pinned_file(f):
    return (isinstance(f, dict) and sorted(f) == ["sha256", "url"] and all(isinstance(v, str) for v in f.values())
            and re.fullmatch(r"https://\S+", f["url"]) and re.fullmatch(r"sha256:[0-9a-f]{64}", f["sha256"]))

about = {"files", "listed", "says"} if isinstance(by_hand, dict) and "files" in by_hand else set()
if "definitionsApply" in s and not (isinstance(by_hand, dict) and sorted(set(by_hand) - about) == ["source", "when"]
        and by_hand["when"] in ("before", "after") and str(by_hand["source"]).startswith("https://")
        and ("files" not in by_hand or isinstance(by_hand["files"], list) and by_hand["files"]
             and all(map(pinned_file, by_hand["files"])))
        and method == "chart" and "definitionsBy" not in s):
    bad.append("field definitionsApply has no known form")
    by_hand = None

def before_object(o):
    """A ServiceAccount, its rights, or a Job whose every image is pinned by digest."""
    if not (isinstance(o, dict) and o.get("kind") in ("ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Job")
            and isinstance(o.get("metadata"), dict) and re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(o["metadata"].get("name")))):
        return False
    if o["kind"] != "Job":
        return True
    pod = o.get("spec", {}).get("template", {}).get("spec", {})
    images = [c.get("image", "") for c in pod.get("containers", []) + pod.get("initContainers", [])]
    return bool(images) and all(re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", str(i)) for i in images)

before = s.get("beforeUpgrade")
if "beforeUpgrade" in s and not (isinstance(before, dict) and sorted(before) == ["groups", "source"]
        and str(before["source"]).startswith("https://") and isinstance(before["groups"], list) and before["groups"]
        and all(isinstance(g, list) and g and all(map(before_object, g)) for g in before["groups"])
        and method == "chart"):
    bad.append("field beforeUpgrade has no known form")

# example files: of the project's own repository, at one commit, pinned by digest
examples = s.get("examples")
own = r"https://raw\.githubusercontent\.com/%s/[0-9a-f]{40}/(?!\S*\.\.)[A-Za-z0-9_./-]+\.ya?ml" % (
    re.escape(str(s.get("repo", ""))[len("github.com/"):]))
if "examples" in s and not (method == "chart" and observe and isinstance(examples, list) and 0 < len(examples) <= 32
        and all(map(pinned_file, examples)) and all(re.fullmatch(own, f["url"]) for f in examples)):
    bad.append("field examples has no known form")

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
        print("step %s: no published answer; observe only" % step_id)
    else:
        print("step %s: our answer for the upgrade is %s (%s)" % (step_id, s.get("answer") or "<empty>", s.get("answerSource") or "<empty>"))
    print("kind create cluster --name kind-upgrade-<run id> --image %s --kubeconfig <own file>" % (image or "<no digest for %s>" % arch))
    for side, verb in (("from", "install"), ("to", "upgrade in place to")):
        if method == "manifest":
            print("%s %s from %s, %s" % (verb, get(side, "appVersion"), get(side, "manifestUrl"), get(side, "manifestSha256")))
        elif method == "archive":
            print("%s %s from %s, %s" % (verb, get(side, "appVersion"), get(side, "chartArchive"), get(side, "chartSha256")))
        else:
            print("%s %s %s %s from %s, %s" % (verb, get(side, "chartName"), get(side, "chartVersion"), get(side, "appVersion"), get(side, "chartRepository"), get(side, "chartSha256")))
    for o in seed:
        if isinstance(o, dict):
            print("sample object %s %s %s" % (o.get("apiVersion"), o.get("kind"), (o.get("metadata") or {}).get("name")))
    if "examples" in s and isinstance(examples, list):
        print("example files of %s: %d" % (s.get("repo"), len(examples)))
    elif not seed:
        print("no sample object: the best result is agree-definitions-only")
    print("%s, then: kind delete cluster (also on failure)" % ("record what happened" if observe else
                                                              "compare with our answer"))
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
                                             "here" if by_hand or method == "archive" or observe or "beforeUpgrade" in s
                                             else "harness"))
    f.write("observe\n" if observe else "%s (%s)\n" % (s["answer"], " ".join(s["answerSource"].split())))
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
for n, f in enumerate((step.get("definitionsApply") or {}).get("files", [])):
    with open(tmp + "/definitions-%d.yaml" % n, "rb") as got:
        digest = "sha256:" + hashlib.sha256(got.read()).hexdigest()
    if digest != f["sha256"]:
        die("hash mismatch: a definitions file is %s, %s" % (digest, f["url"]))
    lines.append("fetched definitions %s %s" % (digest, f["url"]))
for n, f in enumerate(step.get("examples", [])):
    with open(tmp + "/example-%d.yaml" % n, "rb") as got:
        digest = "sha256:" + hashlib.sha256(got.read()).hexdigest()
    if digest != f["sha256"]:
        die("hash mismatch: an example file is %s, %s" % (digest, f["url"]))
    lines.append("fetched example %s %s" % (digest, f["url"]))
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
    with open(tmp + "/" + side + ".yaml", "rb") as f:
        digest = "sha256:" + hashlib.sha256(f.read()).hexdigest()
    pin = step[side].get("manifestSha256")
    if pin and pin != digest:
        print("hash mismatch: the %s manifest is %s" % (side, digest))
        sys.exit(1)
    lines.append("fetched %s %s %s" % (side, digest, step[side]["manifestUrl"]))
open(out + "/fetched.txt", "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
PY
}

# judge_hop: old release, sample objects, new release in place (a manifest, or in a shared cluster also a chart); every
# kubectl and helm call names this run's kubeconfig. The last line is the verdict.
judge_hop() {
  python3 -I - "$tmp" "$kubeconfig" "$log" "$method" "$given_ns" "$here/kind_example_kinds.json" <<'PY'
import collections, glob, json, os, re, subprocess, sys, tarfile, time

tmp, kubeconfig, log_path, method, shared, allowed_path = sys.argv[1:7]
step = json.load(open(tmp + "/step.json"))
seed = step.get("seed", [])
budget = step["timeoutSeconds"]
log = open(log_path, "a")

PULL = re.compile(r"toomanyrequests|too many requests|pull rate limit|failed to pull|ErrImagePull|ImagePullBackOff", re.I)

# the words of a rate limit, as kind_lane.py reads them: it pauses other work, a missing image does not
RATE = re.compile(r"toomanyrequests|too many requests|pull rate limit|rate limit exceeded|"
                  r"(?:HTTP(?:/[\d.]+)?|status(?: code)?:?) *429\b", re.I)

# What the example objects made is not the release's: (namespace, name) of the workloads that appeared once they were
# created, and the objects themselves as (group, kind, name, namespace or None)
example_workloads, example_ids = set(), set()
WORKLOADS = ("Deployment", "StatefulSet", "DaemonSet")

def from_examples(o, read, seen=()):
    """True: o is an example object or what one of them owns, directly or through others. None: an owner of it cannot
    be read. read keeps the owners already asked for."""
    meta = o.get("metadata", {})
    space, name, kind = meta.get("namespace"), meta.get("name"), o.get("kind")
    group = str(o.get("apiVersion", "")).rpartition("/")[0]
    if (group, kind, name, space) in example_ids or (group, kind, name, None) in example_ids \
            or kind in WORKLOADS and (space, name) in example_workloads:
        return True
    if not example_ids:
        return False
    answer = False
    for ref in meta.get("ownerReferences", []):
        api, kind, name = ref.get("apiVersion"), ref.get("kind"), ref.get("name")
        owner = {"apiVersion": api, "kind": kind, "metadata": {"namespace": space, "name": name}}
        got = from_examples(dict(owner), read)
        if not got:  # not one by its name: ask the cluster who owns it
            key = (api, kind, name, space)
            if key in seen or len(seen) > 8:
                got = None
            else:
                if key not in read:
                    r = quiet("get", resource(ref), *(["--namespace", space] if space else []), "-o", "json")
                    try:
                        if r is None or r.returncode:
                            read[key] = [] if r is not None and "NotFound" in r.stderr else None
                        else:
                            read[key] = json.loads(r.stdout)["metadata"].get("ownerReferences", [])
                    except (ValueError, KeyError, TypeError, AttributeError):
                        read[key] = None
                if read[key] is None:
                    got = None
                else:
                    owner["metadata"]["ownerReferences"] = read[key]
                    got = from_examples(owner, read, (*seen, key))
        if got:
            return True
        if got is None:
            answer = None
    return answer

def listed(kind):
    try:
        r = subprocess.run(["kubectl", "--kubeconfig", kubeconfig, "get", kind, "-A", "-o", "json"],
                           capture_output=True, text=True, timeout=60)
        # in a shared cluster only the step's own namespaces: a neighbour's image says nothing here
        found = [one for one in json.loads(r.stdout)["items"] if not shared or
                 (one.get("involvedObject") or one.get("metadata", {})).get("namespace") in spaces]
        if not example_ids:
            return found
        if kind == "pods":
            read = {}
            return [one for one in found if from_examples(one, read) is False]
        # of the events only those of a pod that is the release's
        mine = {(p["metadata"].get("namespace"), p["metadata"].get("name")) for p in listed("pods")}
        return [one for one in found if one.get("involvedObject", {}).get("kind") == "Pod" and
                (one["involvedObject"].get("namespace"), one["involvedObject"].get("name")) in mine]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired):
        return []

# what says that an image could not be pulled: the words of an error, or a container that waits for its image. A rate
# limit is often named only by the kubelet: in the waiting message or in the event of the failed pull
def pull_failure(why):
    said = PULL.search(why) or RATE.search(why)
    word, texts = said.group(0) if said else "", [why]
    try:
        for pod in listed("pods"):
            status = pod.get("status", {})
            for c in status.get("initContainerStatuses", []) + status.get("containerStatuses", []):
                waiting = c.get("state", {}).get("waiting", {})
                if waiting.get("reason") in ("ErrImagePull", "ImagePullBackOff"):
                    word = word or "%s %s" % (waiting["reason"], c.get("image", ""))
                    texts.append(str(waiting.get("message", "")))
        if not word:
            return ""
        texts += [str(e.get("message", "")) for e in listed("events")
                  if e.get("reason") == "Failed" and "pull" in str(e.get("message", "")).lower()]
    except (KeyError, TypeError, AttributeError):
        pass
    return "pull rate limit; " + word if word and any(map(RATE.search, texts)) else word

def end(word, why="", tail=""):
    """tail: the last part of the reason, of which the 300 characters keep at least the first 150."""
    if word in ("could not run", "observed-failed"):  # a failed pull is never something seen of the upgrade
        pull = pull_failure("%s; %s" % (why, tail) if tail else str(why))
        if pull:
            word, why = "pull failed", "%s; %s" % (pull, why)
    why, tail = " ".join(str(why).split()), " ".join(tail.split())
    if tail:
        tail = tail[:max(150, 298 - len(why))]
        why = "%s; %s" % (why[:298 - len(tail)], tail)
    print("verdict: " + word + (" (%s)" % why[:300] if why else ""))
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

# The files under crds/ of the package and its subcharts, one document after the other. Not `helm show crds`: Helm 3
# prints the files with no separator between them, and a reader of that keeps the last definition only.
def definitions(side):
    parts = []
    with tarfile.open(package(side)) as tar:
        for member in tar:
            if re.match(r"[^/]+(/charts/[^/]+)*/charts/[^/]+\.tgz$", member.name):
                end("could not run", "a subchart is a package inside the chart: its definitions are not read")
            if member.isfile() and re.match(r"[^/]+(/charts/[^/]+)*/crds/.+\.(ya?ml|json)$", member.name):
                parts.append(tar.extractfile(member).read().decode("utf-8-sig"))
    return "\n---\n".join(parts)

# what one side of the release ships: its definitions and the namespaces its objects name
def shipped_by(side):
    if method == "manifest":
        path = tmp + "/" + side + ".yaml"
    else:  # asked right after that side was installed, so the cluster knows every kind it renders
        r = helm("get", "manifest", step["release"], "--namespace", ns)
        if r.returncode:
            end("could not run", "the release cannot be read: " + r.stderr)
        path = tmp + "/rendered-" + side + ".yaml"
        with open(path, "w") as f:
            f.write("\n---\n".join((r.stdout, definitions(side))))
    r = kubectl("create", "--dry-run=client", "-f", path, "-o", "json")
    if r.returncode:
        end("could not run", "the %s release cannot be read: %s" % (side, r.stderr))
    found = objects(r.stdout)
    spaces.update(o.get("metadata", {}).get("namespace") or ns for o in found)
    return {o["metadata"]["name"] for o in found if o.get("kind") == "CustomResourceDefinition"}

# What the project has run before its upgrade: the objects of each group applied, in order, and every Job among them
# waited for. A Job of the same name is deleted first, as its command cannot be changed in place.
def documented_before(before):
    for number, group in enumerate(before["groups"]):
        path = tmp + "/before-%d.json" % number
        with open(path, "w") as f:
            f.write(json.dumps({"apiVersion": "v1", "kind": "List", "items": group}).replace("<namespace>", ns))
        jobs = [o["metadata"]["name"] for o in group if o["kind"] == "Job"]
        for job in jobs:
            kubectl("delete", "job", job, "--namespace", ns, "--ignore-not-found")
        r = kubectl("apply", "-f", path)
        for job in jobs if not r.returncode else []:
            r = kubectl("wait", "--for=condition=complete", "job/" + job, "--namespace", ns, "--timeout=600s",
                        seconds=630)
            if r.returncode:
                break
        if r.returncode:
            end("could not run", "the documented step before the upgrade did not complete: " + r.stderr)
    print("run before the upgrade, as %s has it" % before["source"])

def install(side):
    if method == "manifest":
        return apply(tmp + "/" + side + ".yaml")
    verb = ["install"] if side == "from" else ["upgrade"]
    create_ns = ["--create-namespace"] if side == "from" else []
    def chart():
        return helm(*verb, step["release"], package(side), "--namespace", ns, *create_ns, "--values",
                    tmp + "/values.json", "--wait", "--timeout", "%ds" % budget)
    if side == "to" and "beforeUpgrade" in step:
        documented_before(step["beforeUpgrade"])
    by_hand = step.get("definitionsApply") if side == "to" else None
    if not by_hand:
        return chart()
    if by_hand["when"] == "after":
        r = chart()
        if r.returncode:
            return r
    if "files" in by_hand:  # the documented command as written, one per file: no --force-conflicts
        for n in range(len(by_hand["files"])):
            applied = kubectl("apply", "--server-side", "-f", tmp + "/definitions-%d.yaml" % n, seconds=600)
            if applied.returncode:
                end("could not run", "the documented definitions step was refused: " + applied.stderr)
    else:
        text = definitions(side)
        if not text.strip():
            end("could not run", "the new definitions cannot be read")
        with open(tmp + "/new-crds.yaml", "w") as f:
            f.write(text)
        applied = apply(tmp + "/new-crds.yaml")
    said = ", on updating them see %s" if "files" in by_hand else ", as %s has it"
    print("definitions applied by hand %s the upgrade" % by_hand["when"] + said % by_hand["source"])
    return chart() if by_hand["when"] == "before" and not applied.returncode else applied

# what every kind cluster runs by itself; anything else, also in these namespaces, is the release's
KIND_OWN = {("kube-system", "coredns"), ("kube-system", "kindnet"), ("kube-system", "kube-proxy"),
            ("local-path-storage", "local-path-provisioner")}

# (all as ready as they want to be, the number of workloads, the number of pods they want): a workload that wants no
# pod is as ready as it wants to be, so only the last says that anything ran
blind = []  # the workloads of the last look whose owner could not be read

def ready():
    r = kubectl("get", "deployments,statefulsets,daemonsets", "-A", "-o", "json")
    if r.returncode:
        return False, 0, 0
    count, ok, pods = 0, True, 0
    read = {}
    blind.clear()
    for o in json.loads(r.stdout)["items"]:
        where = o["metadata"]["namespace"]
        if (where, o["metadata"].get("name")) in KIND_OWN or shared and where not in spaces:
            continue
        # a workload an example object asked for says nothing of the release, however late it came
        asked = from_examples(o, read)
        if asked:
            continue
        if asked is None:
            blind.append(o["metadata"].get("name"))
        count += 1
        spec, st = o.get("spec", {}), o.get("status", {})
        if o["kind"] == "DaemonSet":
            want = st.get("desiredNumberScheduled", 0)
        else:
            want = spec.get("replicas", 1)
        pods += want
        if st.get("observedGeneration", 0) < o["metadata"].get("generation", 0):
            ok = False
        elif o["kind"] == "DaemonSet":
            ok = ok and want == st.get("updatedNumberScheduled", 0) == st.get("numberAvailable", 0)
        else:
            ok = ok and want == st.get("updatedReplicas", 0) == st.get("readyReplicas", 0) == st.get("replicas", 0)
    return ok, count, pods

def stable(what):
    found = settled()
    if found is None:
        end("could not run", "the release is not ready " + what)
    return found

# (workloads, wanted pods) once they are ready twice in a row, or None when the step's time runs out
def settled():
    deadline, seen = time.monotonic() + budget, 0
    while time.monotonic() < deadline:
        ok, count, pods = ready()
        seen = seen + 1 if ok else 0
        if seen == 2:
            return count, pods
        time.sleep(5)
    return None

# what may be said of the new release once it is settled; OUT/pods keeps it: "ran" or "none"
def controllers(count, pods):
    with open(os.path.join(os.path.dirname(log_path), "pods"), "w") as f:
        f.write("ran\n" if pods else "none\n")
    if pods:
        return "controller ready"
    return "no pod scheduled" if count else "no controller in the release, no pod scheduled"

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

# ---- the example objects of the project: of their values nothing is printed or logged ----

NAME = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")
SECRETIVE = re.compile(r"passw|secret|token|key|cert|credential|auth", re.I)

def quiet(*args, seconds=60):
    """kubectl whose output goes nowhere: it may repeat a value."""
    log.write("kubectl " + " ".join(args) + "\n")
    log.flush()
    try:
        return subprocess.run(["kubectl", "--kubeconfig", kubeconfig, *args], capture_output=True, text=True,
                              timeout=seconds)
    except subprocess.TimeoutExpired:
        return None

# {(apiVersion, kind): namespaced} of what the installed release defines and serves
def custom_kinds():
    r = kubectl("get", "crd", "-o", "json")
    if r.returncode:
        end("could not run", "the definitions cannot be read")
    return {(c["spec"]["group"] + "/" + v["name"], c["spec"]["names"]["kind"]): c["spec"]["scope"] == "Namespaced"
            for c in json.loads(r.stdout)["items"] if not shared or c["metadata"]["name"] in owned
            for v in c["spec"]["versions"] if v.get("served")}

# kubectl reads any object with an items array as a list and creates what is in it, whatever its kind: no document
# with such a key is taken. The text shows the usual spellings; what kubectl reads is looked at again below.
ITEMS_LINE = re.compile(r"""(?m)^(?:---[ \t]+)?(?:\?[ \t]+)?(?:[!&]\S*[ \t]+)*["']?items["']?[ \t]*:""")

def says_items(path):
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        text = f.read()
    for part in re.split(r"(?m)^---[ \t]*$", text):
        part, decoder, at = part.strip(), json.JSONDecoder(), 0
        if not part.startswith(("{", "[")):
            if ITEMS_LINE.search(part):
                return True
            continue
        try:
            while at < len(part):
                o, at = decoder.raw_decode(part, at)
                if not isinstance(o, dict) or "items" in o:
                    return True
                while at < len(part) and part[at].isspace():
                    at += 1
        except ValueError:  # the flow form of YAML: the word alone is enough
            if "items" in part:
                return True
    return False

# Kinds whose objects start pods with images of someone else's choosing, also without naming one (a template by name)
RUNS_IMAGES = {"Workflow", "CronWorkflow", "WorkflowTemplate", "ClusterWorkflowTemplate", "WorkflowEventBinding",
               "Sensor", "PipelineRun", "TaskRun", "Experiment", "AnalysisRun", "Rollout"}
IMAGE_KEY = re.compile(r"(?i)image(s|spec|name|ref|url|repo|repository)?$")
TTL_KEY = re.compile(r"^(?i:ttl)|Ttl|TTL|[./_-](?i:ttl)")

def has_key(value, pattern):
    if isinstance(value, dict):
        return any(pattern.search(k) or has_key(v, pattern) for k, v in value.items())
    return isinstance(value, list) and any(has_key(v, pattern) for v in value)

# What decides: the list beside this script of the kinds a person has read and found to be settings only. A kind that
# is not on it is left out, and so is everything when the list is not in its form.
def allowed_kinds():
    def words(value, empty=False):
        return isinstance(value, list) and value and all(isinstance(v, str) and (v or empty) for v in value)
    try:
        with open(allowed_path) as f:
            doc = json.load(f)
        if set(doc) != {"schema", "kinds"} or doc["schema"] != "prufyx.io/kind-example-kinds/v1" or not doc["kinds"]:
            raise ValueError
        found = {}
        for one in doc["kinds"]:
            if not {"group", "kind", "why"} <= set(one) <= {"group", "kind", "why", "refuse", "spec", "equal"} \
                    or not all(isinstance(one[k], str) and one[k] for k in ("group", "kind", "why")) \
                    or not all(words(one[k]) for k in ("refuse", "spec") if k in one) \
                    or not all(words(v, True) for v in one.get("equal", {}).values()) \
                    or (one["group"], one["kind"]) in found:
                raise ValueError
            found[one["group"], one["kind"]] = one
        return found
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        end("could not run", "the list of allowed kinds cannot be read")

def says_address(value):
    if isinstance(value, dict):
        return any(map(says_address, list(value) + list(value.values())))
    return any(map(says_address, value)) if isinstance(value, list) else "://" in str(value)

def points_outside(o, rule):
    """By a field: an address anywhere, a field the list refuses for the kind, or a value the list does not take."""
    body = {k: v for k, v in o.items() if k not in ("apiVersion", "kind", "metadata", "status")}
    if says_address(body) or "refuse" in rule and has_key(body, re.compile("^(?:%s)$" % "|".join(
            map(re.escape, rule["refuse"])))):
        return True
    if "spec" in rule and not (isinstance(o.get("spec"), dict) and set(o["spec"]) <= set(rule["spec"])):
        return True
    for path, values in rule.get("equal", {}).items():
        value = o
        for part in path.split("."):
            value = value.get(part, "") if isinstance(value, dict) else None
        if value not in values:
            return True
    return False

def candidates(kinds):
    """At most two objects of a kind and forty in all, one of every kind before a second. Only of a listed kind and
    only one that points nowhere outside; also left out: a kind of which any object runs images, and an object that
    expires."""
    allowed, found, names, read = allowed_kinds(), [], collections.Counter(), []
    for n in range(len(step["examples"])):
        path = tmp + "/example-%d.yaml" % n
        if says_items(path):
            continue
        r = quiet("label", "--local", "--overwrite", "-f", path, "prufyx.io/kind-example=1", "-o", "json")
        try:
            read += objects(r.stdout) if r and not r.returncode else []
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    read = [o for o in read if isinstance(o, dict)]
    images = {str(o.get("kind")) for o in read
              if has_key({k: v for k, v in o.items() if k not in ("metadata", "status")}, IMAGE_KEY)}
    for o in read:
        meta, what = o.get("metadata"), (str(o.get("apiVersion")), str(o.get("kind")))
        if what not in kinds or not isinstance(meta, dict) or not NAME.fullmatch(str(meta.get("name"))) \
                or len(json.dumps(o)) > 32768 or (what, meta["name"]) in [f[1] for f in found] or names[what] >= 2:
            continue
        rule = allowed.get((what[0].rpartition("/")[0], what[1]))
        if rule is None or points_outside(o, rule):
            continue
        if "items" in o or what[1] in images | RUNS_IMAGES \
                or has_key({k: v for k, v in o.items() if k != "status"}, TTL_KEY):
            continue
        kept = {k: meta[k] for k in ("name", "labels", "annotations") if k in meta}
        if kinds[what]:
            kept["namespace"] = ns
        found.append((names[what], (what, meta["name"]), dict({k: v for k, v in o.items() if k != "status"},
                                                              metadata=kept)))
        names[what] += 1
    return [o for _, _, o in sorted(found, key=lambda f: f[0])][:40]

def workloads():
    r = kubectl("get", "deployments,statefulsets,daemonsets", "-A", "-o", "json")
    if r.returncode:
        end("could not run", "the workloads cannot be read")
    return {(o["metadata"]["namespace"], o["metadata"]["name"]) for o in json.loads(r.stdout)["items"]}

def read_back(o):
    """(the object as the cluster has it, "") or (None, "lost" or "unread")."""
    r = quiet("get", resource(o), "-o", "json")
    if r is None or r.returncode:
        return None, "lost" if r is not None and "NotFound" in r.stderr else "unread"
    try:
        return json.loads(r.stdout), ""
    except ValueError:
        return None, "unread"

def reads_as_itself(o, path):
    """What kubectl reads from the file is exactly that one object: what `create` will be given."""
    r = quiet("label", "--local", "--overwrite", "-f", path, "prufyx.io/kind-example-read=1", "-o", "json")
    try:
        got = json.loads(r.stdout) if r is not None and not r.returncode else None
        return "items" not in got and all(got.get(k) == o.get(k) for k in ("apiVersion", "kind")) \
            and all(got["metadata"].get(k) == o["metadata"].get(k) for k in ("name", "namespace"))
    except (ValueError, KeyError, TypeError, AttributeError):
        return False

def going(o):
    """Its deletion has been asked for."""
    return "deletionTimestamp" in o.get("metadata", {})

def create_examples():
    """[(object, as the old release holds it)]. One the old release refuses, or does not keep, is left out."""
    kinds, before, made, retries = custom_kinds(), workloads(), [], 6
    for o in candidates(kinds):
        with open(tmp + "/example.json", "w") as f:
            json.dump(o, f)
        if not reads_as_itself(o, tmp + "/example.json"):
            continue
        r = quiet("create", "-f", tmp + "/example.json")
        while retries and r is not None and r.returncode and "failed calling webhook" in r.stderr:
            retries -= 1
            time.sleep(10)
            r = quiet("create", "-f", tmp + "/example.json")
        if r is not None and not r.returncode:
            made.append(o)
    if made:
        time.sleep(20)  # what a controller does with a new object
        example_ids.update((o["apiVersion"].rpartition("/")[0], o["kind"], o["metadata"]["name"],
                            o["metadata"].get("namespace")) for o in made)
        example_workloads.update(workloads() - before)
    held = [(o, now) for o, now in ((o, read_back(o)[0]) for o in made) if now is not None and not going(now)]
    with open(os.path.join(os.path.dirname(log_path), "objects"), "w") as f:
        f.write("%d\n" % len(held))
    return held

def places(was, now, at=""):
    """Where a value that was there is gone or another, never what it is. Additions are no change; metadata and status
    are the cluster's own. Below a field that may hold a secret only that field is named."""
    if isinstance(was, dict) and isinstance(now, dict):
        found = []
        for key in was:
            if not at and key in ("metadata", "status"):
                continue
            here = "%s.%s" % (at, key) if at else key
            if not re.fullmatch(r"[A-Za-z0-9_$-]{1,63}", key):
                found += [at or "object"] if key not in now or now[key] != was[key] else []
            elif key not in now or SECRETIVE.search(key) and now[key] != was[key]:
                found.append(here)
            elif not SECRETIVE.search(key):
                found += places(was[key], now[key], here)
        return found
    if isinstance(was, list) and isinstance(now, list) and len(was) == len(now):
        return [p for n, (a, b) in enumerate(zip(was, now)) for p in places(a, b, "%s[%d]" % (at, n))]
    return [] if was == now else [at or "object"]

def short(name):
    return name if len(name) <= 60 else name[:57] + "..."

def few(words, most=3):
    return ", ".join(words[:most]) + (" and %d more" % (len(words) - most) if len(words) > most else "")

# what happened in a step we have no answer for, from the upgrade on: facts only, nothing compared
def observed(error, shipped, before, made):
    if error:  # nothing to wait for: the workloads as they stand
        ok, count, pods = ready()
        if not ok and not count:
            end("could not run", "the workloads cannot be read")
    else:
        found = settled()
        ok = found is not None
        count, pods = found or (0, 0)
    if blind:
        end("could not run", "the owner of a workload cannot be read")
    after = served()
    removed = ["%s %s" % (n, v) for n, versions in sorted(before.items()) for v in versions if v not in after.get(n, [])]
    dropped = sorted(set(before) - shipped)
    if dropped and not removed and not error:
        end("could not run", "definitions not in the new release: " + ", ".join(dropped))
    wrong = []
    wanted = [o for o in seed if not o.get("after")]
    if not error:
        refused = create([o for o in seed if o.get("after")], "after the upgrade", False)
        if refused:
            wrong.append(refused)
        else:
            wanted = seed
    wanted = wanted + [o for o, _ in made]
    lost, unread = [], []
    for o in wanted:
        r = kubectl("get", resource(o), "-o", "name")
        if r.returncode:
            (lost if "NotFound" in r.stderr else unread).append(resource(o))
    changed = []
    for o, was in made:
        if resource(o) in lost + unread:
            continue
        now, why = read_back(o)
        # one that is being deleted, or is another object under the same name, was not kept
        if not why and (going(now) or now.get("metadata", {}).get("uid") != was.get("metadata", {}).get("uid")):
            why = "lost"
        if why:  # what was not read back again was not seen unchanged
            (lost if why == "lost" else unread).append(resource(o))
            continue
        where = places(was, now)
        if where:
            changed.append("%s at %s" % (short(resource(o)), few(where)))
    if not error:
        refused = conditions("after", False)
        if refused:
            wrong.append(refused)
    failed = bool(error or wrong or removed or lost or not ok)
    if made:  # long names must leave room for the rest of the reason
        lost, unread = list(map(short, lost)), list(map(short, unread))
    if unread:
        if not failed:
            end("could not run", "sample object not read: " + ", ".join(unread))
        wrong.append("not read: " + ", ".join(unread))
    if not before and not wanted and ok and not count and not error:
        end("could not run", "the run saw nothing to observe")
    kept = len(wanted) - len(lost) - len(unread) - len(changed)
    # after a refused upgrade what stands is the old release: it says nothing of the new one's pods
    if not ok:
        state = "controller not ready"
    elif not error:
        state = controllers(count, pods)
    else:
        state = "the old release's controller still ready" if pods else "no pod scheduled"
    # "objects kept" starts the reason only when every object was read back and none was changed: readers go by it
    # without an example object the words are the ones a step has always had
    if not made:
        counted = "objects kept %d of %d%s" % (kept, len(wanted), ", lost " + ", ".join(lost) if lost else "")
    elif kept == len(wanted):
        counted = "objects kept %d of %d" % (kept, len(wanted))
    else:
        counted = "objects not all kept: %d of %d unchanged%s" % (
            kept, len(wanted), ", lost " + few(lost, 5) if lost else "")
    facts = [counted if wanted else "no object tested",
             *(["objects=%d" % len(made)] if made else []),
             *(["changed: " + few(changed)] if changed else []),
             state,
             "served versions removed: " + ", ".join(removed) if removed else
             "no served version removed" if before else "no custom-resource definitions seen", *wrong]
    tail = error if made else ""  # the upgrade's error is never cut off by what stands before it
    end("observed-failed" if failed else "observed-ok", "; ".join(facts + ([error] if error and not tail else [])), tail)

def create(wanted, what, fatal=True):
    for o in wanted:
        with open(tmp + "/object.json", "w") as f:
            json.dump({k: v for k, v in o.items() if k != "after"}, f)
        for attempt in range(6):  # a webhook may answer a little after its deployment is ready
            r = kubectl("apply", "-f", tmp + "/object.json")
            if not r.returncode:
                break
            time.sleep(10)
        if r.returncode:
            why = "sample object refused %s: %s" % (what, " ".join(r.stderr.split()))
            if fatal:
                end("could not run", why)
            return why

def conditions(when, fatal=True):
    for c in step.get("conditions", []):
        if c["when"] == when:
            r = kubectl("wait", "--for=condition=" + c["type"], resource(c), "--timeout=%ds" % c["timeoutSeconds"],
                        seconds=c["timeoutSeconds"] + 30)
            if r.returncode:
                why = "condition %s of %s not met %s" % (c["type"], resource(c), when)
                if fatal:
                    end("could not run", why)
                return why

ns, spaces, owned = shared or step["namespace"], set(), set()
observe = step["answer"] == "observe"
spaces.add(ns)
try:
    with open(tmp + "/values.json", "w") as f:
        json.dump(step.get("values", {}), f)
    r = kubectl("create", "namespace", ns)
    if r.returncode and "AlreadyExists" not in r.stderr:
        end("could not run", "namespace not created")
    if kubectl("config", "set-context", "--current", "--namespace", ns).returncode:
        end("could not run", "namespace not set")
    r = install("from")
    if r.returncode:
        end("could not run", "install failed: " + r.stderr)
    if shared:
        owned.update(shipped_by("from"))
    stable("at from")
    if shared and method == "chart":  # for render.json: every definition standing after the install
        r = kubectl("get", "crd", "-o", "json")
        if not r.returncode:
            with open(tmp + "/server-crds.json", "w") as f:
                json.dump({o["metadata"]["name"]: [v["name"] for v in o["spec"]["versions"] if v.get("served")]
                           for o in json.loads(r.stdout)["items"]}, f)
    before = served()
    if not before and not observe:
        end("could not run", "the run saw no custom-resource definitions")
    create([o for o in seed if not o.get("after")], "at from")
    conditions("from")
    made = create_examples() if step.get("examples") else []
    shipped = shipped_by("to") if method == "manifest" else set()
    r = install("to")
    error = ""
    if r.returncode and observe:
        error = "upgrade refused: " + (" ".join(r.stderr.split()) or "no message")
    elif r.returncode:
        if "storedVersions" in r.stderr:
            end("disagree", "a definition with a removed stored version was refused: " + r.stderr)
        end("could not run", "upgrade apply refused: " + r.stderr)
    if method == "chart" and not error:
        shipped = shipped_by("to")
    if shipped and not error:
        kubectl("wait", "--for=condition=Established", "crd", *sorted(shipped), "--timeout=120s")
    if observe:
        observed(error, shipped, before, made)
    workloads, pods = stable("after the upgrade")
    state = controllers(workloads, pods)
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
        end("agree-definitions-only", "served versions kept, %s, no object tested" % state)
    end("agree", "" if pods else state)
except (OSError, ValueError, KeyError, TypeError, AttributeError, tarfile.TarError) as e:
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
if [ "$method" = chart ]; then needed=(kubectl helm timeout); else needed=(kubectl timeout curl); fi
# the definitions files of a documented upgrade step, one address a line
documented=$(python3 -I -c 'import json,sys
for f in (json.load(open(sys.argv[1])).get("definitionsApply") or {}).get("files", []):
    print(f["url"])' "$tmp/step.json") || stop "the step cannot be read"
examples=$(python3 -I -c 'import json,sys
for f in json.load(open(sys.argv[1])).get("examples", []):
    print(f["url"])' "$tmp/step.json") || stop "the step cannot be read"
[ -z "$documented$examples" ] || needed+=(curl)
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
    url=$(member "$side" manifestUrl)
    call 300 "$side manifest not fetched" curl -fsSL --proto =https --proto-redir =https -o "$tmp/$side.yaml" "$url"
  fi
done
n=0
for url in $documented; do  # checked above: no address holds a space
  call 300 "definitions file not fetched" curl -fsSL --proto =https --proto-redir =https -o "$tmp/definitions-$n.yaml" "$url"
  n=$((n+1))
done
n=0
for url in $examples; do  # checked above: the project's own repository at a commit
  call 120 "example file not fetched" curl -fsS --proto =https --max-filesize 65536 -o "$tmp/example-$n.yaml" "$url"
  n=$((n+1))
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
  # a step we have no answer for can only be observed, and only such a step can
  case "$answer:$last" in
    "observe:verdict: observed-ok "*|"observe:verdict: observed-failed "*) final="${last#verdict: }" ;;
    observe:"verdict: agree"*|observe:"verdict: disagree"*) stop "the run gave no verdict, see $log" ;;
    *:"verdict: could not run"*|*:"verdict: pull failed"*) final="${last#verdict: }" ;;
    observe:*) stop "the run gave no verdict, see $log" ;;
    *:"verdict: agree"*|*:"verdict: disagree"*) final="${last#verdict: }" ;;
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
  "7:verdict: pull failed"*) final="${last#verdict: }" ;;
  *) stop "kind_step_compare.sh gave no verdict" ;;
esac
