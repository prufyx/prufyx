#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# One decided upgrade step on a kind cluster of its own: install the old chart, apply the sample objects, upgrade in
# place to the new chart, compare each claim with our answer. Run by hand; nothing calls it, it publishes nothing.
#
#   kind_step.sh --step ID --out DIR [--steps FILE] [--kindval BIN]
#   kind_step.sh --step ID --dry-run [--steps FILE]   (prints the plan; no cluster tool is needed or called)
#   kind_step.sh --step ID --out DIR --observe        (kind_step_observe.py records what the cluster did, sample by
#       sample, in observe.json; no kindval, a published answer may be missing, and the verdict is never agree)
#
# Needs python3, kind, kubectl, helm, docker, timeout and kindval (cli: go build ./internal/tools/kindval).
# The hop itself is `kindval hop`: it pulls only a chart package whose sha256 the steps file names, seeds the sample
# objects, upgrades the release with the same values and probes them again. `kindval evaluate` decides each claim from
# the run file and the hop controls; kind_step_compare.sh reads that outcome, never the exit code of the hop.
#
#   last line  "verdict: agree" | "verdict: disagree (why)" | "verdict: could not run (why)"
#   exit       0 agree (or a dry run), 1 disagree, 3 could not run, 2 usage
# Anything unknown is "could not run". The only cluster touched is the one this run creates, through its own kubeconfig;
# the EXIT trap deletes it, also on failure.
set -euo pipefail
# nothing inherited may name a cluster or a container host
unset KUBECONFIG KUBECONTEXT HELM_KUBECONTEXT HELM_KUBEAPISERVER HELM_KUBETOKEN DOCKER_HOST DOCKER_CONTEXT KIND_CLUSTER_NAME

usage() { echo "usage: kind_step.sh --step ID (--out DIR [--observe] | --dry-run) [--steps FILE] [--kindval BIN]" >&2; exit 2; }
here=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
step=""; out=""; steps="$here/kind_step.json"; kindval="kindval"; dry=0; observe=0
while [ $# -gt 0 ]; do
  case "$1" in
    --step) [ $# -ge 2 ] || usage; step="$2"; shift 2 ;;
    --out) [ $# -ge 2 ] || usage; out="$2"; shift 2 ;;
    --steps) [ $# -ge 2 ] || usage; steps="$2"; shift 2 ;;
    --kindval) [ $# -ge 2 ] || usage; kindval="$2"; shift 2 ;;
    --dry-run) dry=1; shift ;;
    --observe) observe=1; shift ;;
    *) usage ;;
  esac
done
[ -n "$step" ] || usage
[ "$dry" = 1 ] || [ -n "$out" ] || usage

final="could not run (stopped early)"
cluster=""; tmp=""; kubeconfig=""; log=/dev/null
finish() {
  set +e
  trap - EXIT
  if [ -n "$cluster" ] && ! timeout -k 30 300 kind delete cluster --name "$cluster" --kubeconfig "$kubeconfig" >>"$log" 2>&1; then
    echo "cluster $cluster was not deleted: delete it by hand"
    [ "$final" != agree ] || final="could not run (cluster $cluster was not deleted)"
  fi
  [ -z "$tmp" ] || rm -rf "$tmp"
  echo "verdict: $final"
  case "$final" in agree) exit 0 ;; disagree*) exit 1 ;; *) exit 3 ;; esac
}
stop() { final="could not run ($1)"; exit 3; }

# plan_or_write MODE [DIR]: reads the step strictly. "plan" prints it; "write" refuses anything empty or unknown and
# writes the claim, the cluster configuration and the facts of the run into DIR.
plan_or_write() {
  python3 -I - "$steps" "$step" "$arch" "$observe" "$@" <<'PY'
import json, re, sys

steps_path, step_id, arch, observe, mode = sys.argv[1:6]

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
keys = text + ["nodeImages", "timeoutSeconds", "values", "from", "to", "seed"]
bad += ["missing field " + k for k in keys if k not in s]
bad += ["unknown field " + k for k in sorted(s) if k not in keys + ["nodeUnpack", "applyCrds"]]
if type(s.get("applyCrds", False)) is not bool:
    bad.append("field applyCrds is not true or false")
elif s.get("applyCrds") and observe != "1" and mode != "plan":
    bad.append("field applyCrds needs --observe")
# only an observation may lack a published answer
optional = ["answer", "answerSource"] if observe == "1" else []
bad += ["empty field " + k for k in text if k in s and not (isinstance(s[k], str) and (s[k] or k in optional))]
unpack = s.get("nodeUnpack", [])
if not (isinstance(unpack, list) and all(isinstance(p, str) and re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", p) for p in unpack)):
    bad.append("field nodeUnpack is not a list of package names")
elif unpack and observe != "1" and mode != "plan":
    bad.append("field nodeUnpack needs --observe")
if s.get("id") and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", str(s["id"])):
    bad.append("field id is not a file name")
if s.get("answer") and s["answer"] != "ready":
    bad.append("answer %s is not one this script compares" % s["answer"])
if s.get("repo") and not str(s["repo"]).startswith("github.com/"):
    bad.append("field repo is not github.com/<owner>/<name>")
if s.get("line") and not re.fullmatch(r"[0-9]+\.[0-9]+", str(s["line"])):
    bad.append("field line is not major.minor")
timeout = s.get("timeoutSeconds")
if not (type(timeout) is int and 60 <= timeout <= 1800):
    bad.append("field timeoutSeconds is not 60 to 1800")

images = s.get("nodeImages")
image = ""
if not isinstance(images, dict) or set(images) - {"amd64", "arm64"}:
    bad.append("field nodeImages has no known form")
else:
    image = images.get(arch) or ""
    if not image:
        bad.append("no node digest for " + arch)
    elif not re.fullmatch(r"kindest/node:v[0-9.]+@sha256:[0-9a-f]{64}", str(image)):
        bad.append("node image for %s is not pinned by digest" % arch)

if not isinstance(s.get("values"), dict):
    bad.append("empty field values")

ends = ["chartRepository", "chartName", "chartVersion", "chartSha256", "appVersion"]
for side in ("from", "to"):
    end = s.get(side)
    if not isinstance(end, dict):
        bad.append("empty field " + side)
        continue
    bad += ["unknown field %s.%s" % (side, k) for k in sorted(end) if k not in ends]
    for k in ends:
        v = end.get(k)
        if not (isinstance(v, str) and v):
            bad.append("empty field %s.%s" % (side, k))
        elif v.startswith("-") or any(c.isspace() for c in v):
            bad.append("field %s.%s is not one argument" % (side, k))
        elif k == "chartSha256" and not re.fullmatch(r"sha256:[0-9a-f]{64}", v):
            bad.append("field %s.%s is not sha256:<64 hex>" % (side, k))
        elif k == "chartRepository" and not v.startswith(("https://", "oci://")):
            bad.append("field %s.%s is not https:// or oci://" % (side, k))

seed = s.get("seed")
if not (isinstance(seed, list) and seed):
    bad.append("empty field seed (no sample object)")
    seed = []
for o in seed:
    meta = o.get("metadata") if isinstance(o, dict) else None
    if not (isinstance(meta, dict) and o.get("apiVersion") and o.get("kind") and meta.get("name")):
        bad.append("a seed object lacks apiVersion, kind or metadata.name")
    elif "namespace" in meta or "data" in o or "stringData" in o:
        bad.append("a seed object names a namespace or carries data")

if mode == "plan":
    def get(side, k):
        end = s.get(side)
        return (end.get(k) if isinstance(end, dict) else "") or "<empty>"
    print("step %s: our answer for the upgrade is %s (%s)" % (step_id, s.get("answer") or "<empty>", s.get("answerSource") or "<empty>"))
    print("kind create cluster --name kind-upgrade-<run id> --image %s --kubeconfig <own file>" % (image or "<no digest for %s>" % arch))
    for side, verb in (("from", "install"), ("to", "upgrade in place to")):
        print("%s %s %s %s from %s, %s" % (verb, get(side, "chartName"), get(side, "chartVersion"), get(side, "appVersion"), get(side, "chartRepository"), get(side, "chartSha256")))
    for o in seed:
        if isinstance(o, dict):
            print("sample object %s %s %s" % (o.get("apiVersion"), o.get("kind"), (o.get("metadata") or {}).get("name")))
    print("compare each claim with our answer, then: kind delete cluster (also on failure)")
    print("a real run now: " + ("could not run (%s)" % "; ".join(bad) if bad else "has every value it needs"))
    sys.exit(0)

if bad:
    die("; ".join(bad))

def hop_end(side):
    e = s[side]
    chart = {"repository": e["chartRepository"], "name": e["chartName"], "version": e["chartVersion"], "sha256": e["chartSha256"]}
    return {"chart": chart, "appVersion": e["appVersion"]}

probes = [{"probe": "readable", "apiVersion": o["apiVersion"], "kind": o["kind"], "name": o["metadata"]["name"]} for o in seed]
claim = {"id": s["id"], "kind": "addon-hop", "expect": "ready", "subject": {
    "project": s["project"], "repo": s["repo"], "component": "pkg:github/" + s["repo"][len("github.com/"):], "profile": "default",
    "from": hop_end("from"), "to": hop_end("to"), "release": s["release"], "namespace": s["namespace"], "values": s["values"],
    "timeoutSeconds": timeout, "seed": seed, "probes": probes}}
out = sys.argv[6]
with open(out + "/step.json", "w") as f:
    json.dump(s, f)
with open(out + "/extra.claims.json", "w") as f:
    json.dump({"schema": "prufyx.io/kind-val-claims/v4", "claims": [claim]}, f, indent=1)
with open(out + "/cluster.yaml", "w") as f:
    f.write("kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n  - role: control-plane\n")
with open(out + "/facts", "w") as f:
    f.write("%s\n%s\n%s\n%s\n" % (s["line"], image, s["id"], s["answer"]))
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
answer=""
{ read -r line; read -r image; read -r claim; read -r answer || true; } < "$tmp/facts"
tools=(kind kubectl helm docker timeout)
[ "$observe" = 1 ] || tools+=("$kindval")
for tool in "${tools[@]}"; do
  command -v "$tool" >/dev/null 2>&1 || stop "missing tool ${tool##*/}"
done

mkdir -p "$out"
out=$(CDPATH= cd -- "$out" && pwd -P)
[ ! -e "$out/runs" ] || stop "$out already holds a run"
mkdir "$out/runs"
log="$out/run.log"; : > "$log"
suffix=$(printf '%s' "${tmp##*.}" | tr 'A-Z' 'a-z')
name="qa-kind-$suffix"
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

cluster="$name" # set before the create: a half-made cluster is deleted too
call 600 "cluster create failed" kind create cluster --name "$name" --image "$image" --config "$tmp/cluster.yaml" --kubeconfig "$kubeconfig" --wait 180s
capture 60 "no current context" kubectl --kubeconfig "$kubeconfig" config current-context
[ "$captured" = "kind-$name" ] || stop "the kubeconfig's context is not the cluster this run made"
# other work on this machine goes first; a refusal here changes nothing but the priority
docker update --cpu-shares 128 "$name-control-plane" >>"$log" 2>&1 || true
capture 60 "node container not found" docker inspect --format '{{.Image}}' "$name-control-plane"
capture 60 "node image digest not observed" docker image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' "$captured"
observed="$captured"
[ -n "$observed" ] || stop "node image digest not observed"
if [ "$observe" = 1 ]; then
  rc=0
  timeout -k 30 5400 python3 -I "$here/kind_step_observe.py" --kubeconfig "$kubeconfig" --step-json "$tmp/step.json" \
    --out "$out" --work "$tmp" --node "$name-control-plane" >"$tmp/captured" 2>>"$log" || rc=$?
  tee -a "$log" < "$tmp/captured"
  check "$rc" "observation incomplete"
  [ -z "$answer" ] || stop "observed only: --observe compares no answer"
  stop "no published answer for this step; observed only"
fi
call 120 "kindval claims failed" "$kindval" claims --lines "$line" --crd "$tmp/extra.claims.json" --schema v4 --out "$out/claims.json"
# every add-on hop claim runs, the hop controls among them: without them evaluate decides nothing
call 5400 "kindval hop failed" "$kindval" hop --kubeconfig "$kubeconfig" --line "$line" --image "$image" --observed-digests "$observed" \
  --cluster-config "$tmp/cluster.yaml" --claims "$out/claims.json" --out "$out/runs/hop.json"
call 300 "kindval evaluate failed" "$kindval" evaluate --claims "$out/claims.json" --runs "$out/runs" --out "$out/results.json"

rc=0
compared=$(bash "$here/kind_step_compare.sh" "$out/results.json" "$out/runs/hop.json" "$claim" 2>>"$log") || rc=$?
printf '%s\n' "$compared" | tee -a "$log"
last="${compared##*$'\n'}"
case "$rc:$last" in
  "0:verdict: agree") final="agree" ;;
  "1:verdict: disagree"*|"3:verdict: could not run"*) final="${last#verdict: }" ;;
  *) stop "kind_step_compare.sh gave no verdict" ;;
esac
