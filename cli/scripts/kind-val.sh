#!/usr/bin/env bash
# KIND-VAL: check Prufyx's Kubernetes knowledge against real API servers.
#
# For every release line of an image list, creates one kind cluster (one at a
# time), records the APIs it serves, applies the behavioural corpus with a
# server dry run and scans it with prufyx for the hop from the previous line,
# runs the custom-resource pairs (and the releases only version claims name)
# on the line chosen for them, deletes the
# cluster, and finally evaluates every claim. With --v2 the claims are written
# as prufyx.io/kind-val-claims/v2: the reviewed controls (known-true and
# known-false claims) of every kind join the run and decide whether its
# answers are usable; without it the claims and results are v1. See
# docs/kind-val.md.
#
# usage: kind-val.sh --images FILE --out DIR --prufyx BIN [--prufyx-commit SHA]
#                    [--kindval BIN] [--crd-claims FILE] [--crd-line LINE]
#                    [--kind-config FILE] [--min-free-mb N] [--post-check CMD] [--name-prefix P] [--create-lock FILE] [--keep] [--v2]
#
# The image list has one line per release line: "<line> <image@sha256:...>";
# an image without a digest is refused, and the digest the node container
# actually runs is recorded next to it.
# Needs kind, kubectl and docker on PATH. Without --kindval the tool is a
# kindval executable next to this script, else it is compiled from the cli
# directory (./internal/tools/kindval) into a private temporary directory that
# is removed when the run ends. Clusters are
# named <prefix>-<line> (prefix prufyx-kind unless --name-prefix) and always
# deleted (also on error), unless --keep. Runs that use different prefixes and
# different --out directories can share one Docker host at the same time: a run
# refuses an --out another run holds (the lock directory $out/.kind-val.lock),
# and where flock exists the memory check and the cluster creation of all runs
# take turns on --create-lock FILE (default ${TMPDIR:-/tmp}/kind-val-create.lock;
# runs in separate containers must share one file), so --min-free-mb applies to
# every create.
set -euo pipefail

images=""; out=""; prufyx=""; prufyx_commit=""; kindval=""; crd_claims=""; crd_line=""; kind_config=""
min_free_mb=2000; post_check=""; keep=0; v2=0; name_prefix=prufyx-kind; create_lock="${TMPDIR:-/tmp}/kind-val-create.lock"
while [ $# -gt 0 ]; do
  case "$1" in
    --images) images="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --prufyx) prufyx="$2"; shift 2 ;;
    --prufyx-commit) prufyx_commit="$2"; shift 2 ;;
    --kind-config) kind_config="$2"; shift 2 ;;
    --kindval) kindval="$2"; shift 2 ;;
    --crd-claims) crd_claims="$2"; shift 2 ;;
    --crd-line) crd_line="$2"; shift 2 ;;
    --min-free-mb) min_free_mb="$2"; shift 2 ;;
    --post-check) post_check="$2"; shift 2 ;;
    --name-prefix) name_prefix="$2"; shift 2 ;;
    --create-lock) create_lock="$2"; shift 2 ;;
    --keep) keep=1; shift ;;
    --v2) v2=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$images" ] && [ -n "$out" ] && [ -n "$prufyx" ] || { echo "--images, --out and --prufyx are required" >&2; exit 2; }
# the prefix becomes part of a DNS-1123 cluster name and a container name
case "$name_prefix" in ''|*[!a-z0-9-]*|-*|*-) echo "--name-prefix must be lowercase letters, digits and dashes, not starting or ending with a dash: $name_prefix" >&2; exit 2 ;; esac
for tool in kind kubectl docker; do
  command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required on PATH" >&2; exit 2; }
done
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
# The tool: --kindval, else a kindval executable next to this script (a host
# without Go), else the tool compiled from the cli directory into a private
# temporary directory (the go run command would turn every non-zero exit of the
# tool into 1 and lose exit 3).
kindval_compile=0
if [ -z "$kindval" ]; then
  if [ -x "$script_dir/kindval" ] && [ ! -L "$script_dir/kindval" ]; then
    kindval="$script_dir/kindval"
  else
    kindval_compile=1
  fi
fi
# The default cluster configuration serves every beta API (api/beta=true):
# beta APIs introduced since Kubernetes 1.24 are off by default, and a claim
# about a version a line serves is only checkable when the line serves it.
[ -n "$kind_config" ] || kind_config="$script_dir/kind-val-cluster.yaml"

mkdir -p "$out"
# prufyx never follows symbolic links in input paths: use the physical path.
out=$(CDPATH= cd -- "$out" && pwd -P)
log="$out/run.log"
say() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$log" >&2; }

current=""; out_locked=0; tool_dir=""
cleanup() {
  if [ -n "$current" ] && [ "$keep" -eq 0 ]; then
    say "deleting cluster $current"
    kind delete cluster --name "$current" >>"$log" 2>&1 || true
    current=""
  fi
}
# the out lock lives until the run ends; cleanup also runs after every line
on_exit() {
  cleanup
  [ -n "$tool_dir" ] && rm -rf -- "$tool_dir"
  [ "$out_locked" -eq 1 ] && rmdir "$out/.kind-val.lock" 2>/dev/null || true
}
trap on_exit EXIT
# one run per --out: its claims, log, snapshots and kubeconfigs all live there
if mkdir "$out/.kind-val.lock" 2>/dev/null; then out_locked=1; else echo "another run uses $out (remove $out/.kind-val.lock if none does)" >&2; exit 2; fi
# The run and corpus directories are new: a run file of an earlier run or of
# another tool left there would be read as evidence by the evaluation.
for dir in runs corpus; do
  if [ -e "$out/$dir" ] && { [ ! -d "$out/$dir" ] || [ -n "$(ls -A "$out/$dir")" ]; }; then
    echo "$out/$dir is not empty: a run needs a fresh --out (or empty $dir directory)" >&2
    exit 2
  fi
done
mkdir -p "$out/runs" "$out/corpus"
if [ "$kindval_compile" -eq 1 ]; then
  # An earlier tool file or a link in --out is not used and not followed.
  if [ -e "$out/.kindval" ] || [ -L "$out/.kindval" ]; then
    echo "$out/.kindval exists: remove it, the tool is not built there" >&2
    exit 2
  fi
  tool_dir=$(mktemp -d "${TMPDIR:-/tmp}/kind-val-tool.XXXXXX") || { echo "cannot create a temporary directory for the tool" >&2; exit 2; }
  chmod 700 "$tool_dir" || { echo "cannot protect $tool_dir" >&2; exit 2; }
  ( cd "$script_dir/.." && go build -o "$tool_dir/kindval" ./internal/tools/kindval ) || { echo "cannot compile the tool" >&2; exit 2; }
  kindval="$tool_dir/kindval"
fi

wait_for_memory() {
  local avail
  while :; do
    avail=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)
    [ "$avail" -ge "$min_free_mb" ] && return 0
    say "waiting: ${avail} MB available, need ${min_free_mb} MB"
    sleep 30
  done
}

lines=""
while read -r line image; do
  [ -n "$line" ] && [ "${line#\#}" = "$line" ] || continue
  [ $((${#name_prefix} + 1 + ${#line})) -le 50 ] || { echo "cluster name $name_prefix-$line is longer than the 50 characters kind allows" >&2; exit 2; }
  case "$image" in
    *@sha256:????????????????????????????????????????????????????????????????) ;;
    *) echo "image of line $line must be pinned by @sha256:<64 hex>: $image" >&2; exit 2 ;;
  esac
  lines="${lines:+$lines,}$line"
done <"$images"
[ -n "$lines" ] || { echo "no lines in $images" >&2; exit 2; }
last_line=${lines##*,}
[ -n "$crd_line" ] || crd_line="$last_line"
say "lines: $lines (custom resources on $crd_line)"

claims="$out/claims.json"
if [ "$v2" -eq 1 ]; then
  # shellcheck disable=SC2086
  "$kindval" claims --lines "$lines" ${crd_claims:+--crd "$crd_claims"} --schema v2 --out "$claims"
else
  # shellcheck disable=SC2086
  "$kindval" claims --lines "$lines" ${crd_claims:+--crd "$crd_claims"} --out "$claims"
fi
say "claims written to $claims"

# the memory check and the create of every run on this host take turns (macOS has no flock: unchanged there)
have_flock=0
if command -v flock >/dev/null 2>&1; then
  exec 9>"$create_lock" || { echo "cannot open --create-lock $create_lock" >&2; exit 2; }
  have_flock=1
fi

prev_line=""; prev_version=""
while read -r line image; do
  [ -n "$line" ] && [ "${line#\#}" = "$line" ] || continue
  version=${image#*:v}; version=${version%%@*}
  name="$name_prefix-$line"
  kubeconfig="$out/kubeconfig-$line"
  [ "$have_flock" -eq 1 ] && flock 9
  wait_for_memory
  say "creating $name from $image"
  current="$name"
  kind create cluster --name "$name" --image "$image" --config "$kind_config" --kubeconfig "$kubeconfig" --wait 180s >>"$log" 2>&1
  [ "$have_flock" -eq 1 ] && flock -u 9
  # The digests of the image the node container really runs, next to the
  # configured one: kindval refuses a verdict when they differ.
  node_image_id=$(docker inspect --format '{{.Image}}' "$name-control-plane")
  observed=$(docker image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' "$node_image_id")
  [ -n "$observed" ] || { echo "cannot observe the digest of the node image of $name" >&2; exit 1; }
  say "observed node image $observed"
  say "snapshot $line"
  # shellcheck disable=SC2086
  "$kindval" snapshot --kubeconfig "$kubeconfig" --line "$line" --image "$image" --observed-digests "$observed" --out "$out/runs/snapshot-$line.json"
  say "verdicts $line"
  if [ -n "$prev_line" ]; then
    # shellcheck disable=SC2086
    "$kindval" verdicts --kubeconfig "$kubeconfig" --line "$line" --dir "$out/corpus" --out "$out/runs/verdicts-$line.json" \
      --claims "$claims" --prufyx "$prufyx" --from-version "$prev_version" --to-version "$version"
  else
    # shellcheck disable=SC2086
    "$kindval" verdicts --kubeconfig "$kubeconfig" --line "$line" --dir "$out/corpus" --out "$out/runs/verdicts-$line.json" --claims "$claims"
  fi
  if [ -n "$crd_claims" ] && [ "$line" = "$crd_line" ]; then
    say "custom resources on $line"
    # shellcheck disable=SC2086
    "$kindval" crd--kubeconfig "$kubeconfig" --line "$line" --image "$image" --observed-digests "$observed" --claims "$claims" --out "$out/runs/crd-$line.json" 2>>"$log"
  fi
  cleanup
  rm -f "$kubeconfig"
  if [ -n "$post_check" ]; then
    say "post-check: $post_check"
    bash -c "$post_check" >>"$log" 2>&1 || { say "post-check failed after $line"; exit 1; }
  fi
  prev_line="$line"; prev_version="$version"
done <"$images"

say "evaluating"
# A run with custom-resource claims must say which manifest bytes it used: the
# results list every fetched file (tag, commit, path, sha256) in manifests.
# The tool decides: with --require-manifests it writes the results and exits 3
# when none is listed (no other failure exits 3), so a reader can tell that
# from a failed evaluation (exit 1). Exit 3 means only "results written, the
# list of the claims' own manifests is empty": it is also the exit when every own
# file was fetched and differs from its pin, or every pair was voided by the
# binding. Decide from results.json, not from the exit code alone.
# shellcheck disable=SC2086
"$kindval" evaluate --claims "$claims" --runs "$out/runs" --out "$out/results.json" --summary "$out/summary.md" \
  --prufyx "$prufyx" ${prufyx_commit:+--prufyx-commit "$prufyx_commit"} --log "$log" ${crd_claims:+--require-manifests}
say "results: $out/results.json"
