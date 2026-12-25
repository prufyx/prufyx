#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# HELM=PATH KUSTOMIZE=PATH CHARTS=DIR bash run.sh PROGRAM OUTDIR
# Runs every answer shown on the compare page and the home page once, keeps command, exit code and full output per case
# in OUTDIR/<id>/, and holds the output against expect/<id>.*. See README.md. Needs network for the public charts.
set -u
export LC_ALL=C
USAGE="usage: HELM=PATH KUSTOMIZE=PATH CHARTS=DIR bash run.sh PROGRAM OUTDIR   (OUTDIR new or empty)"
[ $# -eq 2 ] || { echo "$USAGE" >&2; exit 2; }
[ -n "${HELM:-}" ] && [ -n "${KUSTOMIZE:-}" ] && [ -n "${CHARTS:-}" ] || { echo "$USAGE" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)" || exit 2
# EXPECT_DIR, CASE_TIMEOUT and HELM_TIMEOUT (seconds) exist for selftest.sh; the defaults are the real ones.
EXPECT="${EXPECT_DIR:-$HERE/expect}"
CASE_TIMEOUT="${CASE_TIMEOUT:-900}"
HELM_TIMEOUT="${HELM_TIMEOUT:-600}"
case "$CASE_TIMEOUT$HELM_TIMEOUT" in *[!0-9]*) echo "CASE_TIMEOUT and HELM_TIMEOUT must be whole seconds" >&2; exit 2 ;; esac
PROG="$(readlink -f "$1")"
for tool in "$PROG" "$HELM" "$KUSTOMIZE"; do
  [ -f "$tool" ] && [ -x "$tool" ] || { echo "not an executable file: $tool" >&2; exit 2; }
done
[ -d "$CHARTS" ] || { echo "CHARTS is not a folder: $CHARTS" >&2; exit 2; }
"$PROG" compare --help >/dev/null 2>&1 || { echo "this program has no 'compare' command (it is not on main yet): $PROG" >&2; exit 2; }
if [ -e "$2" ]; then
  [ -d "$2" ] && [ -z "$(ls -A "$2")" ] || { echo "OUTDIR $2 exists and is not empty; give a new one" >&2; exit 2; }
fi
mkdir -p "$2" || exit 2
OUT="$(cd "$2" && pwd)"
KPS_OLD=96.2.2
KPS_NEW=96.9.1
PODINFO_OLD=6.7.0
PODINFO_NEW=6.7.1
export HELM_CACHE_HOME="$OUT/helm/cache" HELM_CONFIG_HOME="$OUT/helm/config" HELM_DATA_HOME="$OUT/helm/data"
export PATH="$(dirname "$HELM"):$(dirname "$KUSTOMIZE"):$PATH"
RENDERED="--from kubernetes=1.34.0 --to kubernetes=1.34.0 --distribution official_upstream --rendered-for 1.34 --renders-include-crds --cluster-matches-old"
RED=0
N=0
JUDGED=0
WANT_CASES=12

{ echo "program: $PROG"; sha256sum "$PROG" 2>&1; "$PROG" version 2>&1 | head -n 3; echo "helm: $HELM"; "$HELM" version --short 2>&1; echo "kustomize: $KUSTOMIZE"; "$KUSTOMIZE" version 2>&1 | head -n 1; } > "$OUT/tools.txt" 2>&1

red() { # id, reason: a case that could not be run is RED
  echo "$1 RED $2"; RED=$((RED + 1)); JUDGED=$((JUDGED + 1))
}

sure() { # id, command...: a setup step (cp, mkdir, chmod); when it fails the case is RED and the step returns 1
  local id="$1"; shift
  "$@" || { red "$id" "could not run: $* failed"; return 1; }
}

prep() { # id: fresh case folder
  mkdir -p "$OUT/$1" || exit 2
  N=$((N + 1))
}

judge() { # id
  local line rc
  line="$(bash "$HERE/judge.sh" "$1" "$OUT/$1" "$EXPECT" 2>&1)"; rc=$?
  JUDGED=$((JUDGED + 1))
  # only the exact line "<id> GREEN" with exit 0 is green; anything else is red
  if [ "$rc" -ne 0 ] || [ "$line" != "$1 GREEN" ]; then
    RED=$((RED + 1))
    [ "$rc" -eq 0 ] && line="$1 RED the judge gave an answer that is not '$1 GREEN' (exit 0): $line"
  fi
  echo "$line"
}

run() { # id, command...: run in the case folder, keep everything, judge
  local id="$1"; shift
  local d="$OUT/$id"
  { printf '%q ' "$@"; echo; } > "$d/cmd.txt"
  ( cd "$d" && timeout "$CASE_TIMEOUT" "$@" > out.txt 2> err.txt; echo $? > exit.txt )
  judge "$id"
}

helm_to() { # id, outfile, helm args...
  local id="$1" f="$2"; shift 2
  ( cd "$OUT/$id" && timeout "$HELM_TIMEOUT" "$HELM" "$@" > "$f" 2>> helm.err ) || { red "$id" "could not run: helm $* failed, see $id/helm.err"; return 1; }
  [ -s "$OUT/$id/$f" ] || { red "$id" "could not run: helm $* gave an empty $f"; return 1; }
}
pull_to() { # id, chart, version, repo-url: helm pull, then the archive must be there and not empty
  local id="$1" chart="$2" ver="$3" repo="$4"
  ( cd "$OUT/$id" && timeout "$HELM_TIMEOUT" "$HELM" pull "$chart" --repo "$repo" --version "$ver" >> helm.out 2>> helm.err ) || { red "$id" "could not run: helm pull $chart $ver failed, see $id/helm.err"; return 1; }
  [ -s "$OUT/$id/$chart-$ver.tgz" ] || { red "$id" "could not run: helm pull $chart $ver left no $chart-$ver.tgz"; return 1; }
}

# ---- c1: example 1, your own manifests (two files)
prep c1
sure c1 cp "$HERE/inputs/example1/old.yaml" "$HERE/inputs/example1/new.yaml" "$OUT/c1/" && sure c1 chmod go-w "$OUT"/c1/*.yaml &&
run c1 "$PROG" compare --old old.yaml --new new.yaml --plain-files --from kubernetes=1.34.0 --to kubernetes=1.34.0 --distribution official_upstream --cluster-matches-old

# ---- c1b: example 1, after "What to do": storage kept, api_version v2
prep c1b
sure c1b cp "$HERE/inputs/example1/old.yaml" "$OUT/c1b/old.yaml" && sure c1b cp "$HERE/inputs/example1/new-fixed.yaml" "$OUT/c1b/new.yaml" && sure c1b chmod go-w "$OUT"/c1b/*.yaml &&
run c1b "$PROG" compare --old old.yaml --new new.yaml --plain-files --from kubernetes=1.34.0 --to kubernetes=1.34.0 --distribution official_upstream --cluster-matches-old

# ---- c2: example 2, kube-prometheus-stack from the community, default values
prep c2
if sure c2 cp "$HERE/inputs/example2/values.yaml" "$OUT/c2/values.yaml" &&
   pull_to c2 kube-prometheus-stack "$KPS_OLD" https://prometheus-community.github.io/helm-charts &&
   pull_to c2 kube-prometheus-stack "$KPS_NEW" https://prometheus-community.github.io/helm-charts &&
   helm_to c2 old.yaml template monitoring "kube-prometheus-stack-$KPS_OLD.tgz" -n monitoring -f values.yaml --is-upgrade --include-crds --kube-version 1.34.0 &&
   helm_to c2 old-again.yaml template monitoring "kube-prometheus-stack-$KPS_OLD.tgz" -n monitoring -f values.yaml --is-upgrade --include-crds --kube-version 1.34.0 &&
   helm_to c2 new.yaml template monitoring "kube-prometheus-stack-$KPS_NEW.tgz" -n monitoring -f values.yaml --is-upgrade --include-crds --kube-version 1.34.0; then
  sure c2 chmod go-w "$OUT"/c2/*.yaml &&
  run c2 "$PROG" compare --old old.yaml --old-again old-again.yaml --new new.yaml $RENDERED
fi

# ---- c3*: example 3, charts of your own: CHARTS holds the charts prometheus, thanos, argocd and vault
own() { # id chart old-set new-set
  local id="$1" chart="$2" old="$3" new="$4"
  prep "$id"
  if [ ! -d "$CHARTS/$chart" ]; then red "$id" "could not run: no chart folder $CHARTS/$chart"; return; fi
  helm_to "$id" old.yaml template "$chart" "$CHARTS/$chart" -n demo --set "$old" --is-upgrade --include-crds --kube-version 1.34.0 &&
  helm_to "$id" old-again.yaml template "$chart" "$CHARTS/$chart" -n demo --set "$old" --is-upgrade --include-crds --kube-version 1.34.0 &&
  helm_to "$id" new.yaml template "$chart" "$CHARTS/$chart" -n demo --set "$new" --is-upgrade --include-crds --kube-version 1.34.0 || return
  sure "$id" chmod go-w "$OUT/$id"/*.yaml || return
  run "$id" "$PROG" compare --old old.yaml --old-again old-again.yaml --new new.yaml $RENDERED
}
own c3a thanos tag=v0.41.0 tag=v0.42.4
own c3b vault tag=1.21.4 tag=2.0.4
own c3c1 prometheus tag=v2.55.1 tag=v3.14.0
own c3c2 argocd tag=v3.4.19 tag=v3.5.13

# ---- c4a: example 4, podinfo 6.7.0 to 6.7.1, --skip-tests on all three renders
prep c4a
if sure c4a cp "$HERE/inputs/example2/values.yaml" "$OUT/c4a/values.yaml" &&
   pull_to c4a podinfo "$PODINFO_OLD" https://stefanprodan.github.io/podinfo &&
   pull_to c4a podinfo "$PODINFO_NEW" https://stefanprodan.github.io/podinfo &&
   helm_to c4a old.yaml template podinfo "podinfo-$PODINFO_OLD.tgz" -n default -f values.yaml --is-upgrade --include-crds --skip-tests --kube-version 1.34.0 &&
   helm_to c4a old-again.yaml template podinfo "podinfo-$PODINFO_OLD.tgz" -n default -f values.yaml --is-upgrade --include-crds --skip-tests --kube-version 1.34.0 &&
   helm_to c4a new.yaml template podinfo "podinfo-$PODINFO_NEW.tgz" -n default -f values.yaml --is-upgrade --include-crds --skip-tests --kube-version 1.34.0; then
  sure c4a chmod go-w "$OUT"/c4a/*.yaml &&
  run c4a "$PROG" compare --old old.yaml --old-again old-again.yaml --new new.yaml $RENDERED
fi

# ---- c4b: example 4, a small kustomize folder (no --renders-include-crds: the build holds no definition)
prep c4b
if ! sure c4b cp -r "$HERE/inputs/example4/old" "$HERE/inputs/example4/new" "$OUT/c4b/"; then
  :
elif [ ! -x "$KUSTOMIZE" ]; then
  red c4b "could not run: kustomize is not executable: $KUSTOMIZE"
elif ( cd "$OUT/c4b" && "$KUSTOMIZE" build old/prod > old.yaml 2> kustomize.err && "$KUSTOMIZE" build old/prod > old-again.yaml 2>> kustomize.err && "$KUSTOMIZE" build new/prod > new.yaml 2>> kustomize.err && [ -s old.yaml ] && [ -s old-again.yaml ] && [ -s new.yaml ] ); then
  sure c4b chmod go-w "$OUT"/c4b/*.yaml &&
  run c4b "$PROG" compare --old old.yaml --old-again old-again.yaml --new new.yaml --from kubernetes=1.34.0 --to kubernetes=1.34.0 --distribution official_upstream --rendered-for 1.34 --cluster-matches-old
else
  red c4b "could not run: kustomize build failed, see c4b/kustomize.err"
fi

# ---- h1: home page, Flux HelmRelease kube-prometheus-stack 96.2.2 to 96.9.1 (the folders form; the page shows no command)
prep h1
sure h1 cp -r "$HERE/inputs/h1/before" "$HERE/inputs/h1/after" "$OUT/h1/" && sure h1 chmod -R go-w "$OUT/h1/before" "$OUT/h1/after" &&
run h1 "$PROG" compare --before before --after after --to kubernetes=1.34.0

# ---- h2: home page, StatefulSet Prometheus, only the image changes (the folders form; the page shows no command)
prep h2
sure h2 mkdir -p "$OUT/h2/before" "$OUT/h2/after" &&
sure h2 cp "$HERE/inputs/example1/old.yaml" "$OUT/h2/before/prometheus.yaml" && sure h2 cp "$HERE/inputs/example1/new-image-only.yaml" "$OUT/h2/after/prometheus.yaml" && sure h2 chmod -R go-w "$OUT/h2/before" "$OUT/h2/after" &&
run h2 "$PROG" compare --before before --after after --from kubernetes=1.34.0 --to kubernetes=1.34.0 --distribution official_upstream --cluster-matches-old

# ---- h2b: the same change as two files, the form of the try-it box on the home page
prep h2b
sure h2b cp "$HERE/inputs/example1/old.yaml" "$OUT/h2b/old.yaml" && sure h2b cp "$HERE/inputs/example1/new-image-only.yaml" "$OUT/h2b/new.yaml" && sure h2b chmod go-w "$OUT"/h2b/*.yaml &&
run h2b "$PROG" compare --old old.yaml --new new.yaml --plain-files --from kubernetes=1.34.0 --to kubernetes=1.34.0 --distribution official_upstream --cluster-matches-old

echo "red cases: $RED of $N"
if [ "$N" -ne "$WANT_CASES" ] || [ "$JUDGED" -ne "$WANT_CASES" ]; then
  echo "cases started: $N, cases judged: $JUDGED, wanted: $WANT_CASES; a case did not run, so this is RED" >&2
  exit 1
fi
[ "$RED" -eq 0 ]
