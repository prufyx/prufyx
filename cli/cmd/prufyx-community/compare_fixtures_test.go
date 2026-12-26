// SPDX-License-Identifier: AGPL-3.0-only

package main

// The fake helm records its arguments, its environment and the chart it was
// given, and prints a prepared render.
const fakeHelm = `#!/usr/bin/env bash
dir="$(cd "$(dirname "$0")/.." && pwd)"
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
printf '%s\n' "$@" '--end--' >>"$dir/helm.argv"
env >"$dir/helm.env"
ls -A >"$dir/helm.cwd"
[ -s "$KUBECONFIG" ] && echo "kubeconfig is not empty" >>"$dir/helm.bad"
if [ -d "$3" ]; then cat "$3/values.yaml" "$3/templates/"* >>"$dir/helm.chart"; fi
tag=2.1.0
version=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) version="$2" ;;
    -f) cat "$2" >>"$dir/helm.values"; grep -q '"tag":"2.2.0"' "$2" && tag=2.2.0 ;;
  esac
  shift
done
mode="$(cat "$dir/helm.mode" 2>/dev/null)"
case "$mode" in
  fail) echo 'error: SUPERSECRET from a template' >&2; exit 1 ;;
  big) head -c 9000000 /dev/zero | tr '\0' '#'; exit 0 ;;
  many) for i in $(seq 1 300); do printf -- '---\nkind: ConfigMap\nmetadata: {name: c%s}\n' "$i"; done; exit 0 ;;
  same) tag=2.1.0 ;;
esac
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  p: SUPERSECRET\n  image: web:%s\n  v: "%s"\n' "$tag" "$version"
# The data of a Secret is never compared: a ConfigMap changes with it.
printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  image: web:%s\n  v: "%s"\n' "$tag" "$version"
`

var (
	fluxEdit  = map[string][2]string{"apps/podinfo/release.yaml": {`"6.5.0"`, `"6.6.0"`}}
	argoEdit  = map[string][2]string{"apps/grafana.yaml": {"targetRevision: 7.3.0", "targetRevision: 7.4.0"}}
	imageEdit = map[string][2]string{"charts/web/values.yaml": {`tag: "2.1.0"`, `tag: "2.2.0"`}}
)

const rawManifest = "examples/all/manifests/thanos-query-deployment.yaml"

var rawEdit = map[string][2]string{rawManifest: {"thanos/thanos:v0.22.0", "thanos/thanos:v0.30.2"}}
