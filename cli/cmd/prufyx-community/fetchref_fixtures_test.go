// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Every repository, chart and value here is made up. A chart archive is built
// by the test and handed to prufyx with a lock file, so no test uses a network.

// recordingHelm writes one line per render: the release, the digest of the
// chart file it was given and the values it was given. The render differs when
// either differs and holds a Secret that must never be printed.
const recordingHelm = `#!/usr/bin/env bash
dir="$(cd "$(dirname "$0")/.." && pwd)"
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
printf '%s\n' "$@" '--end--' >>"$dir/helm.argv"
env >"$dir/helm.env"
release="$2"
chart="$3"
if [ -f "$chart" ]; then sum="$(sha256sum "$chart" | cut -c1-64)"; else sum=nofile; fi
values=
while [ "$#" -gt 0 ]; do
  if [ "$1" = -f ]; then values="$values$(tr '\n' ' ' <"$2")"; fi
  if [ "$1" = --version ] && [ "$sum" = nofile ]; then sum="remote-$2"; fi
  shift
done
printf '%s %s %s\n' "$release" "$sum" "$values" >>"$dir/helm.renders"
digest="$(printf '%s' "$values" | sha256sum | cut -c1-12)"
printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: %s, namespace: apps}\ndata: {chart: "%s", values: "%s"}\n---\napiVersion: v1\nkind: Secret\nmetadata: {name: %s-s, namespace: apps}\nstringData: {p: SUPERSECRET}\n' "$release" "$sum" "$digest" "$release"
`

const (
	indexRepo = "https://charts.example.com/cache"
	ociRepo   = "oci://registry.example.com/charts/cache"
)

func refFolders(t *testing.T, before, after map[string]string) change {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses shell scripts as helm")
	}
	dir := t.TempDir()
	c := change{dir: dir, before: filepath.Join(dir, "before"), after: filepath.Join(dir, "after")}
	for name, text := range before {
		writeFile(t, filepath.Join(c.before, name), text, 0o600)
	}
	for name, text := range after {
		writeFile(t, filepath.Join(c.after, name), text, 0o600)
	}
	writeFile(t, filepath.Join(dir, "path", "helm"), recordingHelm, 0o700)
	return c
}

type entry struct {
	name, body, link string
	kind             byte
}

func packEntries(t *testing.T, entries []entry) []byte {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	archive := tar.NewWriter(zipped)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		header := &tar.Header{Name: e.name, Typeflag: kind, Linkname: e.link, Mode: 0o600, Size: int64(len(e.body))}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func chartEntries(name, version string) []entry {
	return []entry{
		{name: name + "/Chart.yaml", body: "apiVersion: v2\nname: " + name + "\nversion: " + version + "\n"},
		{name: name + "/values.yaml", body: "marker: default\n"},
		{name: name + "/templates/config.yaml", body: "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: made-up}\n"},
	}
}

func madeChart(t *testing.T, name, version string) []byte {
	t.Helper()
	return packEntries(t, chartEntries(name, version))
}

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// locked is one record of charts.lock.json. The field names are the design's
// list of fields; the exact spelling is an assumption of these tests.
type locked struct {
	Side      string `json:"side"`
	Release   string `json:"release"`
	Kind      string `json:"kind"`
	URLAsked  string `json:"urlAsked"`
	URLServed string `json:"urlServed"`
	Chart     string `json:"chart"`
	Version   string `json:"version"`
	Archive   string `json:"archiveSHA256"`
	Index     string `json:"indexSHA256,omitempty"`
	Stated    string `json:"indexDigest,omitempty"`
	Manifest  string `json:"manifestDigest,omitempty"`
	Layer     string `json:"layerDigest,omitempty"`
	Bytes     int    `json:"bytes"`
	FetchedAt string `json:"fetchedAt"`
	Tool      string `json:"tool"`
	raw       []byte
}

func record(t *testing.T, side, release, repo, chart, version string) locked {
	t.Helper()
	raw := madeChart(t, chart, version)
	sum := digestOf(raw)
	out := locked{Side: side, Release: release, Kind: "index", URLAsked: repo, URLServed: repo + "/" + chart + "-" + version + ".tgz",
		Chart: chart, Version: version, Archive: sum, Index: strings.Repeat("a", 64), Stated: sum, Bytes: len(raw),
		FetchedAt: "2026-01-02T03:04:05Z", Tool: "test", raw: raw}
	if strings.HasPrefix(repo, "oci://") {
		out.Kind, out.URLServed, out.Index, out.Stated = "oci", repo, "", ""
		out.Manifest, out.Layer = "sha256:"+strings.Repeat("b", 64), "sha256:"+sum
	}
	return out
}

func (c change) chartsDir() string { return filepath.Join(c.dir, "charts") }

// hand writes what "compare fetch" would have written.
func (c change) hand(t *testing.T, records ...locked) {
	t.Helper()
	for _, r := range records {
		writeFile(t, filepath.Join(c.chartsDir(), digestOf(r.raw)+".tgz"), string(r.raw), 0o600)
	}
	raw, err := json.Marshal(map[string]any{"schema": "prufyx.io/charts-lock/v1alpha1", "charts": records})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(c.chartsDir(), "charts.lock.json"), string(raw), 0o600)
}

func offline(c change) []string { return append(declared(), "--charts", c.chartsDir()) }

// today logs what the form without --charts says of the same two folders, so a
// failing test shows the gap the fixtures were made for.
func (c change) today(t *testing.T) {
	t.Helper()
	report, _, code := c.check(t, declared()...)
	first, _, _ := strings.Cut(report, "\n")
	t.Logf("without --charts: exit %d: %s", code, first)
	for _, name := range []string{"helm.argv", "helm.env", "helm.renders", "kustomize.argv", "kustomize.read", "kustomize.files"} {
		_ = os.Remove(filepath.Join(c.dir, name))
	}
}

// rendered says that helm rendered release from exactly that chart with values
// holding want and none of not.
func (c change) rendered(t *testing.T, release string, r locked, want string, not ...string) {
	t.Helper()
	for _, line := range strings.Split(c.read("helm.renders"), "\n") {
		if !strings.HasPrefix(line, release+" "+r.Archive+" ") || !strings.Contains(line, want) {
			continue
		}
		for _, word := range not {
			if strings.Contains(line, word) {
				t.Errorf("%s: the %s side was rendered with %q: %s", release, r.Side, word, line)
			}
		}
		return
	}
	t.Errorf("%s: no render of the %s chart %s %s with %q:\n%s", release, r.Side, r.Chart, r.Version, want, c.read("helm.renders"))
}

// localOnly says that helm was given local archives and nothing to fetch with.
func (c change) localOnly(t *testing.T) {
	t.Helper()
	argv := c.read("helm.argv")
	for _, never := range []string{"--repo", "oci://", "https://", "--post-renderer", "--enable-dns", "dependency\n", "--dependency-update"} {
		if strings.Contains(argv, never) {
			t.Errorf("helm was given %q", never)
		}
	}
}

func flux(version, values string) string {
	return "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata: {name: cache, namespace: apps}\nspec: {url: " + indexRepo + "}\n---\n" +
		helmRelease("cache", "apps", "cache", version, values)
}

func helmRelease(name, namespace, chart, version, values string) string {
	return "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: " + name + ", namespace: " + namespace + "}\nspec:\n  chart:\n    spec:\n      chart: " + chart +
		"\n      version: \"" + version + "\"\n      sourceRef: {kind: HelmRepository, name: cache, namespace: apps}\n  values:\n" + values
}

func ociRelease(tag, values string) string {
	return "apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata: {name: cache, namespace: apps}\nspec:\n  url: " + ociRepo + "\n  ref:\n    tag: " + tag +
		"\n---\napiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: cache, namespace: apps}\nspec:\n  chartRef: {kind: OCIRepository, name: cache}\n  values:\n" + values
}

func application(name, chart, version, values string) string {
	return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: " + name + ", namespace: argocd}\nspec:\n  destination: {namespace: apps}\n  source:\n    repoURL: " + indexRepo +
		"\n    chart: " + chart + "\n    targetRevision: " + version + "\n    helm:\n      valuesObject:\n" + strings.ReplaceAll(values, "    ", "        ")
}

func parent(version string) string {
	return "apiVersion: v2\nname: platform\nversion: 0.1.0\ndependencies:\n  - name: cache\n    version: " + version + "\n    repository: " + indexRepo + "\n"
}

func marker(word string) string { return "    marker: " + word + "\n" }
