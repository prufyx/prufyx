// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// A tag of an image the user declared is a tag of the user's own build or
// mirror: it may name anything, and a version given by --from or --to stands.

func TestCompareDeclaredTagNeverRefusesAGivenVersion(t *testing.T) {
	switchCompare(t)
	flag := thanosRemovedFlag
	old, next := receive("receive", own("1.4.0"), flag), receive("receive", own("1.5.0"), flag)
	versions := []string{"--from", "thanos=0.41.0", "--to", "thanos=0.42.4"}

	code, stdout, stderr := compareRun(t, stepArgs(t, old, next, append(versions, tie...)...)...)
	if code != ExitUnknown || strings.Contains(stderr, "contradicts") {
		t.Fatalf("thanos: %d %q\n%s", code, stderr, stdout)
	}
	wantText(t, "thanos", stdout, "the tag of the old image, which you declared, is not thanos 0.41.0",
		"check this change by hand against the thanos release notes from 0.41.0 to 0.42.4")
	wantNoText(t, "thanos", stdout, "leave the flag out", "give --from thanos")

	prometheus := func(tag string) string {
		return `apiVersion: apps/v1
kind: Deployment
metadata: {name: prometheus, namespace: mon}
spec:
  template:
    spec:
      containers:
      - name: prometheus
        image: registry.example.com/own/prom-build:v` + tag + `
        args: ["--config.file=/etc/prometheus/prometheus.yml"]
        volumeMounts: [{name: cfg, mountPath: /etc/prometheus}]
      volumes: [{name: cfg, configMap: {name: prom}}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: prom, namespace: mon}
data:
  prometheus.yml: |
    scrape_configs:
    - job_name: a
      scrape_classic_histograms: true
`
	}
	code, stdout, stderr = compareRun(t, stepArgs(t, prometheus("1.4.0"), prometheus("1.5.0"),
		"--project-image", "prometheus=registry.example.com/own/prom-build", "--from", "prometheus=2.53.0", "--to", "prometheus=3.1.0")...)
	t.Log(stdout)
	if code != ExitUnknown || strings.Contains(stderr, "contradicts") {
		t.Fatalf("prometheus: %d %q\n%s", code, stderr, stdout)
	}
	wantNoText(t, "prometheus", stdout, "leave the flag out", "read from the image tag", "give --from prometheus")

	// Without the flags the tag of a declared image gives the version, and the
	// report says whose image it was read from.
	code, text, _, stdout := ownRun(t, receive("receive", own("0.41.0"), flag), receive("receive", own("0.42.4"), flag), tie...)
	if code != ExitBlocked {
		t.Fatalf("no flags: %d\n%s", code, stdout)
	}
	wantText(t, "no flags", text, "read from the image tag: old 0.41.0, new 0.42.4; both from images you declared with --project-image")

	// The tags of the project's own repositories still refuse another version,
	// and only those tags are named.
	mixed := func(version, declared string) string {
		return receive("receive", upstream(version), flag) + "---\n" + receive("mine", own(declared), flag)
	}
	code, stdout, stderr = compareRun(t, stepArgs(t, mixed("0.41.0", "1.4.0"), mixed("0.42.4", "1.5.0"), append([]string{"--from", "thanos=0.40.0"}, tie...)...)...)
	if code != ExitUsage || stdout != "" {
		t.Fatalf("upstream: %d %q\n%s", code, stderr, stdout)
	}
	wantText(t, "upstream", stderr, "contradicts the image tag in the old render, which names thanos 0.41.0;")
	wantNoText(t, "upstream", stderr, "1.4.0")
}
