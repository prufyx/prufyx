// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"strings"
	"testing"
)

// A chart of one's own, with images from the user's own registry.

const (
	ownRepository  = "registry.example.com/thanos"
	ownDeclaration = "rests on your --project-image declaration, not on a recognised image"
)

// receive is a Thanos Receive StatefulSet of a chart of one's own.
func receive(name, image string, args ...string) string {
	out := `apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: ` + name + `
  namespace: demo
spec:
  serviceName: ` + name + `
  selector: {matchLabels: {app: ` + name + `}}
  template:
    metadata: {labels: {app: ` + name + `}}
    spec:
      containers:
      - name: thanos
        image: ` + image + `
        args:
        - receive
        - --tsdb.path=/data
`
	for _, arg := range args {
		out += "        - " + arg + "\n"
	}
	return out
}

func upstream(version string) string { return "quay.io/thanos/thanos:v" + version }
func own(version string) string      { return ownRepository + ":v" + version }

var tie = []string{"--project-image", "thanos=" + ownRepository}

type ownReport struct {
	Verdict string `json:"verdict"`
	Checks  []struct {
		ID       string   `json:"id"`
		Reasons  []string `json:"reasons"`
		Notes    []string `json:"notes"`
		Findings []struct {
			Blocked bool `json:"blocked"`
			Object  struct {
				Name string `json:"name"`
			} `json:"object"`
			Action   string `json:"action"`
			Declared string `json:"declaredEvidence"`
		} `json:"findings"`
	} `json:"checks"`
}

// ownRun compares two sides and returns the exit code, the application check as
// one text and the marks of its findings by object name.
func ownRun(t *testing.T, old, next string, extra ...string) (int, string, map[string]string, string) {
	t.Helper()
	code, stdout, stderr := compareRun(t, append(stepArgs(t, old, next, extra...), "--format", "json")...)
	var report ownReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("%d %v\n%s\n%s", code, err, stdout, stderr)
	}
	var text []string
	marks := map[string]string{}
	for _, check := range report.Checks {
		if check.ID != "application" {
			continue
		}
		text = append(append(text, check.Reasons...), check.Notes...)
		for _, finding := range check.Findings {
			text = append(text, finding.Action)
			marks[finding.Object.Name] = finding.Declared
		}
	}
	return code, strings.Join(text, "\n"), marks, stdout
}

func wantText(t *testing.T, name, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("%s: no %q in\n%s", name, want, text)
		}
	}
}

func wantNoText(t *testing.T, name, text string, unwanted ...string) {
	t.Helper()
	for _, found := range unwanted {
		if strings.Contains(text, found) {
			t.Errorf("%s: %q in\n%s", name, found, text)
		}
	}
}

// Thanos Receive with a removed option, the image from an own registry: the
// case of the finding.
func TestCompareOwnImageBlocksWithProjectImage(t *testing.T) {
	switchCompare(t)
	old, next := receive("receive", own("0.41.0"), thanosRemovedFlag), receive("receive", own("0.42.4"), thanosRemovedFlag)

	code, text, _, stdout := ownRun(t, old, next)
	if code != ExitUnknown {
		t.Errorf("not declared: %d\n%s", code, stdout)
	}
	wantText(t, "not declared", text, "--project-image thanos=REPOSITORY",
		"the images are not from a thanos repository whose tags compare reads, and no --project-image declares them")
	wantNoText(t, "not declared", stdout, "cannot be told")

	// The versions alone do not help, and the next step says what does.
	versions := []string{"--from", "thanos=0.41.0", "--to", "thanos=0.42.4"}
	code, text, _, stdout = ownRun(t, old, next, versions...)
	if code != ExitUnknown {
		t.Errorf("versions alone: %d\n%s", code, stdout)
	}
	wantText(t, "versions alone", text, "if the images are thanos, declare them with --project-image thanos=REPOSITORY")
	wantNoText(t, "versions alone", stdout, "cannot be told")

	code, text, marks, stdout := ownRun(t, old, next, tie...)
	if code != ExitBlocked || marks["receive"] != ownDeclaration {
		t.Fatalf("declared: %d %v\n%s", code, marks, stdout)
	}
	wantText(t, "declared", text, thanosRemovedFlag,
		"version of thanos read from the image tag: old 0.41.0, new 0.42.4; both from images you declared with --project-image")
	wantText(t, "declared", stdout, `"projectImages": [`, `"thanos=`+ownRepository+`"`)

	code, human, stderr := compareRun(t, stepArgs(t, old, next, tie...)...)
	if code != ExitBlocked {
		t.Fatalf("human: %d\n%s\n%s", code, human, stderr)
	}
	wantText(t, "human", human, "  "+ownDeclaration+"\n",
		"old render: no line given (this finding is read from the new render); new render: document 1 line")
	wantNoText(t, "human", human, "old render: not written")
}

// The declaration never turns into a pass, and a rule that holds says on what
// it rests.
func TestCompareProjectImageNeverPasses(t *testing.T) {
	switchCompare(t)
	code, text, marks, stdout := ownRun(t, receive("receive", own("0.41.0")), receive("receive", own("0.42.4")), tie...)
	if code != ExitUnknown || len(marks) != 0 || !strings.Contains(stdout, `"verdict": "UNKNOWN"`) {
		t.Fatalf("%d\n%s", code, stdout)
	}
	wantText(t, "rule holds", text, "rule holds: ", "(thanos 0.41.0 to 0.42.4), "+ownDeclaration)
}

func TestCompareProjectImageVersions(t *testing.T) {
	switchCompare(t)
	old, next := receive("receive", own("0.41.0"), thanosRemovedFlag), receive("receive", own("0.42.4"), thanosRemovedFlag)
	for name, extra := range map[string][]string{
		"from": {"--from", "thanos=0.40.0"},
		"to":   {"--to", "thanos=0.42.0"},
	} {
		// The tag of a declared image never refuses a flag, and never passes
		// for it either.
		code, stdout, stderr := compareRun(t, stepArgs(t, old, next, append(extra, tie...)...)...)
		if code != ExitUnknown || strings.Contains(stderr, "contradicts") {
			t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
		}
	}
	// A digest names no version: the flags do, and the finding still rests on
	// the declaration.
	digest := "@sha256:" + strings.Repeat("a", 64)
	old, next = receive("receive", own("0.41.0")+digest, thanosRemovedFlag), receive("receive", own("0.42.4")+digest, thanosRemovedFlag)
	code, text, _, stdout := ownRun(t, old, next, tie...)
	if code != ExitUnknown {
		t.Errorf("digest: %d\n%s", code, stdout)
	}
	wantText(t, "digest", text, "the version of thanos is not known from the manifests")
	wantNoText(t, "digest", text, "read from the image tag")
}

// One side only is declared, or several containers and only some declared.
func TestCompareProjectImageMixed(t *testing.T) {
	switchCompare(t)
	flag := thanosRemovedFlag

	code, text, marks, stdout := ownRun(t, receive("receive", upstream("0.41.0"), flag), receive("receive", own("0.42.4"), flag), tie...)
	if code != ExitBlocked || marks["receive"] != ownDeclaration {
		t.Errorf("new side only: %d %v\n%s", code, marks, stdout)
	}
	wantText(t, "new side only", text, "old 0.41.0, new 0.42.4; the new one from an image you declared with --project-image")

	code, text, marks, stdout = ownRun(t, receive("receive", own("0.41.0"), flag), receive("receive", upstream("0.42.4"), flag), tie...)
	if code != ExitBlocked || marks["receive"] != ownDeclaration {
		t.Errorf("old side only: %d %v\n%s", code, marks, stdout)
	}
	wantText(t, "old side only", text, "old 0.41.0, new 0.42.4; the old one from an image you declared with --project-image")

	// Old declared, new from a repository not declared.
	other := "registry.example.com/other/thanos:v0.42.4"
	code, text, _, stdout = ownRun(t, receive("receive", own("0.41.0"), flag), receive("receive", other, flag), tie...)
	if code != ExitUnknown {
		t.Errorf("new not declared: %d\n%s", code, stdout)
	}
	wantText(t, "new not declared", text, "your --project-image declaration says its old image is thanos",
		"the new image is not from a thanos repository whose tags compare reads, and no --project-image declares it")

	// Two workloads, one upstream and one declared: only the second rests on the
	// declaration.
	both := func(version string) string {
		return receive("upstream", upstream(version), flag) + "---\n" + receive("mine", own(version), flag)
	}
	code, _, marks, stdout = ownRun(t, both("0.41.0"), both("0.42.4"), tie...)
	if code != ExitBlocked || len(marks) != 2 || marks["upstream"] != "" || marks["mine"] != ownDeclaration {
		t.Errorf("two workloads: %d %q\n%s", code, marks, stdout)
	}

	// Declared as another program's: nothing of thanos is read from it.
	code, _, marks, stdout = ownRun(t, receive("receive", own("0.41.0"), flag), receive("receive", own("0.42.4"), flag),
		"--project-image", "cortex="+ownRepository)
	if code != ExitUnknown || len(marks) != 0 {
		t.Errorf("another component: %d %q\n%s", code, marks, stdout)
	}
}

// A BLOCKED of one workload says nothing about another whose arguments or
// configuration file were not read: that one is never counted as checked.
func TestCompareBlockedNeverCountsAnUnreadWorkload(t *testing.T) {
	switchCompare(t)
	versions := []string{"--from", "thanos=0.41.0", "--to", "thanos=0.42.4"}
	read := func(version string) string { return receive("receive", upstream(version), thanosRemovedFlag) }
	mirror := func(version string) string { return receive("other", own(version)) }
	shell := func(version string) string {
		return strings.Replace(receive("other", upstream(version)), "        args:\n", "        command: [/bin/sh, -c]\n        args:\n", 1)
	}
	starter := func(version string) string {
		return strings.Replace(receive("other", upstream(version)), "      containers:\n      - name: thanos\n",
			"      initContainers:\n      - name: thanos\n", 1) + `      containers:
      - name: proxy
        image: registry.example.com/proxy:v1.0.0
`
	}
	for name, other := range map[string]func(string) string{"mirror": mirror, "shell": shell, "init": starter} {
		both := func(version string) string { return read(version) + "---\n" + other(version) }
		code, text, _, stdout := ownRun(t, both("0.41.0"), both("0.42.4"), versions...)
		if code != ExitBlocked {
			t.Fatalf("%s: %d\n%s", name, code, stdout)
		}
		wantText(t, name, text, "demo/other, container thanos: image ", "its arguments were not read, so it is not counted as checked")
		wantNoText(t, name, text, "demo/receive, container thanos")
		if name == "mirror" {
			wantText(t, name, text, "if the images are thanos, declare them with --project-image thanos=REPOSITORY")
		} else {
			wantNoText(t, name, text, "--project-image")
		}
	}

	// Both workloads read: neither is named.
	both := func(version string) string { return read(version) + "---\n" + receive("other", upstream(version)) }
	code, text, _, stdout := ownRun(t, both("0.41.0"), both("0.42.4"), versions...)
	if code != ExitBlocked {
		t.Fatalf("both read: %d\n%s", code, stdout)
	}
	wantNoText(t, "both read", text, "not counted as checked")

	// The same for the configuration file of prometheus: a pod template beside
	// the workload that is read.
	configured := func(version string) string {
		return `apiVersion: apps/v1
kind: Deployment
metadata: {name: prometheus, namespace: mon}
spec:
  template:
    spec:
      containers:
      - name: prometheus
        image: quay.io/prometheus/prometheus:v` + version + `
        args: ["--config.file=/etc/prometheus/prometheus.yml"]
        volumeMounts: [{name: cfg, mountPath: /etc/prometheus}]
      volumes: [{name: cfg, configMap: {name: prom}}]
---
apiVersion: v1
kind: PodTemplate
metadata: {name: spare, namespace: mon}
template:
  spec:
    containers:
    - name: prometheus
      image: quay.io/prometheus/prometheus:v` + version + `
---
apiVersion: v1
kind: ConfigMap
metadata: {name: prom, namespace: mon}
data:
  prometheus.yml: |
    scrape_configs:
    - job_name: a
      scrape_classic_histograms: true
    alerting:
      alertmanagers:
      - api_version: v2
    remote_write:
    - name: a
      url: http://example.invalid/write
      enable_http2: true
`
	}
	code, text, _, stdout = ownRun(t, configured("2.55.1"), configured("3.14.0"))
	if code != ExitBlocked {
		t.Fatalf("prometheus: %d\n%s", code, stdout)
	}
	wantText(t, "prometheus", text, "PodTemplate mon/spare, container prometheus: image ",
		"its configuration file was not read, so it is not counted as checked")
	wantNoText(t, "prometheus", text, "mon/prometheus, container prometheus: image ")
}

func TestCompareProjectImagePrometheus(t *testing.T) {
	switchCompare(t)
	manifests := func(version string) string {
		return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: prometheus
  namespace: mon
spec:
  template:
    spec:
      containers:
      - name: prometheus
        image: registry.example.com/own/prom-build:v` + version + `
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
	old, next := manifests("2.55.1"), manifests("3.14.0")
	declared := []string{"--project-image", "prometheus=registry.example.com/own/prom-build"}
	code, _, marks, stdout := ownRun(t, old, next, declared...)
	if code != ExitBlocked || marks["prometheus"] != ownDeclaration {
		t.Fatalf("%d %q\n%s", code, marks, stdout)
	}
	code, human, stderr := compareRun(t, stepArgs(t, old, next, declared...)...)
	if code != ExitBlocked {
		t.Fatalf("%d\n%s\n%s", code, human, stderr)
	}
	wantText(t, "human", human, "new render: no line given (this finding is read from the old render)")
	wantNoText(t, "human", human, "new render: not written")
}

func TestCompareProjectImageRefusalsAndRedact(t *testing.T) {
	switchCompare(t)
	old, next := receive("receive", own("0.41.0"), thanosRemovedFlag), receive("receive", own("0.42.4"), thanosRemovedFlag)
	refused := map[string]struct {
		extra []string
		want  string
	}{
		"unknown component": {[]string{"--project-image", "vault=" + ownRepository}, `unknown component "vault"; known: cortex, prometheus, thanos`},
		"a tag":             {[]string{"--project-image", "thanos=" + own("0.41.0")}, "invalid value for --project-image"},
		"a digest":          {[]string{"--project-image", "thanos=" + ownRepository + "@sha256:" + strings.Repeat("a", 64)}, "invalid value for --project-image"},
		"no component":      {[]string{"--project-image", ownRepository}, "invalid value for --project-image"},
		"two components":    {append([]string{"--project-image", "cortex=" + ownRepository}, tie...), "--project-image declares one repository for two components"},
	}
	for name, one := range refused {
		code, stdout, stderr := compareRun(t, stepArgs(t, old, next, one.extra...)...)
		if code != ExitUsage || stdout != "" || !strings.Contains(stderr, one.want) || strings.Contains(stderr, "scan --help") {
			t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
		}
	}
	swapped := []string{"--redact", "--project-image", ownRepository + "=thanos"}
	code, stdout, stderr := compareRun(t, stepArgs(t, old, next, swapped...)...)
	if code != ExitUsage || stdout != "" || strings.Contains(stderr, "example.com") || !strings.Contains(stderr, "--project-image") {
		t.Errorf("redacted refusal: %d %q %q", code, stdout, stderr)
	}
	// The same repository twice for one component is no conflict.
	if code, stdout, stderr = compareRun(t, stepArgs(t, old, next, append(append([]string{}, tie...), tie...)...)...); code != ExitBlocked {
		t.Errorf("twice: %d %q %q", code, stdout, stderr)
	}
	for _, format := range []string{"human", "markdown", "json"} {
		for name, extra := range map[string][]string{"declared": tie, "not declared": nil} {
			args := append([]string{"--redact", "--format", format}, extra...)
			_, stdout, stderr := compareRun(t, stepArgs(t, old, next, args...)...)
			if stdout == "" || strings.Contains(stdout+stderr, "example.com") {
				t.Errorf("%s %s:\n%s\n%s", format, name, stdout, stderr)
			}
		}
	}
}

func TestCompareAPIVersionFindingSaysWhichSideItReads(t *testing.T) {
	switchCompare(t)
	code, stdout, stderr := compareRun(t, "--old", renderFile(t, "old.yaml", compareCronJob), "--old-again", renderFile(t, "again.yaml", compareCronJob),
		"--new", renderFile(t, "new.yaml", compareCronJob+"# new\n"), "--to", "kubernetes=1.25.0", "--rendered-for", "1.25",
		"--distribution", "official_upstream", "--from", "kubernetes=1.24.3")
	if code != ExitBlocked {
		t.Fatalf("%d\n%s\n%s", code, stdout, stderr)
	}
	wantText(t, "api", stdout, "old render: no line given (this finding is read from the new render); new render: document 1")
}

// claimed is a StatefulSet with a version label of its own and, when claim is
// set, one on its volume claim template, which may not change.
func claimed(name, version string, claim bool) string {
	labels := ""
	if claim {
		labels = `
      labels: {app.kubernetes.io/version: "` + version + `"}`
	}
	return `apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: ` + name + `
  namespace: demo
  labels: {app.kubernetes.io/version: "` + version + `"}
spec:
  serviceName: ` + name + `
  selector: {matchLabels: {app: ` + name + `}}
  template:
    metadata: {labels: {app: ` + name + `}}
    spec:
      containers:
      - name: db
        image: registry.example/db:` + version + `
  volumeClaimTemplates:
  - metadata:
      name: data` + labels + `
    spec:
      accessModes: [ReadWriteOnce]
      resources:
        requests:
          storage: 10Gi
`
}

func TestCompareLabelAFindingRestsOnIsNotCalledUnjudged(t *testing.T) {
	switchCompare(t)
	labelLine := func(old, next string) string {
		t.Helper()
		_, stdout, stderr := compareRun(t, blockedArgs(t, old, next)...)
		_, after, found := strings.Cut(stdout, "- version labels in ")
		if !found {
			t.Fatalf("no version labels line\n%s\n%s", stdout, stderr)
		}
		lines := strings.SplitN(after, "\n", 3)
		return lines[0] + "\n" + lines[1]
	}
	two := func(version string, first, second bool) string {
		return claimed("a", version, first) + "---\n" + claimed("b", version, second)
	}
	const differs = "next: the two sides write them differently; "
	// One object: its own label, which no check judges, and the claim's label,
	// which a finding is about.
	wantText(t, "one object", labelLine(claimed("a", "1.0.0", true), claimed("a", "2.0.0", true)),
		"1 object", differs+"at least one is part of a field a finding under Findings is about; no check judges the others")
	// Only the claim's label differs.
	onlyClaim := func(version string) string {
		return strings.Replace(claimed("a", version, true), `  labels: {app.kubernetes.io/version: "`+version+`"}
spec:`, "spec:", 1)
	}
	wantText(t, "only the claim", labelLine(onlyClaim("1.0.0"), onlyClaim("2.0.0")),
		differs+"each is part of a field a finding under Findings is about")
	wantText(t, "one of two", labelLine(two("1.0.0", true, false), two("2.0.0", true, false)),
		"2 objects", differs+"in 1 of them at least one is part of a field a finding under Findings is about; no check judges the others")
	wantText(t, "both of two", labelLine(two("1.0.0", true, true), two("2.0.0", true, true)),
		differs+"at least one in each of them is part of a field a finding under Findings is about; no check judges the others")
	line := labelLine(claimed("a", "1.0.0", false), claimed("a", "2.0.0", false))
	wantText(t, "no finding", line, differs+"no check judges them")
	wantNoText(t, "no finding", line, "Findings")
}
