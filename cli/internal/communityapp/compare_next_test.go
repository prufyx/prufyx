// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

type compareSteps struct {
	Checks []struct {
		ID       string   `json:"id"`
		State    string   `json:"state"`
		Reasons  []string `json:"reasons"`
		Findings []struct {
			Blocked bool   `json:"blocked"`
			Field   string `json:"field"`
			Action  string `json:"action"`
		} `json:"findings"`
	} `json:"checks"`
}

// actions are the next steps of the findings of one check.
func (r compareSteps) actions(id string) string {
	var out []string
	for _, check := range r.Checks {
		if check.ID == id {
			for _, finding := range check.Findings {
				out = append(out, finding.Action)
			}
		}
	}
	return strings.Join(out, "\n")
}

var (
	deleteCommand  = regexp.MustCompile(`kubectl delete [a-z]+`)
	applyCommandRE = regexp.MustCompile(`kubectl apply[^;|)]*-f NEWFILE`)
	// claimsSafety matches the word; "safety" in a rule's own limit does not
	// claim it.
	claimsSafety = regexp.MustCompile(`(?i)\bsafe\b`)
)

// steps runs compare and holds the answer to the rules of every next step.
func steps(t *testing.T, args ...string) (compareSteps, string) {
	t.Helper()
	code, stdout, stderr := compareRun(t, append(args, "--format", "json")...)
	var report compareSteps
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("%d %v\n%s\n%s", code, err, stdout, stderr)
	}
	for _, check := range report.Checks {
		for _, finding := range check.Findings {
			if finding.Action == "" || strings.HasPrefix(finding.Action, ";") {
				t.Errorf("%s: finding without a next step: %q", check.ID, finding.Action)
			}
		}
		for _, reason := range check.Reasons {
			if _, next, found := strings.Cut(reason, "\nnext: "); !found || next == "" {
				t.Errorf("%s: reason without a next step: %q", check.ID, reason)
			}
		}
	}
	for _, command := range deleteCommand.FindAllString(stdout, -1) {
		if command != "kubectl delete statefulset" || !strings.Contains(stdout, "--cascade=orphan") || !strings.Contains(stdout, "STOP") {
			t.Errorf("a delete command: %s\n%s", command, stdout)
		}
	}
	for _, command := range applyCommandRE.FindAllString(stdout, -1) {
		if !strings.Contains(command, "--dry-run=server") || strings.Contains(command, "--server-side") {
			t.Errorf("an apply command: %s", command)
		}
	}
	if found := claimsSafety.FindString(stdout); found != "" || strings.Contains(stdout, "--project-image") {
		t.Errorf("prints %q or --project-image:\n%s", found, stdout)
	}
	return report, stdout
}

func blockedArgs(t *testing.T, old, next string, extra ...string) []string {
	t.Helper()
	return stepArgs(t, old, next, append([]string{"--cluster-matches-old", "--renders-include-crds"}, extra...)...)
}

func TestCompareNextStepSelector(t *testing.T) {
	switchCompare(t)
	report, _ := steps(t, blockedArgs(t, compareDeployment, compareChanged())...)
	action := report.actions("fixed-fields")
	first, _, _ := strings.Cut(action, "\n")
	if first != "put back in NEW (line 7) what OLD (line 7) has" {
		t.Errorf("first line: %q", first)
	}
	for _, want := range []string{"removed and created again", "down in between", "before the upgrade", "partly applied", "your own upgrade action"} {
		if !strings.Contains(action, want) {
			t.Errorf("no %q in %q", want, action)
		}
	}
	// Not declared, the step says how to look first.
	report, _ = steps(t, stepArgs(t, compareDeployment, compareChanged())...)
	if action = report.actions("fixed-fields"); !strings.Contains(action, "kubectl get Deployment web -n shop -o yaml") {
		t.Errorf("not declared: %q", action)
	}
}

func statefulSet(name, size, claim, policy string) string {
	return `apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: "` + name + `"
  namespace: shop
spec:
  serviceName: db
` + policy + `  selector:
    matchLabels:
      app: db
  template:
    metadata:
      labels:
        app: db
    spec:
      containers:
      - name: db
        image: registry.example/db:1.0.0
  volumeClaimTemplates:
  - metadata:
      name: ` + claim + `
    spec:
      accessModes: [ReadWriteOnce]
      resources:
        requests:
          storage: ` + size + "\n"
}

func TestCompareNextStepClaimSize(t *testing.T) {
	switchCompare(t)
	const command = "kubectl delete statefulset db -n shop --cascade=orphan"
	old := statefulSet("db", "8Gi", "data", "")
	report, _ := steps(t, blockedArgs(t, old, statefulSet("db", "16Gi", "data", ""))...)
	action := report.actions("fixed-fields")
	stop, remove := strings.Index(action, "STOP"), strings.Index(action, command)
	if stop < 0 || remove < stop || !strings.Contains(action, "1. enlarge each claim") || !strings.Contains(action, "3. upgrade") {
		t.Fatalf("%q", action)
	}
	// Redacted, no name is filled in.
	report, _ = steps(t, append(blockedArgs(t, old, statefulSet("db", "16Gi", "data", "")), "--redact")...)
	if action = report.actions("fixed-fields"); !strings.Contains(action, "kubectl delete statefulset NAME -n NS --cascade=orphan") || strings.Contains(action, "sha256") {
		t.Errorf("redacted: %q", action)
	}
	// A name that would read as an option is not filled in.
	report, _ = steps(t, blockedArgs(t, statefulSet("--all", "8Gi", "data", ""), statefulSet("--all", "16Gi", "data", ""))...)
	if action = report.actions("fixed-fields"); strings.Contains(action, "statefulset --all") {
		t.Errorf("option as a name: %q", action)
	}
	// Anything but the size alone, or claims that go with the StatefulSet: no
	// command at all.
	deleting := "  persistentVolumeClaimRetentionPolicy: {whenDeleted: Delete}\n"
	for name, pair := range map[string][2]string{
		"other claim name": {old, statefulSet("db", "16Gi", "other", "")},
		"claims deleted":   {statefulSet("db", "8Gi", "data", deleting), statefulSet("db", "16Gi", "data", deleting)},
	} {
		report, stdout := steps(t, blockedArgs(t, pair[0], pair[1])...)
		if action = report.actions("fixed-fields"); action == "" || strings.Contains(stdout, "kubectl delete") {
			t.Errorf("%s: %q", name, action)
		}
	}
}

func TestCompareNextStepDefinitions(t *testing.T) {
	switchCompare(t)
	old := compareDeployment + compareCRD("crds", compareOldVersion) + compareWidgets
	next := compareDeployment + compareCRD("crds", "") + compareWidgets
	report, _ := steps(t, blockedArgs(t, old, next)...)
	action := report.actions("definitions")
	if !strings.Contains(action, "kubectl get crd widgets.example.com -o jsonpath='{.status.storedVersions}'") ||
		!strings.Contains(action, "your own upgrade action") || !strings.Contains(action, "STOP") {
		t.Errorf("%q", action)
	}
	report, _ = steps(t, append(blockedArgs(t, old, next), "--redact")...)
	if action = report.actions("definitions"); !strings.Contains(action, "kubectl get crd NAME ") || strings.Contains(action, "sha256") {
		t.Errorf("redacted: %q", action)
	}
	// No source file: the step still starts with words.
	plain := strings.ReplaceAll(next, "# Source: demo/crds/widgets.yaml\n", "")
	steps(t, blockedArgs(t, old, plain)...)
}

// Every finding and every "not done" line carries its next step, over answers
// with no declaration, unknown kinds, unread documents and removed versions.
func TestCompareEveryLineHasANextStep(t *testing.T) {
	switchCompare(t)
	unknown := compareDeployment + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  x: ${HOME}\n" +
		customResource("Widget", "w", "  image: registry.example/w:1\n")
	for name, args := range map[string][]string{
		"nothing declared":  {"--old", renderFile(t, "old.yaml", compareDeployment), "--new", renderFile(t, "new.yaml", compareChanged()), "--to", "kubernetes=1.34.0"},
		"unread and custom": blockedArgs(t, compareDeployment, unknown),
		"other version":     {"--old", renderFile(t, "old.yaml", compareCronJob), "--new", renderFile(t, "new.yaml", compareCronJob+"# new\n"), "--to", "kubernetes=1.25.0", "--rendered-for", "1.24"},
		"thanos":            blockedArgs(t, thanosDeployment("0.41.0"), thanosDeployment("0.42.4", thanosRemovedFlag)),
		"thanos mirror": blockedArgs(t, thanosImage("registry.example/mirror/metrics:v0.41.0"),
			strings.Replace(thanosDeployment("0.42.4", thanosRemovedFlag), "quay.io/thanos/thanos", "registry.example/mirror/metrics", 1)),
	} {
		t.Run(name, func(t *testing.T) { steps(t, args...) })
	}
	// A removed version names the one to write.
	report, _ := steps(t, "--old", renderFile(t, "old.yaml", compareCronJob), "--new", renderFile(t, "new.yaml", compareCronJob+"# new\n"),
		"--to", "kubernetes=1.25.0", "--rendered-for", "1.25")
	if action := report.actions("api-versions"); !strings.Contains(action, "change apiVersion to batch/v1") || !strings.Contains(action, "NEW line 1") {
		t.Errorf("%q", action)
	}
	// The removed flag is named with its line.
	report, _ = steps(t, blockedArgs(t, thanosDeployment("0.41.0"), thanosDeployment("0.42.4", thanosRemovedFlag))...)
	if action := report.actions("application"); !strings.Contains(action, "NEW line ") || !strings.Contains(action, thanosRemovedFlag) {
		t.Errorf("%q", action)
	}
	// The text form keeps the steps under their lines.
	_, human, _ := compareRun(t, stepArgs(t, compareDeployment, compareChanged())...)
	if !strings.Contains(human, "\n  do: ") || !strings.Contains(human, "\n    next: ") {
		t.Errorf("%s", human)
	}
}

// bulk is a ConfigMap document of about size bytes.
func bulk(name string, size int) string {
	return "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + name + "\ndata:\n  x: \"" + strings.Repeat("y", size) + "\"\n"
}

// A side of compare may be 16 MiB, one document of it 8 MiB; scan keeps its
// bound.
func TestCompareInputSize(t *testing.T) {
	switchCompare(t)
	large := compareDeployment + bulk("a", 6<<20) + bulk("b", 6<<20)
	code, report, stdout := compareForm(t, "--old", renderFile(t, "old.yaml", large), "--old-again", renderFile(t, "again.yaml", large),
		"--new", renderFile(t, "new.yaml", large+"# new\n"), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34")
	if code != ExitUnknown || !report.done(t, "api-versions") || !report.done(t, "fixed-fields") {
		t.Fatalf("12 MiB: %d\n%.3000s", code, stdout)
	}
	folder := renderFolder(t, map[string]string{"a.yaml": compareDeployment + bulk("a", 6<<20), "b.yaml": bulk("b", 6<<20)})
	code, _, stderr := compareRun(t, "--old", folder, "--new", renderFile(t, "new.yaml", large), "--to", "kubernetes=1.34.0")
	if code != ExitUnknown {
		t.Errorf("folder: %d %q", code, stderr)
	}
	small := renderFile(t, "small.yaml", compareDeployment)
	over := compareDeployment + bulk("a", 6<<20) + bulk("b", 6<<20) + bulk("c", 5<<20)
	for name, side := range map[string]string{
		"side over 16 MiB":    renderFile(t, "over.yaml", over),
		"folder over 16 MiB":  renderFolder(t, map[string]string{"a.yaml": bulk("a", 6<<20), "b.yaml": bulk("b", 6<<20), "c.yaml": bulk("c", 5<<20)}),
		"document over 8 MiB": renderFile(t, "one.yaml", compareDeployment+bulk("a", 9<<20)),
	} {
		wantRefused(t, name, append([]string{"--old", small, "--new", side}, compareTo()...), "one release at a time")
	}
	code, stdout, stderr = bytesOfScan(t, renderFile(t, "scan.yaml", large))
	if code != ExitUsage || stdout != "" || !strings.Contains(stderr, "8 MiB") {
		t.Errorf("scan: %d %q %.300q", code, stderr, stdout)
	}
}

// A ConfigMap mounted through a projected volume is compared before the
// Prometheus configuration file is judged.
func TestCompareProjectedConfigMap(t *testing.T) {
	switchCompare(t)
	manifests := func(version, extra string) string {
		return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: prometheus
  namespace: mon
  labels:
    app.kubernetes.io/name: prometheus
    app.kubernetes.io/version: "v` + version + `"
spec:
  template:
    spec:
      containers:
      - name: prometheus
        image: quay.io/prometheus/prometheus:v` + version + `
        args: ["--config.file=/etc/prometheus/prometheus.yml"]
        volumeMounts: [{name: cfg, mountPath: /etc/prometheus}, {name: more, mountPath: /etc/more}]
      volumes: [{name: cfg, configMap: {name: prom}}, {name: more, projected: {sources: [{configMap: {name: extra}}]}}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: prom, namespace: mon}
data:
  prometheus.yml: |
    scrape_configs:
    - job_name: a
      scrape_classic_histograms: true
---
apiVersion: v1
kind: ConfigMap
metadata: {name: extra, namespace: mon}
data: {more.yml: "` + extra + `"}
`
	}
	_, report, stdout := compareForm(t, stepArgs(t, manifests("2.55.1", "a"), manifests("3.1.0", "b"))...)
	if report.state(t, "application") != "not done" || report.findings("application") != 0 || strings.Contains(stdout, "rule holds") {
		t.Errorf("changed:\n%s", stdout)
	}
	_, report, stdout = compareForm(t, stepArgs(t, manifests("2.55.1", "a"), manifests("3.1.0", "a"))...)
	if !report.blocked("application") {
		t.Errorf("unchanged:\n%s", stdout)
	}
}

// A program nothing is known about: the report says what was checked, what was
// found and what was not checked, and never reads as a pass.
func TestCompareProgramWithoutRules(t *testing.T) {
	switchCompare(t)
	render := func(tag, selector, setting string) string {
		return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: zorblat
  namespace: quux
spec:
  selector:
    matchLabels:
      app: ` + selector + `
  template:
    metadata:
      labels:
        app: ` + selector + `
    spec:
      containers:
      - name: zorblat
        image: registry.zorblat.example/frobnicator:` + tag + `
---
apiVersion: v1
kind: Service
metadata:
  name: zorblat
  namespace: quux
spec:
  selector:
    app: ` + selector + `
  ports: [{port: 80}]
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: zorblat-settings
  namespace: quux
data:
  frob.ini: "` + setting + `"
---
apiVersion: things.zorblat.example/v1
kind: Gizmo
metadata:
  name: one
  namespace: quux
spec:
  size: 1
`
	}
	old := render("4.1.0", "zorblat", "a")
	for name, tc := range map[string]struct {
		next, first string
		want        []string
	}{
		"changed selector": {render("5.0.0", "zorblat-v2", "b"), "BLOCKED: this step is refused by the API server. 1 of 1 application NOT checked.",
			[]string{"- BLOCKED: Deployment quux/zorblat, spec.selector", "do: put back in NEW (line "}},
		"same selector": {render("5.0.0", "zorblat", "b"), "UNKNOWN: 1 of 1 application NOT checked.",
			[]string{"frobnicator:4.1.0 -> registry.zorblat.example/frobnicator:5.0.0\n  next: read the program's release notes",
				"- entries of ConfigMap quux/zorblat-settings: frob.ini\n  next: ",
				"kubectl apply --dry-run=server -f NEWFILE", "it changes nothing only with --dry-run=server"}},
	} {
		args := []string{"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", tc.next),
			"--plain-files", "--cluster-matches-old", "--to", "kubernetes=1.34.0"}
		_, human, stderr := compareRun(t, args...)
		top, _, _ := strings.Cut(human, "\nChecks:")
		want := append([]string{
			"Checked: fields that may not change; custom resource definitions.",
			"Not checked in full: API versions the target serves",
			"Not checked: rules for the programs themselves, for 1 of 1 changed container(s)",
		}, tc.want...)
		if !strings.HasPrefix(human, tc.first+"\nChecks done: manifests 2 of 3, application 0 of 1 image.\n") {
			t.Errorf("%s: first lines:\n%s\n%s", name, human, stderr)
		}
		for _, each := range want {
			if !strings.Contains(top, each) {
				t.Errorf("%s: no %q in\n%s", name, each, top)
			}
		}
		lower := strings.ToLower(human)
		for _, word := range []string{"we do not know", "unknown project", "safe", "pass", "reviewed", "maintainer", "independent", "attest"} {
			if strings.Contains(lower, word) {
				t.Errorf("%s: says %q:\n%s", name, word, human)
			}
		}
		steps(t, args...)
	}
}

// Nothing compare prints, and not its help, says that somebody read a rule.
func TestCompareSaysNobodyReadARule(t *testing.T) {
	switchCompare(t)
	said := regexp.MustCompile(`(?i)reviewed|maintainer|independent|attested|review of`)
	cron := []string{"--old", renderFile(t, "old.yaml", compareCronJob), "--new", renderFile(t, "new.yaml", compareCronJob+"# new\n"),
		"--to", "kubernetes=1.25.0", "--rendered-for", "1.25"}
	for name, args := range map[string][]string{
		"removed version": cron,
		"rule blocks":     append(cron, "--from", "kubernetes=1.24.0", "--distribution", "official_upstream"),
		"thanos":          blockedArgs(t, thanosDeployment("0.41.0"), thanosDeployment("0.42.4", thanosRemovedFlag)),
		"rule holds":      blockedArgs(t, thanosDeployment("0.41.0", "--tsdb.path=/a"), thanosDeployment("0.42.4", "--tsdb.path=/a")),
		"mirror": blockedArgs(t, thanosImage("registry.example/mirror/metrics:v0.41.0"),
			strings.Replace(thanosDeployment("0.42.4"), "quay.io/thanos/thanos", "registry.example/mirror/metrics", 1)),
		"cortex": blockedArgs(t, thanosImage("quay.io/cortexproject/cortex:v1.17.2"), thanosImage("quay.io/cortexproject/cortex:v1.21.1")),
		"help":   {"--help"},
	} {
		for _, format := range []string{"human", "json"} {
			if name != "help" {
				args = append(args, "--format", format)
			}
			_, stdout, _ := compareRun(t, args...)
			if found := said.FindString(stdout); found != "" {
				t.Errorf("%s: says %q:\n%s", name, found, stdout)
			}
			if name != "help" {
				args = args[:len(args)-2]
			}
		}
	}
}

// wide is a ConfigMap document of about rows times 2000 nodes.
func wide(name string, rows int) string {
	row := "  - [" + strings.Repeat("x,", 1999) + "x]\n"
	return "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + name + "\nwide:\n" + strings.Repeat(row, rows)
}

// A side may hold twice the nodes of one document; one document keeps its
// bound.
func TestCompareInputNodes(t *testing.T) {
	switchCompare(t)
	two := compareDeployment + wide("a", 60) + wide("b", 60)
	code, report, stdout := compareForm(t, "--old", renderFile(t, "old.yaml", two), "--old-again", renderFile(t, "again.yaml", two),
		"--new", renderFile(t, "new.yaml", two+"# new\n"), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34")
	if code != ExitUnknown || !report.done(t, "api-versions") {
		t.Fatalf("two documents: %d\n%.3000s", code, stdout)
	}
	small := renderFile(t, "small.yaml", compareDeployment)
	for name, text := range map[string]string{
		"one document": compareDeployment + wide("a", 110),
		"side":         compareDeployment + wide("a", 60) + wide("b", 60) + wide("c", 60) + wide("d", 60),
	} {
		wantRefused(t, name, append([]string{"--old", small, "--new", renderFile(t, "over.yaml", text)}, compareTo()...), "one release at a time")
	}
}
