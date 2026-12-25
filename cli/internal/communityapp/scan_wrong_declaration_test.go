// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// scan --project-image holds what compare holds: a declaration that is wrong
// only ever adds to the answer. No finding goes, no exit code gets lighter, and
// no rule passes on the declaration alone.

type scanAnswer struct {
	code             int
	findings, passes []string
	marks            map[string]string
	text             string
}

func scanRun(t *testing.T, manifests, component, from, to string, extra ...string) scanAnswer {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := append([]string{"scan", renderFile(t, "all.yaml", manifests), "--from", component + "=" + from, "--to", component + "=" + to, "--format", "json"}, extra...)
	out := scanAnswer{code: Run(context.Background(), args, &stdout, &stderr, "test"), marks: map[string]string{}, text: stdout.String() + stderr.String()}
	if out.code == ExitUsage {
		return out
	}
	var report struct {
		Findings []struct {
			RuleID   string `json:"ruleId"`
			Declared string `json:"declaredEvidence"`
		} `json:"findings"`
		Passes []struct {
			RuleID string `json:"ruleId"`
		} `json:"passes"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("%d %v\n%s", out.code, err, out.text)
	}
	for _, finding := range report.Findings {
		out.findings = append(out.findings, finding.RuleID)
		out.marks[finding.RuleID] = finding.Declared
	}
	for _, pass := range report.Passes {
		out.passes = append(out.passes, pass.RuleID)
	}
	return out
}

// onlyAdds holds the declared answer against the undeclared one of the same
// manifests.
func onlyAdds(t *testing.T, name string, plain, declared scanAnswer) {
	t.Helper()
	for _, rule := range plain.findings {
		if !slices.Contains(declared.findings, rule) {
			t.Errorf("%s: the finding of %s is gone\n%s", name, rule, declared.text)
		}
		if declared.marks[rule] != "" {
			t.Errorf("%s: a finding read without the declaration is said to rest on it\n%s", name, declared.text)
		}
	}
	for _, rule := range declared.passes {
		if !slices.Contains(plain.passes, rule) {
			t.Errorf("%s: %s passes on the declaration\n%s", name, rule, declared.text)
		}
	}
	if plain.code == ExitBlocked && declared.code != ExitBlocked || plain.code != ExitOK && declared.code == ExitOK {
		t.Errorf("%s: exit %d without the declaration, %d with it\n%s", name, plain.code, declared.code, declared.text)
	}
}

func helperImageOf(version string) string { return helperRepository + ":v" + version }

func TestScanWrongDeclarationRemovesNothingThanos(t *testing.T) {
	real := receive("receive", upstream("0.42.4"), thanosRemovedFlag)
	clean := receive("receive", upstream("0.42.4"))
	shapes := map[string]string{
		"second container":        beside(real, "containers", helperImageOf("0.42.4")),
		"init container":          beside(real, "initContainers", helperImageOf("0.42.4")),
		"second workload":         real + "---\n" + receive("tool", helperImageOf("0.42.4")),
		"old helper tag":          beside(real, "containers", helperImageOf("1.37.0")),
		"clean, second container": beside(clean, "containers", helperImageOf("0.42.4")),
		"clean, second workload":  clean + "---\n" + receive("tool", helperImageOf("0.42.4")),
		"helper alone":            strings.Replace(receive("web", helperImageOf("0.42.4")), "name: thanos\n", "name: main\n", 1),
	}
	found := 0
	for name, manifests := range shapes {
		plain := scanRun(t, manifests, "thanos", "0.41.0", "0.42.4")
		found += len(plain.findings)
		for _, component := range []string{"thanos", "prometheus", "cortex"} {
			for _, extra := range [][]string{helperTie(component), append(helperTie(component), "--fail-on", "blocked")} {
				declared := scanRun(t, manifests, "thanos", "0.41.0", "0.42.4", extra...)
				base := plain
				if len(extra) > 2 {
					base = scanRun(t, manifests, "thanos", "0.41.0", "0.42.4", "--fail-on", "blocked")
				}
				onlyAdds(t, name+" as "+component, base, declared)
			}
		}
	}
	if found == 0 {
		t.Fatal("control: no finding without a declaration")
	}
}

// A correct mirror gives its findings, marked, and no pass of its own.
func TestScanDeclarationAloneIsNeverAPass(t *testing.T) {
	blocked := scanRun(t, receive("receive", own("0.42.4"), thanosRemovedFlag), "thanos", "0.41.0", "0.42.4", tie...)
	if blocked.code != ExitBlocked || len(blocked.findings) == 0 || blocked.marks[blocked.findings[0]] != ownDeclaration {
		t.Errorf("mirror: %d %v\n%s", blocked.code, blocked.marks, blocked.text)
	}
	mirror := strings.Replace(receive("receive", own("0.42.4")), "name: thanos\n", "name: main\n", 1)
	passed := scanRun(t, mirror, "thanos", "0.41.0", "0.42.4", tie...)
	if len(passed.passes) != 0 || !strings.Contains(passed.text, "--project-image") {
		t.Errorf("mirror, clean: %v\n%s", passed.passes, passed.text)
	}
	upstreamClean := scanRun(t, receive("receive", upstream("0.42.4")), "thanos", "0.41.0", "0.42.4", tie...)
	if len(upstreamClean.passes) == 0 {
		t.Errorf("control: the project's own image no longer passes\n%s", upstreamClean.text)
	}
}

func TestScanRefusesAnotherProgramsRepository(t *testing.T) {
	manifests := receive("receive", upstream("0.42.4"), thanosRemovedFlag)
	for name, one := range map[string]struct{ value, owner string }{
		"thanos as prometheus":  {"prometheus=quay.io/thanos/thanos", "thanos"},
		"short name":            {"prometheus=thanosio/thanos", "thanos"},
		"prometheus as thanos":  {"thanos=quay.io/prometheus/prometheus", "prometheus"},
		"cortex as thanos":      {"thanos=quay.io/cortexproject/cortex", "cortex"},
		"a project of no rules": {"thanos=ghcr.io/kedacore/keda", "keda"},
	} {
		for _, extra := range [][]string{nil, {"--redact"}, {"--fail-on", "blocked"}} {
			answer := scanRun(t, manifests, "thanos", "0.41.0", "0.42.4", append([]string{"--project-image", one.value}, extra...)...)
			component, repository, _ := strings.Cut(one.value, "=")
			if answer.code != ExitUsage || strings.Contains(answer.text, repository) {
				t.Errorf("%s %v: %d\n%s", name, extra, answer.code, answer.text)
			}
			wantText(t, name, answer.text, "the repository given for "+component+" is one that "+one.owner+" publishes")
		}
	}
	if answer := scanRun(t, manifests, "thanos", "0.41.0", "0.42.4", "--project-image", "thanos=quay.io/thanos/thanos"); answer.code != ExitBlocked {
		t.Errorf("own: %d\n%s", answer.code, answer.text)
	}
}

// promRender is a Prometheus that mounts its configuration, with a key that the
// target version no longer takes when old is true.
func promRender(image, key string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata: {name: prometheus, namespace: mon}
spec:
  selector: {matchLabels: {app: p}}
  template:
    metadata: {labels: {app: p}}
    spec:
      containers:
      - name: server
        image: ` + image + `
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
      ` + key + `: true
`
}

func promBeside(manifests, list, image string) string {
	entry := "      - name: helper\n        image: " + image + "\n"
	if list == "initContainers" {
		return strings.Replace(manifests, "      containers:\n", "      initContainers:\n"+entry+"        restartPolicy: Always\n      containers:\n", 1)
	}
	return strings.Replace(manifests, "      volumes:", entry+"      volumes:", 1)
}

func TestScanWrongDeclarationRemovesNothingPrometheus(t *testing.T) {
	const image = "quay.io/prometheus/prometheus:v2.55.1"
	found, passed := 0, 0
	for _, key := range []string{"scrape_classic_histograms", "always_scrape_classic_histograms"} {
		real := promRender(image, key)
		for name, manifests := range map[string]string{
			"second container": promBeside(real, "containers", helperImageOf("2.55.1")),
			"sidecar":          promBeside(real, "initContainers", helperImageOf("2.55.1")),
			"second workload":  real + "---\n" + receive("tool", helperImageOf("2.55.1")),
			"helper alone":     promRender(helperImageOf("2.55.1"), key),
		} {
			plain := scanRun(t, manifests, "prometheus", "2.55.1", "3.14.0")
			found, passed = found+len(plain.findings), passed+len(plain.passes)
			for _, component := range []string{"prometheus", "thanos"} {
				onlyAdds(t, name+" "+key+" as "+component, plain, scanRun(t, manifests, "prometheus", "2.55.1", "3.14.0", helperTie(component)...))
			}
		}
	}
	if found == 0 || passed == 0 {
		t.Fatalf("control: %d findings and %d passes without a declaration", found, passed)
	}
	mirror := []string{"--project-image", "prometheus=" + ownRepository}
	blocked := scanRun(t, promRender(own("2.55.1"), "scrape_classic_histograms"), "prometheus", "2.55.1", "3.14.0", mirror...)
	if blocked.code != ExitBlocked || len(blocked.findings) == 0 || blocked.marks[blocked.findings[0]] != ownDeclaration {
		t.Errorf("mirror: %d %v\n%s", blocked.code, blocked.marks, blocked.text)
	}
	clean := scanRun(t, promRender(own("2.55.1"), "always_scrape_classic_histograms"), "prometheus", "2.55.1", "3.14.0", mirror...)
	if len(clean.passes) != 0 || !strings.Contains(clean.text, "no pass") {
		t.Errorf("mirror, clean: %v\n%s", clean.passes, clean.text)
	}
}
