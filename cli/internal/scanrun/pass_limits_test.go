// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A step on which a failure is known that no rule reads is never a PASS: the
// report has no family result for it and names what is open with its source.

func passLimitScan(t *testing.T, doc, slug, from, to string) (Result, string) {
	t.Helper()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	_, paths := files(t, map[string]string{"settings.yaml": doc})
	result := mustScan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--resource-scope-complete",
		"--from", slug+"="+from, "--to", slug+"="+to)...)
	raw, err := json.Marshal(result.Report)
	if err != nil {
		t.Fatal(err)
	}
	return result, string(raw)
}

func familyPasses(result Result, slug string) int {
	count := 0
	for _, path := range result.Report.Paths {
		if path.Component != slug {
			continue
		}
		for _, hop := range path.Hops {
			for _, family := range hop.Families {
				if family.Status == scanreport.FamilyPass {
					count++
				}
			}
		}
	}
	return count
}

func TestScanFamilyIsNotPassWhereAFailureIsOpen(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ slug, from, to, job, source string }{
		{"volcano", "1.10.2", "1.11.0", "volcano-admission-init", "f1141171980b/installer/volcano-development.yaml#L215"},
		{"volcano", "1.11.0", "1.12.0", "volcano-admission-init", "d24c04ca1a28/installer/volcano-development.yaml#L229"},
		{"volcano", "1.12.0", "1.13.0", "volcano-admission-init", "943b8c23d402/installer/volcano-development.yaml#L231"},
		{"volcano", "1.15.3", "1.16.0", "volcano-admission-init", "v1.16.0/installer/volcano-development.yaml#L234"},
		{"volcano", "1.13.5", "1.14.6", "volcano-admission-init", "volcano-development.yaml#L231"},
		{"volcano", "1.14.6", "1.15.3", "volcano-admission-init", "volcano-development.yaml#L231"},
		{"kubemod", "0.18.1", "0.19.1", "kubemod-crt-job", "README.md#L67"},
		{"keda", "2.17.0", "2.18.0", "cpu and memory", "cpu_memory_scaler.go#L24"},
	} {
		result, report := passLimitScan(t, settingsDoc, test.slug, test.from, test.to)
		if n := familyPasses(result, test.slug); n != 0 || result.Exit != 11 {
			t.Errorf("%s %s -> %s: %d family passes, exit %d", test.slug, test.from, test.to, n, result.Exit)
		}
		human := string(scanreport.Human(result.Report, scanreport.HumanOptions{}))
		if strings.Contains(human, "PASS within") {
			t.Errorf("%s: human output still says PASS:\n%s", test.slug, human)
		}
		for _, want := range []string{"upgrade not confirmed: ", test.job, test.source} {
			if !strings.Contains(report, want) {
				t.Errorf("%s %s -> %s: report lacks %q: %s", test.slug, test.from, test.to, want, report)
			}
		}
	}
}

// The steps beside the limited ones keep their family result.
func TestScanFamilyPassStaysBesideAnOpenFailure(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ slug, from, to string }{
		{"kubemod", "0.17.0", "0.18.0"},
		{"kubemod", "0.19.1", "0.20.0"},
		{"keda", "2.16.0", "2.17.0"},
	} {
		result, report := passLimitScan(t, settingsDoc, test.slug, test.from, test.to)
		if n := familyPasses(result, test.slug); n != 1 || strings.Contains(report, "upgrade not confirmed: ") {
			t.Errorf("%s %s -> %s: %d family passes: %s", test.slug, test.from, test.to, n, report)
		}
	}
}

// A jump across a limited step is never a pass of its hops.
func TestScanJumpAcrossAnOpenFailureIsNotStepwisePass(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ slug, from, to string }{
		{"volcano", "1.13.5", "1.15.3"},
		{"keda", "2.16.0", "2.18.0"},
	} {
		result, report := passLimitScan(t, settingsDoc, test.slug, test.from, test.to)
		if strings.Contains(report, scanreport.JumpStepwisePass) || result.Exit != 11 {
			t.Fatalf("%s: exit %d: %s", test.slug, result.Exit, report)
		}
		if !strings.Contains(report, "upgrade not confirmed: ") {
			t.Fatalf("%s: report names nothing open: %s", test.slug, report)
		}
		// The hop that reaches the open matter has no family result; a hop
		// below it may keep its own.
		for _, path := range result.Report.Paths {
			for i, hop := range path.Hops {
				if i == len(path.Hops)-1 && len(hop.Families) != 0 {
					t.Errorf("%s: last hop has a family result: %+v", test.slug, hop.Families)
				}
			}
		}
	}
}

// The rules of Strimzi 1.0.0 read manifests, not status.storedVersions: on
// converted manifests none of them passes. Unconverted manifests stay blocked.
func TestScanRulePassIsWithheldWhileStoredVersionsAreNotChecked(t *testing.T) {
	t.Parallel()
	result, report := passLimitScan(t, kafkaDoc("v1"), "strimzi", "0.51.0", "1.0.0")
	for _, pass := range result.Report.Passes {
		if pass.Component == "strimzi" {
			t.Errorf("rule %s passes", pass.RuleID)
		}
	}
	for _, want := range []string{"upgrade not confirmed: ", "status.storedVersions", "CHANGELOG.md#L7"} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q: %s", want, report)
		}
	}
	if result.Exit != 11 {
		t.Errorf("exit %d", result.Exit)
	}

	blocked, _ := passLimitScan(t, kafkaDoc("v1beta2"), "strimzi", "0.51.0", "1.0.0")
	if blocked.Exit != 10 || len(blocked.Report.Findings) == 0 {
		t.Errorf("v1beta2 manifests: exit %d findings %d", blocked.Exit, len(blocked.Report.Findings))
	}
}

func kafkaDoc(version string) string {
	return "apiVersion: kafka.strimzi.io/" + version + "\nkind: Kafka\nmetadata:\n  name: events\n  namespace: kafka\nspec:\n  kafka:\n    replicas: 3\n"
}
