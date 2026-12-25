// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package communityapp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// Run with: go test -tags prufyx_synthetic_knowledge ./internal/communityapp/
//
// The ten rules the CRD extractor derives from the frozen Strimzi 0.51.0 and
// 1.0.0 manifests are loaded as synthetic, never published knowledge, and
// the custom-resource mode of check cncf is run end to end against them.

func useStrimziCRDKnowledge(t *testing.T) {
	t.Helper()
	useStrimziEntries(t, strimziCRDEntries(t))
}

// useMovedStrimziCRDKnowledge loads the derived rules and the reviewed Kafka
// rule moved from 0.51.0 -> 1.0.0 to 1.0.0 -> 1.1.0. The step into 1.0.0 has
// an open matter that withholds every pass; the moved step has none, so what a
// passing rule does can still be stated.
func useMovedStrimziCRDKnowledge(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "cncfcheck", "data", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		Entries []cncfcheck.Entry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	entries := strimziCRDEntries(t)
	for _, entry := range pack.Entries {
		if strings.Contains(string(entry.Rule), `"strimzi.kafka-v1beta2-api-removed.1-0"`) {
			entries = append(entries, entry)
		}
	}
	if len(entries) != 11 {
		t.Fatalf("%d rules to move", len(entries))
	}
	for i := range entries {
		var rule map[string]any
		if err := json.Unmarshal(entries[i].Rule, &rule); err != nil {
			t.Fatal(err)
		}
		subject := rule["subject"].(map[string]any)
		subject["from"], subject["to"] = "1.0.0", "1.1.0"
		if entries[i].Rule, err = json.Marshal(rule); err != nil {
			t.Fatal(err)
		}
	}
	useStrimziEntries(t, entries)
}

// movedStep moves a hand-written input from 0.51.0 -> 1.0.0 to 1.0.0 -> 1.1.0.
func movedStep(raw []byte) []byte {
	return []byte(strings.NewReplacer(`"version":"0.51.0"`, `"version":"1.0.0"`, `"version":"1.0.0"`, `"version":"1.1.0"`).Replace(string(raw)))
}

// assertWithheld fails unless the claim is a pass withheld for an open matter.
func assertWithheld(t *testing.T, ruleID, status, reason, nextAction string) {
	t.Helper()
	if status != "UNKNOWN" || reason != "RULE_TRANSITION_NOT_REVIEWED" || !constraintengine.PassLimitText(nextAction) {
		t.Fatalf("claim %s %s %s %q", ruleID, status, reason, nextAction)
	}
}

func strimziCRDEntries(t *testing.T) []cncfcheck.Entry {
	t.Helper()
	tg, ok := crdversions.TargetFor("strimzi")
	if !ok {
		t.Fatal("no strimzi target")
	}
	repo, err := extract.ParseRepo(tg.Repo)
	if err != nil {
		t.Fatal(err)
	}
	src := extract.FixtureReader{Root: filepath.Join("..", "extract", "crdversions", "testdata", "strimzi")}
	out, err := extract.Run(context.Background(), crdversions.New(tg), src, src, extract.Options{Repo: repo, DerivedAt: time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 10 {
		t.Fatalf("%d derived rules", len(out.Entries))
	}
	raw, err := extract.Canonical(out.Entries)
	if err != nil {
		t.Fatal(err)
	}
	var entries []cncfcheck.Entry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	return entries
}

func useStrimziEntries(t *testing.T, entries []cncfcheck.Entry) {
	t.Helper()
	// No fact definition is added: the build registers the set. Once the
	// shipped pack holds these rules (the custom-resource batch), the
	// derivation here replaces them, so that the rules evaluated are the
	// ones derived at this test's time.
	restore, err := cncfcheck.UseSyntheticKnowledgeReplacing(nil, entries)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)
}

func strimziObject(api, kind string) string {
	return "apiVersion: " + api + "\nkind: " + kind + "\nmetadata:\n  name: private-name\n  namespace: private-ns\n"
}

func TestSyntheticCustomResourceCheckWithDerivedStrimziRules(t *testing.T) {
	t.Run("pass withheld at 1.0.0", func(t *testing.T) {
		useStrimziCRDKnowledge(t)
		testSyntheticCustomResourceCheck(t, "0.51.0", "1.0.0", true)
	})
	t.Run("step with no open matter", func(t *testing.T) {
		useMovedStrimziCRDKnowledge(t)
		testSyntheticCustomResourceCheck(t, "1.0.0", "1.1.0", false)
	})
}

func testSyntheticCustomResourceCheck(t *testing.T, from, to string, open bool) {
	kafkaRemoved,kafkaServed := strimziObject("kafka.strimzi.io/v1beta2", "Kafka"), strimziObject("kafka.strimzi.io/v1", "Kafka")
	topicServed, topicRemoved := strimziObject("kafka.strimzi.io/v1", "KafkaTopic"), strimziObject("kafka.strimzi.io/v1beta2", "KafkaTopic")
	deployment, certificate := strimziObject("apps/v1", "Deployment"), strimziObject("unknown.example.invalid/v1beta1", "PostgresCluster")
	for _, tc := range []struct {
		name     string
		docs     []string
		complete bool
		want     int
		blocked  []string
	}{
		{"removed Kafka version blocks", []string{kafkaRemoved, topicServed, deployment}, true, ExitBlocked, []string{"kafka.strimzi.io/v1beta2/Kafka"}},
		{"removed Kafka version blocks without a complete scope", []string{kafkaRemoved, deployment}, false, ExitBlocked, []string{"kafka.strimzi.io/v1beta2/Kafka"}},
		{"removed versions block with an unattributed group", []string{kafkaRemoved, topicRemoved, certificate}, true, ExitBlocked, []string{"kafka.strimzi.io/v1beta2/Kafka", "kafka.strimzi.io/v1beta2/KafkaTopic"}},
		{"served versions pass every rule but the mode never exits 0", []string{kafkaServed, topicServed, deployment}, true, ExitUnknown, nil},
		{"a version neither release serves never passes", []string{strimziObject("kafka.strimzi.io/v1alpha1", "Kafka")}, true, ExitUnknown, nil},
		{"a kind no CRD defines never passes", []string{strimziObject("kafka.strimzi.io/v1beta2", "KAFKA")}, true, ExitUnknown, nil},
		{"served versions stay unknown without a complete scope", []string{kafkaServed, topicServed}, false, ExitUnknown, nil},
		{"served versions stay unknown with an unattributed group", []string{kafkaServed, certificate}, true, ExitUnknown, nil},
		{"templated manifests stay unknown", []string{kafkaRemoved, "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Values.name }}\n"}, true, ExitUnknown, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeCNCFFile(t, "manifests.yaml", []byte(strings.Join(tc.docs, "---\n")), 0o600)
			args := customResourceArgsFor("strimzi", from, to, path, "--format", "json")
			args[len(args)-3] = "2026-10-05T00:00:00Z" // --now inside the derived rules' validity
			if tc.complete {
				args = append(args, "--custom-resources-complete")
			}
			code, stdout, stderr := runCNCFCLI(t, args...)
			if code != tc.want || stderr != "" || strings.Contains(stdout, "private-") {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			var report cncfcheck.Report
			if err := json.Unmarshal([]byte(stdout), &report); err != nil {
				t.Fatal(err)
			}
			if len(report.Check.Claims) != 10 {
				t.Fatalf("%d claims: rules about other evidence must not be evaluated", len(report.Check.Claims))
			}
			var blocked []string
			passed := 0
			for _, claim := range report.Check.Claims {
				if !strings.HasPrefix(claim.RuleID, "strimzi.crd-version-removal.") {
					t.Fatalf("claim of rule %s", claim.RuleID)
				}
				switch claim.Status {
				case "BLOCKED":
					blocked = append(blocked, claim.MatchedMembers...)
				case "PASS":
					passed++
					if partial := !tc.complete || strings.Contains(strings.Join(tc.docs, ""), "unknown.example.invalid") || strings.Contains(strings.Join(tc.docs, ""), "{{"); partial {
						t.Fatalf("PASS from a partial set: %s", claim.RuleID)
					}
				}
			}
			if tc.name == "served versions pass every rule but the mode never exits 0" {
				want := 10
				if open {
					want = 0
					for _, claim := range report.Check.Claims {
						assertWithheld(t, claim.RuleID, claim.Status, claim.ReasonCode, claim.NextAction)
					}
				}
				if passed != want {
					t.Fatalf("%d PASS claims, want %d", passed, want)
				}
			}
			if open && passed != 0 {
				t.Fatalf("%d claims passed on the step with an open matter", passed)
			}
			if strings.Join(blocked, ",") != strings.Join(tc.blocked, ",") {
				t.Fatalf("blocked members %v, want %v", blocked, tc.blocked)
			}
		})
	}
	// Human output names the blocking rule and the fix.
	if !open {
		return
	}
	path := writeCNCFFile(t, "manifests.yaml", []byte(kafkaRemoved), 0o600)
	args := customResourceArgs(path, "--custom-resources-complete")
	args[len(args)-2] = "2026-10-05T00:00:00Z"
	code, stdout, _ := runCNCFCLI(t, append(args, "-v")...)
	if code != ExitBlocked || !strings.Contains(stdout, "strimzi.crd-version-removal.kafkas-kafka-strimzi-io.0-51-0-to-1-0-0") || !strings.Contains(stdout, "verify completed storage migration before removing old status.storedVersions; migrate Kafka manifests/clients to kafka.strimzi.io/v1; for managed objects, follow supported controller migration or investigate before upgrade to 1.0.0") {
		t.Fatalf("code=%d %q", code, stdout)
	}
}
