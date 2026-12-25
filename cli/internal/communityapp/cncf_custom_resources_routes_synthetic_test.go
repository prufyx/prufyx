// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package communityapp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/batchcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/testclock"
)

// strimziKafkaRuleFacts are the four facts of the reviewed Strimzi Kafka
// rule, declared so that it passes.
const strimziKafkaRuleFacts = `{"id":"component.strimzi.distribution","state":"declared","enumValue":"official_upstream"},` +
	`{"id":"component.strimzi.execution_surface","state":"declared","enumValue":"kafka_custom_resource"},` +
	`{"id":"component.strimzi.kafka_v1beta2_api_present","state":"declared","boolValue":false},` +
	`{"id":"component.strimzi.target_kafka_crd_admission_required","state":"declared","boolValue":true}`

// strimziHandWrittenInput is an operator-declared input for Strimzi
// 0.51.0 -> 1.0.0 written by hand, without any manifest: the facts given.
func strimziHandWrittenInput(facts string) []byte {
	return []byte(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED",` +
		`"current":{"components":[{"component":"pkg:github/strimzi/strimzi-kafka-operator","version":"0.51.0","facts":[]}]},` +
		`"proposed":{"components":[{"component":"pkg:github/strimzi/strimzi-kafka-operator","version":"1.0.0","facts":[` + facts + `]}]}}`)
}

// The complete set of served versions of every derived rule's kind.
const strimziServedSet = `{"id":"component.strimzi.custom_resource_versions_set","state":"declared","setValue":{"members":["kafka.strimzi.io/v1/Kafka","kafka.strimzi.io/v1/KafkaTopic"],"complete":true}}`

// TestGenericInputNeverPassesCustomResourceRules reproduces a reported case: with
// the ten derived Strimzi rules loaded, `check cncf --project strimzi
// --input FILE` over a hand-written input carrying the complete served set
// and the four facts of the reviewed Kafka rule passes all eleven rules. It
// must exit 11, not 0, on the current check, its replay and a batch item.
func TestGenericInputNeverPassesCustomResourceRules(t *testing.T) {
	const now = "2026-10-05T00:00:00Z" // inside the derived rules' validity
	kafkaOnly := writeCNCFFile(t, "kafka-only.json", strimziHandWrittenInput(strimziKafkaRuleFacts), 0o600)
	// Before the derived rules are loaded the reviewed Kafka rule alone
	// decides, and passing it exits 0: the cap applies to set rules only.
	// Once the shipped pack holds the custom-resource batch, its Strimzi
	// rules are not yet reviewed at this time: their claims are UNKNOWN and
	// the exit is 11.
	if ids := batchRuleIDs("strimzi"); len(ids) == 0 {
		if code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "strimzi", "--input", kafkaOnly, "--now", now); code != ExitOK || stderr != "" || strings.Contains(stdout, customResourceScopeLine) {
			t.Fatalf("Kafka rule alone: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	} else {
		code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "strimzi", "--input", kafkaOnly, "--now", now, "--format", "json")
		if code != ExitUnknown || stderr != "" {
			t.Fatalf("Kafka rule and the shipped batch: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		checkBatchClaims(t, stdout, ids)
		var report cncfcheck.Report
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatal(err)
		}
		kafka := 0
		for _, claim := range report.Check.Claims {
			if claim.RuleID == "strimzi.kafka-v1beta2-api-removed.1-0" {
				kafka++
				assertWithheld(t, claim.RuleID, claim.Status, claim.ReasonCode, claim.NextAction)
			}
		}
		if kafka != 1 || len(report.Check.Claims) != 1+len(ids) {
			t.Fatalf("claims %+v", report.Check.Claims)
		}
	}

	handWritten := strimziHandWrittenInput(strimziServedSet + "," + strimziKafkaRuleFacts)
	t.Run("pass withheld at 1.0.0", func(t *testing.T) {
		useStrimziCRDKnowledge(t)
		testGenericCustomResourceInput(t, handWritten, "0.51.0", "1.0.0", true)
	})
	t.Run("step with no open matter", func(t *testing.T) {
		useMovedStrimziCRDKnowledge(t)
		testGenericCustomResourceInput(t, movedStep(handWritten), "1.0.0", "1.1.0", false)
	})
}

func testGenericCustomResourceInput(t *testing.T, inputRaw []byte, from, to string, open bool) {
	const now = "2026-10-05T00:00:00Z"
	input := writeCNCFFile(t, "input.json", inputRaw, 0o600)
	code, original, stderr := runCNCFCLI(t, "check", "cncf", "--project", "strimzi", "--input", input, "--now", now, "--format", "json")
	if code != ExitUnknown || stderr != "" {
		t.Fatalf("json: code=%d stdout=%q stderr=%q", code, original, stderr)
	}
	var report cncfcheck.Report
	if err := json.Unmarshal([]byte(original), &report); err != nil {
		t.Fatal(err)
	}
	reading := 0
	for _, claim := range report.Check.Claims {
		switch {
		case open:
			assertWithheld(t, claim.RuleID, claim.Status, claim.ReasonCode, claim.NextAction)
		case !cncfcheck.ReadsCustomResourceVersions(claim):
			// The reviewed Kafka rule covers only the step into 1.0.0.
			if claim.Status != "UNKNOWN" || constraintengine.PassLimitText(claim.NextAction) {
				t.Fatalf("claim %s %s %s", claim.RuleID, claim.Status, claim.ReasonCode)
			}
		case claim.Status != "PASS":
			t.Fatalf("claim %s %s %s", claim.RuleID, claim.Status, claim.ReasonCode)
		}
		if cncfcheck.ReadsCustomResourceVersions(claim) {
			reading++
		}
	}
	if len(report.Check.Claims) != 11 || reading != 10 {
		t.Fatalf("%d claims, %d read the set; want 11 claims, 10 over the set", len(report.Check.Claims), reading)
	}
	word := "strimzi.crd-version-removal.kafkas-kafka-strimzi-io.0-51-0-to-1-0-0 (PASS"
	if open {
		word = "status.storedVersions is not checked"
	}

	code, human, stderr := runCNCFCLI(t, "check", "cncf", "--project", "strimzi", "--input", input, "--now", now, "--show-passes", "-v")
	if code != ExitUnknown || stderr != "" || !strings.Contains(human, customResourceScopeLine) || !strings.Contains(human, word) || (open && strings.Contains(human, "(PASS")) {
		t.Fatalf("human: code=%d stdout=%q stderr=%q", code, human, stderr)
	}

	replay := writeCNCFFile(t, "report.json", []byte(original), 0o600)
	if code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "strimzi", "--input", input, "--now", now, "--format", "json", "--replay-report", replay); code != ExitUnknown || stderr != "" || stdout != original {
		t.Fatalf("replay: code=%d stderr=%q", code, stderr)
	}

	// The same input as a batch item: the item is UNKNOWN, never PASS.
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "strimzi.json"), inputRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := json.Marshal(batchcheck.Plan{Schema: batchcheck.PlanSchema, Authority: batchcheck.PlanAuthority, Knowledge: batchcheck.KnowledgeSelection{Mode: "embedded_only"}, Items: []batchcheck.Item{{ID: "strimzi", Kind: "cncf", Project: "strimzi", From: from, To: to, InputPath: "strimzi.json"}}})
	if err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(root, "plan.json")
	if err := os.WriteFile(planPath, plan, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, errout bytes.Buffer
	code = Run(t.Context(), floorNowArgs([]string{"check", "batch", "--plan", planPath, "--root", root, "--now", testclock.ProjectNewest("strimzi").Format(time.RFC3339), "--format", "json"}), &stdout, &errout, "test")
	var batch batchcheck.Report
	if err := json.Unmarshal(stdout.Bytes(), &batch); err != nil {
		t.Fatalf("batch: code=%d stdout=%q stderr=%q", code, stdout.String(), errout.String())
	}
	if code != ExitUnknown || len(batch.Items) != 1 || batch.Items[0].Outcome != "UNKNOWN" || batch.Items[0].Category != "UNKNOWN_CLAIM" {
		t.Fatalf("batch: code=%d items=%+v", code, batch.Items)
	}
}

// customResourceExit caps ClaimExit at exit 11. ClaimExit already refuses
// exit 0 for every claim that names the custom-resource version set, so for
// the rules of the set mode the cap is a second line: the only reports on
// which it acts are ones ClaimExit passes. This test builds such a report
// (the reviewed Kafka rule alone, passing; it names no set) and requires
// ClaimExit to say 0 and customResourceExit to say 11 for the same report.
// With the derived set rules loaded and every one passing, both agree on 11.
func TestSyntheticCustomResourceExitNeverReturnsZero(t *testing.T) {
	// The clock is derived from the shipped rules of the project, never pinned:
	// a renewal moves the project's newest review past any fixed date.
	now := testclock.ProjectNewest("strimzi")
	kafkaOnly, err := cncfcheck.Check("strimzi", strimziHandWrittenInput(strimziKafkaRuleFacts), now)
	if err != nil {
		t.Fatal(err)
	}
	// Once the shipped pack holds the custom-resource batch, the Kafka rule
	// alone no longer makes a passing Strimzi report (the batch rules are
	// UNKNOWN without the set); a passing KEDA report stands in for it.
	if len(batchRuleIDs("strimzi")) > 0 {
		raw, err := os.ReadFile(filepath.Join("../../examples/cncf", "keda-input.json"))
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]any
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatal(err)
		}
		setProposedBoolFact(t, document, "component.keda.legacy_tls_cert_file_required_for_transport", false)
		if raw, err = json.Marshal(document); err != nil {
			t.Fatal(err)
		}
		if kafkaOnly, err = cncfcheck.Check("keda", raw, testclock.ProjectNewest("keda")); err != nil {
			t.Fatal(err)
		}
	}
	if got := cncfcheck.ClaimExit(kafkaOnly); got != ExitOK {
		t.Fatalf("setup: ClaimExit = %d, want the would-be exit %d", got, ExitOK)
	}
	if got := customResourceExit(kafkaOnly); got != ExitUnknown {
		t.Fatalf("customResourceExit over a report ClaimExit passes = %d, want %d", got, ExitUnknown)
	}

	handWritten := strimziHandWrittenInput(strimziServedSet + "," + strimziKafkaRuleFacts)
	t.Run("pass withheld at 1.0.0", func(t *testing.T) {
		useStrimziCRDKnowledge(t)
		setRules, err := cncfcheck.Check("strimzi", handWritten, now)
		if err != nil {
			t.Fatal(err)
		}
		withheld := 0
		for _, claim := range setRules.Check.Claims {
			if cncfcheck.ReadsCustomResourceVersions(claim) {
				assertWithheld(t, claim.RuleID, claim.Status, claim.ReasonCode, claim.NextAction)
				withheld++
			}
		}
		if withheld != 10 {
			t.Fatalf("%d withheld set-rule claims, want 10", withheld)
		}
		if got := customResourceExit(setRules); got != ExitUnknown {
			t.Fatalf("customResourceExit over withheld set rules = %d, want %d", got, ExitUnknown)
		}
	})
	t.Run("step with no open matter", func(t *testing.T) {
		useMovedStrimziCRDKnowledge(t)
		setRules, err := cncfcheck.Check("strimzi", movedStep(handWritten), now)
		if err != nil {
			t.Fatal(err)
		}
		passed := 0
		for _, claim := range setRules.Check.Claims {
			if claim.Status == "PASS" && cncfcheck.ReadsCustomResourceVersions(claim) {
				passed++
			}
		}
		if passed != 10 {
			t.Fatalf("%d passing set-rule claims, want 10", passed)
		}
		if got := customResourceExit(setRules); got != ExitUnknown {
			t.Fatalf("customResourceExit over passing set rules = %d, want %d", got, ExitUnknown)
		}
	})
}
