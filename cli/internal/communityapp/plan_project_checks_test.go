// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/upgradeplan"
)

// A project check names the whole pair, so on an upgrade of several hops the
// plan puts its blocker on the last stage, never on the first step.
func TestPlanPutsAProjectFindingOnTheLastStage(t *testing.T) {
	const rule = "mariadb-operator.removed-field-embedded-max-scale.25-8-4-to-25-10-4"
	path := filepath.Join(t.TempDir(), "mariadb.yaml")
	resource := "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data}\nspec: {maxScale: {enabled: true}}\n"
	if err := os.WriteFile(path, []byte(resource), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runPlan(t, path, "--from", "mariadb-operator=25.8.4", "--to", "mariadb-operator=25.10.4", "--now", "2026-12-25T08:00:00Z", "--format", "json")
	var plan upgradeplan.Plan
	if err := json.Unmarshal([]byte(stdout), &plan); err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if code != ExitBlocked || plan.Verdict != upgradeplan.VerdictBlocked || len(plan.Stages) != 2 {
		t.Fatalf("exit %d, %+v", code, plan)
	}
	if first := plan.Stages[0]; len(first.Findings) != 0 || first.Verdict == upgradeplan.VerdictBlocked {
		t.Fatalf("the first step carries the finding: %+v", first)
	}
	last := plan.Stages[1]
	if last.Verdict != upgradeplan.VerdictBlocked || len(last.Findings) != 1 || last.Findings[0].RuleID != rule || !last.Findings[0].Whole {
		t.Fatalf("last stage: %+v", last)
	}
}
