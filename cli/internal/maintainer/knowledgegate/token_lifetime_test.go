// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
	"gopkg.in/yaml.v3"
)

// The App token lives one hour and a scheduled run may take longer. That is
// safe only while nothing needs the token late: the pinned-citation check runs
// before the gate, and the gate's own pass over git asks the REST API nothing.

type refusingCitations struct{ t *testing.T }

func (c refusingCitations) VerifyItems(context.Context, []rulecheck.CitationItem) (rulecheck.CitationReport, error) {
	c.t.Error("a run over unchanged records asked for citation verification")
	return rulecheck.CitationReport{}, errors.New("not expected")
}

// A scheduled run compares a commit with itself: it has no changed record, so
// the citation verifier (which uses the REST API) is never called.
// TestGitObjectsRederivesWithoutREST covers the re-derivation itself.
func TestPassOverUnchangedRecordsVerifiesNoCitations(t *testing.T) {
	t.Parallel()
	_, head := trees(t)
	r := runGate(t, Options{Base: head, Head: head, RederiveAll: true, Citations: refusingCitations{t}})
	if len(r.Changes) != 0 {
		t.Fatalf("identical trees have %d changes", len(r.Changes))
	}
}

func TestWorkflowSendsTheAppTokenBeforeTheGatePass(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(workflowPath)
	if err != nil {
		t.Fatal(err)
	}
	var wf workflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	mint, pinned, verify := -1, -1, -1
	for i, s := range wf.Jobs["gate"].Steps {
		switch {
		case s.ID == "app-token":
			mint = i
		case s.Name == "Check the pinned citations on their release line":
			pinned = i
		case s.ID == "verify":
			verify = i
		case verify >= 0 && strings.Contains(s.Run+s.Env["GITHUB_TOKEN"]+s.Env["GH_TOKEN"], "app-token"):
			t.Errorf("%s: uses the App token after the gate pass", s.Name)
		}
	}
	if mint < 0 || pinned <= mint || verify <= pinned {
		t.Fatalf("want token, pinned check, gate in this order, got %d %d %d", mint, pinned, verify)
	}
}
