// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"errors"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/knowledge"
)

// A package this build cannot read changes nothing, and the text says what is
// true of the local database in the state the command knows it to be in: scan
// and check use what they used before, except for a database with a stopped
// import, which they refuse until it is finished. Where the command did not
// read the database it claims nothing about it.
func TestUnsupportedAdviceFollowsTheStateOfTheStore(t *testing.T) {
	errs := map[string]error{
		"too new":             knowledge.ErrUnsupportedKnowledge,
		"capability mismatch": errors.Join(knowledge.ErrUnsupportedKnowledge, knowledge.ErrCapabilityMismatch),
	}
	for name, err := range errs {
		t.Run(name, func(t *testing.T) {
			baseReason, base := unsupportedAdvice(err)
			if strings.Contains(base, "database") {
				t.Fatalf("the step says something about the database: %q", base)
			}
			for _, wait := range []storeWait{waitNone, waitNewer} {
				reason, got := unsupportedAdviceFor(err, wait)
				if reason != baseReason || got != base+"; "+wordsSame {
					t.Fatalf("wait=%d: %q", wait, got)
				}
			}
			for wait, what := range map[storeWait]string{waitFirstImport: "an unfinished first import", waitStoppedUpdate: "a stopped update"} {
				reason, got := unsupportedAdviceFor(err, wait)
				if reason != baseReason || !strings.HasPrefix(got, base+"; this database holds "+what+", so ") {
					t.Fatalf("wait=%d: %q", wait, got)
				}
				for _, want := range []string{wordsRefused, "`prufyx db status` says how", "--knowledge=embedded"} {
					if !strings.Contains(got, want) {
						t.Fatalf("wait=%d: missing %q in %q", wait, want, got)
					}
				}
				if strings.Contains(got, "use what they used before") {
					t.Fatalf("wait=%d: %q", wait, got)
				}
			}
			// Not read here: nothing is claimed about it, and `db status` shows it.
			reason, got := unsupportedAdviceFor(err, waitUnread)
			if reason != baseReason || !strings.HasPrefix(got, base+"; "+wordsUnread) || !strings.Contains(got, "prufyx db status") {
				t.Fatalf("unread: %q", got)
			}
			for _, wait := range []storeWait{waitNone, waitNewer, waitFirstImport, waitStoppedUpdate, waitUnread} {
				if _, got := unsupportedAdviceFor(err, wait); strings.Contains(got, "stay in use") || strings.Contains(got, "current local database") {
					t.Fatalf("wait=%d: the old claim is back: %q", wait, got)
				}
			}
		})
	}
}

// `db import` does not read the store: its text claims nothing about it.
func TestRejectedImportOfAnUnsupportedPackageClaimsNothingAboutTheStore(t *testing.T) {
	out := rejectedKnowledgeImport(knowledge.ImportReceipt{Status: "REJECTED"}, knowledge.ErrUnsupportedKnowledge, "cncf-projects")
	if out.ReasonCode != "KNOWLEDGE_TOO_NEW_FOR_THIS_CLIENT" || !strings.Contains(out.NextAction, wordsUnread) || !strings.Contains(out.NextAction, "prufyx db status --profile cncf-projects") || strings.Contains(out.NextAction, "stay in use") || strings.Contains(out.NextAction, "refused") {
		t.Fatalf("out=%+v", out)
	}
}
