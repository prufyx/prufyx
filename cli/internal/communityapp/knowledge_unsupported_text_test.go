// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"errors"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/knowledge"
)

// A package this build cannot read leaves the embedded knowledge and the
// current local database in use, except for a database with an unfinished first
// import: with its mark in the store, scans and checks that use it are refused
// until a package this build can read is imported, or --knowledge=embedded is
// given. The text follows what the command knows of the store.
func TestUnsupportedAdviceFollowsTheStateOfTheStore(t *testing.T) {
	errs := map[string]error{
		"too new":             knowledge.ErrUnsupportedKnowledge,
		"capability mismatch": errors.Join(knowledge.ErrUnsupportedKnowledge, knowledge.ErrCapabilityMismatch),
	}
	for name, err := range errs {
		t.Run(name, func(t *testing.T) {
			baseReason, base := unsupportedAdvice(err)
			for _, wait := range []storeWait{waitNone, waitNewer} {
				if reason, got := unsupportedAdviceFor(err, wait); reason != baseReason || got != base {
					t.Fatalf("wait=%d: %q", wait, got)
				}
			}
			// A first import that is not finished: "stay in use" would be false.
			reason, got := unsupportedAdviceFor(err, waitFirstImport)
			if reason != baseReason || strings.Contains(got, "stay in use") || strings.Contains(got, "stays in use") {
				t.Fatalf("first import: %q", got)
			}
			for _, want := range []string{"unfinished first import", "refused until a package this build can read is imported", "--knowledge=embedded"} {
				if !strings.Contains(got, want) {
					t.Fatalf("first import: missing %q in %q", want, got)
				}
			}
			if !strings.HasPrefix(got, strings.TrimSuffix(base, "; the embedded knowledge and the current local database stay in use")) {
				t.Fatalf("first import: the upgrade advice is gone: %q", got)
			}
			// Not read here: the old text stands, with the exception named.
			reason, got = unsupportedAdviceFor(err, waitUnread)
			if reason != baseReason || !strings.HasPrefix(got, base) || !strings.Contains(got, "unfinished first import") || !strings.Contains(got, "--knowledge=embedded") {
				t.Fatalf("unread: %q", got)
			}
		})
	}
}

// The same exception is named for the `db import` of such a package, which does
// not read the store.
func TestRejectedImportOfAnUnsupportedPackageNamesTheFirstImportException(t *testing.T) {
	out := rejectedKnowledgeImport(knowledge.ImportReceipt{Status: "REJECTED"}, knowledge.ErrUnsupportedKnowledge, "cncf-projects")
	if out.ReasonCode != "KNOWLEDGE_TOO_NEW_FOR_THIS_CLIENT" || !strings.Contains(out.NextAction, "stay in use") || !strings.Contains(out.NextAction, "unfinished first import") {
		t.Fatalf("out=%+v", out)
	}
}
