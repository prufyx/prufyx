// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"errors"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/knowledge"
)

// An interrupted import is finished by the same package, unless that package
// has expired: it can never pass again, and only a newer package finishes it.
// The text is chosen by one function, and the two callers use it.
func TestRecoveryAdviceFollowsWhetherThePackageExpired(t *testing.T) {
	plain := recoveryNextAction(false)
	if !strings.Contains(plain, "retry the exact original signed package") || strings.Contains(plain, "expired") {
		t.Fatalf("plain: %q", plain)
	}
	expired := recoveryNextAction(true)
	// A first import stopped after its first accepted state refuses a different
	// package, which this text cannot see: it points to `db status`.
	for _, want := range []string{"has expired", "cannot finish", "newer signed package", "original bootstrap arguments", "refused the same way, `prufyx db status`"} {
		if !strings.Contains(expired, want) {
			t.Fatalf("expired: missing %q in %q", want, expired)
		}
	}
	if strings.Contains(expired, "retry the exact original signed package") {
		t.Fatalf("expired: still tells to retry the same package: %q", expired)
	}

	if got := retainedPackageAdvice(false); !strings.Contains(got, "use db import with the retained local package, not another download") {
		t.Fatalf("plain retained: %q", got)
	}
	got := retainedPackageAdvice(true)
	if strings.Contains(got, "not another download") || !strings.Contains(got, "newer") {
		t.Fatalf("expired retained: %q", got)
	}
}

// The rejection of `db import` takes the text from that choice.
func TestRejectedImportRecoveryTextFollowsWhetherThePackageExpired(t *testing.T) {
	receipt := knowledge.ImportReceipt{Status: "REJECTED", TrustStateAdvanced: true}
	plain := rejectedKnowledgeImport(receipt, knowledge.ErrRecoveryRequired, "cncf-projects")
	if plain.ReasonCode != "KNOWLEDGE_IMPORT_RECOVERY_REQUIRED" || !strings.Contains(plain.NextAction, "retry the exact original signed package") {
		t.Fatalf("plain: %+v", plain)
	}
	joined := rejectedKnowledgeImport(receipt, errors.Join(knowledge.ErrExpired, knowledge.ErrRecoveryRequired), "cncf-projects")
	if joined.ReasonCode != "KNOWLEDGE_IMPORT_RECOVERY_REQUIRED" || !strings.Contains(joined.NextAction, "newer signed package") || strings.Contains(joined.NextAction, "retry the exact original signed package") {
		t.Fatalf("joined: %+v", joined)
	}
	if !strings.Contains(joined.NextAction, "--profile cncf-projects") {
		t.Fatalf("the profile is still named: %+v", joined)
	}
}
