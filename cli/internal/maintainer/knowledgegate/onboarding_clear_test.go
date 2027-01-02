// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"strings"
	"testing"
)

// A bot key adds no row for a repository that is not on the clear list: the
// admission, the job without a key and the gate each refuse it. The same
// repository in an owner-signed batch is admitted.
func TestBotClearListRefusesUnlistedRepository(t *testing.T) {
	const refused = "is not on the clear list"
	t.Run("pre-key admission", func(t *testing.T) {
		_, err := newAdmissionFixtureWith(t, admissionSetup{})
		if err == nil || !strings.Contains(err.Error(), refused) {
			t.Fatalf("got %v, want %q", err, refused)
		}
	})
	t.Run("admission job without a key", func(t *testing.T) {
		a, err := newAdmissionFixtureWith(t, admissionSetup{noRowRule: true})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := AdmitOnboarding(context.Background(), admitRequest(t, a))
		if raw != nil || err == nil || !strings.Contains(err.Error(), refused) {
			t.Fatalf("got %q, %v", raw, err)
		}
	})
	t.Run("gate, bot key", func(t *testing.T) {
		a, err := newAdmissionFixtureWith(t, admissionSetup{noRowRule: true})
		if err != nil {
			t.Fatal(err)
		}
		a.commitApproval(t)
		requireFail(t, runGate(t, a.opts), refused)
	})
	t.Run("gate, owner key", func(t *testing.T) {
		f := newOnboardingFixture(t)
		f.sign(t, f.record(t))
		requirePass(t, f.gate(t))
	})
}
