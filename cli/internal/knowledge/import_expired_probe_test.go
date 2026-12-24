// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// Probe: what does an import do for an expired newer package, then for other
// packages? It logs the answers and asserts nothing; it runs unchanged on
// older code.
func TestProbeExpiredNewerPackage(t *testing.T) {
	for _, role := range []string{"timestamp", "snapshot", "targets"} {
		t.Run(role, func(t *testing.T) {
			f := newProjectsFixture(t)
			pkg := func(version int64, rev string, expired []string) string {
				f.version = version - 1
				return f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, rev, nil), SnapshotVersion: version, TimestampVersion: version, Expired: expired})
			}
			if _, err := f.importPackage(pkg(6, "6", nil)); err != nil {
				t.Fatal(err)
			}
			state := func() string {
				raw, err := os.ReadFile(filepath.Join(f.store, "trust", "current.json"))
				if err != nil {
					return err.Error()
				}
				return string(raw)
			}
			before := state()
			receipt, err := f.importPackage(pkg(8, "8", []string{role}))
			t.Logf("PROBE %s: N+2 expired: status=%q advanced=%t expired=%t err=%v", role, receipt.Status, receipt.TrustStateAdvanced, errors.Is(err, ErrExpired), err)
			_, markErr := os.Stat(filepath.Join(f.store, "import-pending.json"))
			t.Logf("PROBE %s: trust pointer moved=%t mark=%t", role, state() != before, markErr == nil)
			for _, c := range []struct {
				name    string
				version int64
				rev     string
			}{{"N-1", 5, "5"}, {"N+1", 7, "7"}, {"N+3", 9, "9"}} {
				receipt, err := f.importPackage(pkg(c.version, c.rev, nil))
				t.Logf("PROBE %s: %s: status=%q rollback=%t recovery=%t err=%v", role, c.name, receipt.Status, errors.Is(err, ErrRollback), errors.Is(err, ErrRecoveryRequired), err)
			}
		})
	}
}
