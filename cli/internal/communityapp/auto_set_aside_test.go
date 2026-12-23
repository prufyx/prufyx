// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Calls in which every component is set aside before the database is read.
var autoSetAsideCalls = [][]string{
	{"--to", "traefik=3.8.2"},
	{"--to", "linkerd=edge-24.11.8"},
}

func autoSetAsideArgs(t *testing.T, extra []string) []string {
	t.Helper()
	return append([]string{schemeInput(t), "--format", "json"}, extra...)
}

// The database found by itself (after db update) is verified and used when
// every component is set aside: UNKNOWN, exit 11, never an integrity failure.
func TestAutoKnowledgeSetAsideOnlyIsUnknown(t *testing.T) {
	useDefaultStoreHome(t)
	forceComparison(t, "2026-11-05T00:00:00Z", "2026-10-29T00:00:00Z", false)
	installDefaultStore(t)
	for _, extra := range autoSetAsideCalls {
		code, stdout, stderr := runScan(t, autoSetAsideArgs(t, extra)...)
		if code != ExitUnknown || strings.Contains(stderr, "INTEGRITY") {
			t.Fatalf("%v: exit %d\n%s\n%s", extra, code, stdout, stderr)
		}
		report, err := scanreport.DecodeJSON([]byte(stdout))
		if err != nil || report.Verdict != scanreport.VerdictUnknown {
			t.Fatalf("%v: %v %s", extra, err, stdout)
		}
		for _, gap := range report.Gaps {
			if gap.Component == "kubernetes" {
				t.Fatalf("%v: a gap concerns kubernetes: %+v", extra, gap)
			}
		}
		if store := report.Provenance.KnowledgeStore; store != nil && len(store.Projects) != 0 {
			t.Fatalf("%v: provenance names projects: %+v", extra, store.Projects)
		}
	}
}

// A database of another trust root than the pin, and a damaged one, are
// refused when every component is set aside, as in any other scan.
func TestAutoKnowledgeSetAsideOnlyRefusesBadDatabase(t *testing.T) {
	t.Run("wrong pin", func(t *testing.T) {
		useDefaultStoreHome(t)
		installDefaultStore(t)
		pinProjects(t, "sha256:"+strings.Repeat("ab", 32))
		for _, extra := range autoSetAsideCalls {
			code, stdout, stderr := runScan(t, autoSetAsideArgs(t, extra)...)
			if code != ExitIntegrity || stdout != "" || !strings.Contains(stderr, "pinned in this build") {
				t.Fatalf("%v: %d %q %q", extra, code, stdout, stderr)
			}
		}
	})
	t.Run("tampered target", func(t *testing.T) {
		useDefaultStoreHome(t)
		fixture := installDefaultStore(t)
		matches, err := filepath.Glob(filepath.Join(fixture.root, "admissions", "*", "*", "target.json"))
		if err != nil || len(matches) != 1 {
			t.Fatalf("%v %v", matches, err)
		}
		raw, err := os.ReadFile(matches[0])
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)/2] ^= 0x01
		if err := os.Chmod(matches[0], 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(matches[0], raw, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, extra := range autoSetAsideCalls {
			code, stdout, stderr := runScan(t, autoSetAsideArgs(t, extra)...)
			if code != ExitIntegrity || stdout != "" || !strings.Contains(stderr, "embedded knowledge was not used") {
				t.Fatalf("%v: %d %q %q", extra, code, stdout, stderr)
			}
		}
	})
}
