// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// setAsideCalls are calls in which every component is set aside before the
// knowledge database is opened: a listed name without scan knowledge, and a
// version of another scheme.
var setAsideCalls = []struct {
	name  string
	extra []string
}{
	{"listed name", []string{"--to", "traefik=3.8.2"}},
	{"version scheme", []string{"--to", "linkerd=edge-24.11.8"}},
}

func setAsideRun(t *testing.T, store string, extra []string) (Result, error) {
	t.Helper()
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	request, err := ParseArgs(append(append(append([]string{}, paths...), extra...), "--knowledge-db", store))
	if err != nil {
		t.Fatal(err)
	}
	return Run(request, Options{Build: &testBuild})
}

func setAsideGap(report scanreport.Report, reason string) (scanreport.Gap, bool) {
	for _, gap := range report.Gaps {
		if gap.Reason == reason {
			return gap, true
		}
	}
	return scanreport.Gap{}, false
}

// A healthy database with every component set aside answers like the
// embedded knowledge does (UNKNOWN, exit 11, the same set-aside gap), and the
// Kubernetes project the database is opened for leaves no trace: no gap, no
// provenance entry, no knowledge age note.
func TestScanSetAsideOnlyWithKnowledgeDatabase(t *testing.T) {
	t.Parallel()
	for _, layout := range storeLayouts {
		for _, call := range setAsideCalls {
			t.Run(layout+"/"+call.name, func(t *testing.T) {
				fixture := newStoreFixture(t, layout)
				fixture.importPack(nil, "5")
				result, err := setAsideRun(t, fixture.store, call.extra)
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
					t.Fatalf("exit %d verdict %s", result.Exit, result.Report.Verdict)
				}
				checkInvariants(t, result.Report)
				for _, gap := range result.Report.Gaps {
					if gap.Component == kubernetesSlug {
						t.Fatalf("a gap concerns kubernetes: %+v", gap)
					}
				}
				for _, component := range result.Report.Inventory {
					if component.Name == kubernetesSlug {
						t.Fatalf("kubernetes is in the inventory: %+v", component)
					}
				}
				store := result.Report.Provenance.KnowledgeStore
				if store == nil || len(store.Projects) != 0 || len(store.UnreadableProjects) != 0 || store.Layout != layout {
					t.Fatalf("provenance %+v", store)
				}
				if result.KnowledgeAge != "" {
					t.Fatalf("age note %q", result.KnowledgeAge)
				}
				// The same set-aside gap as without a database.
				_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
				embedded := mustScan(t, nil, args(paths, call.extra...)...)
				want, found := setAsideGap(embedded.Report, gapReasonOf(call.name))
				got, gotFound := setAsideGap(result.Report, gapReasonOf(call.name))
				if !found || !gotFound || !reflect.DeepEqual(got, want) {
					t.Fatalf("gap with a database %+v (%v), without %+v (%v)", got, gotFound, want, found)
				}
			})
		}
	}
}

func gapReasonOf(call string) string {
	if call == "version scheme" {
		return scanreport.ReasonVersionSchemeUnsupported
	}
	return scanreport.ReasonComponentNotCovered
}

// A database whose index has no Kubernetes target is still verified and used:
// the answer carries no kubernetes gap and no kubernetes provenance.
func TestScanSetAsideOnlyDatabaseWithoutKubernetes(t *testing.T) {
	t.Parallel()
	pack := editPack(t, embeddedPackWithoutServedLists(t), func(project string, _ map[string]any) bool { return project != kubernetesSlug })
	if !strings.Contains(string(pack), `"lineAttestations"`) {
		pack = []byte(strings.Replace(string(pack), "cncf-source-rule-pack/v1alpha4", "cncf-source-rule-pack/v1alpha1", 1))
	}
	fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject)
	fixture.importPack(pack, "8")
	for _, call := range setAsideCalls {
		result, err := setAsideRun(t, fixture.store, call.extra)
		if err != nil {
			t.Fatalf("%s: refused: %v", call.name, err)
		}
		if result.Exit != scanreport.ExitUnknown {
			t.Fatalf("%s: exit %d", call.name, result.Exit)
		}
		for _, gap := range result.Report.Gaps {
			if gap.Component == kubernetesSlug || gap.Reason == scanreport.ReasonProjectNotInKnowledge {
				t.Fatalf("%s: gap about the project the database was opened for: %+v", call.name, gap)
			}
		}
		if store := result.Report.Provenance.KnowledgeStore; store == nil || len(store.Projects) != 0 {
			t.Fatalf("%s: provenance %+v", call.name, store)
		}
	}
}

// A database that is damaged, foreign, rolled back or not a database is
// refused with the reason and class of any other scan, also when every
// component is set aside.
func TestScanSetAsideOnlyRefusesBadDatabase(t *testing.T) {
	rewrite := func(t *testing.T, path string, edit func([]byte) []byte) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, edit(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	flip := func(raw []byte) []byte {
		out := append([]byte(nil), raw...)
		out[len(out)/2] ^= 0x01
		return out
	}
	admissionFile := func(t *testing.T, store, name string) string {
		t.Helper()
		matches, err := filepath.Glob(filepath.Join(store, "admissions", "*", "*", name))
		if err != nil || len(matches) != 1 {
			t.Fatalf("%s: %v %v", name, matches, err)
		}
		return matches[0]
	}
	rollBack := func(t *testing.T, f *storeFixture) {
		path := filepath.Join(f.store, "selection.json")
		old, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		f.importPack(nil, "6")
		rewrite(t, path, func([]byte) []byte { return old })
	}
	failures := []struct {
		name   string
		layout string
		break_ func(t *testing.T, f *storeFixture)
		reason string
	}{
		{"tampered project target", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			rewrite(t, admissionFile(t, f.store, filepath.Join("projects", "kubernetes.json")), flip)
		}, scanreport.KnowledgeDBIntegrity},
		{"tampered index", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			rewrite(t, admissionFile(t, f.store, "target.json"), flip)
		}, scanreport.KnowledgeDBIntegrity},
		{"tampered single target", cncfknowledge.LayoutSingleTarget, func(t *testing.T, f *storeFixture) {
			rewrite(t, admissionFile(t, f.store, "target.json"), flip)
		}, scanreport.KnowledgeDBIntegrity},
		{"tampered trust receipt", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			rewrite(t, admissionFile(t, f.store, "trust-receipt.json"), flip)
		}, scanreport.KnowledgeDBIntegrity},
		{"selection rolled back", cncfknowledge.LayoutPerProject, rollBack, scanreport.KnowledgeDBTrustAdvanced},
		{"single-target selection rolled back", cncfknowledge.LayoutSingleTarget, rollBack, scanreport.KnowledgeDBTrustAdvanced},
		{"clock rolled back", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			future := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
			rewrite(t, filepath.Join(f.store, "clock-floor.json"), func([]byte) []byte {
				return []byte(`{"apiVersion":"prufyx.io/knowledge-clock-floor/v1","checkedAt":"` + future + "\"}\n")
			})
		}, scanreport.KnowledgeDBRollback},
	}
	for _, f := range failures {
		for _, call := range setAsideCalls {
			fixture := newStoreFixture(t, f.layout)
			fixture.importPack(nil, "5")
			f.break_(t, fixture)
			result, err := setAsideRun(t, fixture.store, call.extra)
			var storeErr *StoreError
			if err == nil || !errors.As(err, &storeErr) || !errors.Is(err, ErrIntegrity) || result.Exit != 0 || result.Report.Schema != "" {
				t.Fatalf("%s/%s: err %v exit %d", f.name, call.name, err, result.Exit)
			}
			if storeErr.Reason != f.reason {
				t.Fatalf("%s/%s: reason %q, want %q", f.name, call.name, storeErr.Reason, f.reason)
			}
			if !strings.Contains(err.Error(), "embedded knowledge was not used") {
				t.Fatalf("%s/%s: message %q", f.name, call.name, err.Error())
			}
		}
	}
	// Not a database at all.
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, call := range setAsideCalls {
		_, err := setAsideRun(t, empty, call.extra)
		var storeErr *StoreError
		if err == nil || !errors.As(err, &storeErr) || storeErr.Reason != scanreport.KnowledgeDBNotAStore {
			t.Fatalf("%s: %v", call.name, err)
		}
	}
}

// The store that is opened only to verify the database cannot evaluate
// Kubernetes.
func TestStoreWithoutProjectFailsClosed(t *testing.T) {
	t.Parallel()
	fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject)
	fixture.importPack(nil, "5")
	opened, err := OpenStore(fixture.store, []string{kubernetesSlug})
	if err != nil {
		t.Fatal(err)
	}
	if len(opened.Store().Provenance.Projects) != 1 {
		t.Fatalf("provenance of an ordinary open: %+v", opened.Store().Provenance.Projects)
	}
	verify := opened.withoutProject(kubernetesSlug)
	if len(verify.Store().Provenance.Projects) != 0 || verify.KnowledgeAge() != nil {
		t.Fatalf("the project is still visible: %+v", verify.Store().Provenance)
	}
	if _, err := verify.Evaluate(cncfcheck.TrustPolicy{}, kubernetesSlug, nil, nil, time.Now()); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("evaluation for the opened project: %v", err)
	}
	if len(opened.Store().Provenance.Projects) != 1 {
		t.Fatal("the ordinary store was changed")
	}
}
