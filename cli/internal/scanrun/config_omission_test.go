// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// TestScanConfigDocumentOmission: a scan configuration document among the
// inputs is omitted only when it holds nothing but configuration keys and is
// not a List item. Anything else is read, so what it holds, or the List's
// pagination mark, cannot disappear behind a pass.
func TestScanConfigDocumentOmission(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	for _, tc := range []struct {
		name     string
		fixtures []string
		exit     int
		omitted  int
		// gap, when set, must be among the gaps with its own text: the gap for
		// another configuration alone would also give UNKNOWN.
		gap scanreport.GapKey
		// chosen names the fixture passed as --config.
		chosen string
	}{
		{"control", []string{"control.yaml"}, scanreport.ExitPass, 0, "", ""},
		{"chosen configuration among the inputs", []string{"control.yaml", "settings.yaml"}, scanreport.ExitPass, 1, "", "settings.yaml"},
		{"configuration that was not chosen", []string{"control.yaml", "settings.yaml"}, scanreport.ExitUnknown, 1, "", ""},
		{"items in its own file", []string{"control.yaml", "hidden-document.yaml"}, scanreport.ExitUnknown, 0, scanreport.GapDocumentsUnresolved, ""},
		{"items after a separator", []string{"hidden-stream.yaml"}, scanreport.ExitUnknown, 0, scanreport.GapDocumentsUnresolved, ""},
		{"items in a list item", []string{"hidden-list.yaml"}, scanreport.ExitUnknown, 0, scanreport.GapDocumentsUnresolved, ""},
		{"item of a paginated list", []string{"control.yaml", "paginated-list.yaml"}, scanreport.ExitUnknown, 0, scanreport.GapDocumentsPaginated, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contents := map[string]string{}
			for _, name := range tc.fixtures {
				raw, err := os.ReadFile(filepath.Join("testdata", "config-omission", name))
				if err != nil {
					t.Fatal(err)
				}
				contents[name] = string(raw)
			}
			dir, paths := files(t, contents)
			extra := []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4"}
			if tc.chosen != "" {
				extra = append(extra, "--config", filepath.Join(dir, tc.chosen))
			}
			result := mustScan(t, knowledge, args(paths, extra...)...)
			// The span declares no kubelet, so no case can exit 0: a case that
			// passed has nothing but the kubelet gaps, and every other has more.
			rest := kubeletUndeclared(t, result.Report, longSteps...)
			if result.Exit != scanreport.ExitUnknown || (len(rest.Gaps) == 0) != (tc.exit == scanreport.ExitPass) || len(result.Report.Omitted) != tc.omitted {
				t.Errorf("exit %d, want as %d; omitted %+v; gaps %v", result.Exit, tc.exit, result.Report.Omitted, gapReasons(result.Report))
			}
			if tc.gap != "" {
				detail := scanreport.NewGap(kubernetesSlug, nil, tc.gap).Detail
				if !slices.ContainsFunc(result.Report.Gaps, func(gap scanreport.Gap) bool { return gap.Detail == detail }) {
					t.Fatalf("no %s gap; gaps %+v", tc.gap, result.Report.Gaps)
				}
			}
		})
	}
}

// TestScanSecondConfiguration: the chosen prufyx.yaml is omitted without a
// gap, also when it lies inside the input; any other scan configuration found
// there, omitted or read, is named in a gap, so the scan does not pass.
func TestScanSecondConfiguration(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join("testdata", "config-omission", "chosen", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	chosen := map[string]string{"prufyx.yaml": read("prufyx.yaml"), "rendered/app.yaml": read("rendered/app.yaml")}
	for _, input := range [][]string{nil, {"."}} {
		dir, _ := files(t, chosen)
		inDir(t, dir, func() {
			result := mustScan(t, knowledge, append([]string{"--now", testNow}, input...)...)
			if result.Exit != scanreport.ExitUnknown || len(kubeletUndeclared(t, result.Report, longSteps...).Gaps) != 0 {
				t.Fatalf("chosen configuration, inputs %q: exit %d gaps %v", input, result.Exit, gapReasons(result.Report))
			}
		})
	}
	named := "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\nmetadata: {name: team}\ntarget: {kubernetes: 1.32.0}\n"
	inList := "apiVersion: v1\nkind: List\nitems:\n- apiVersion: prufyx.io/v1alpha1\n  kind: ScanConfig\n  metadata: {name: team}\n  target: {kubernetes: 1.32.0}\n"
	deep := "rendered/" + strings.Repeat(strings.Repeat("d", 100)+"/", 3) + "team.yaml"
	for _, tc := range []struct{ name, path, content string }{
		{"omitted", "rendered/team.yaml", read("rendered/team.yaml")},
		{"with metadata", "rendered/team.yaml", named},
		{"with metadata in a list", "rendered/team.yaml", inList},
		{"long path", deep, read("rendered/team.yaml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contents := maps.Clone(chosen)
			contents[tc.path] = tc.content
			dir, _ := files(t, contents)
			inDir(t, dir, func() {
				for _, input := range [][]string{nil, {"."}} {
					result := mustScan(t, knowledge, append([]string{"--now", testNow}, input...)...)
					rest := kubeletUndeclared(t, result.Report, longSteps...)
					if result.Exit != scanreport.ExitUnknown || len(rest.Gaps) != 1 {
						t.Fatalf("inputs %q: exit %d gaps %+v", input, result.Exit, result.Report.Gaps)
					}
					if detail := rest.Gaps[0].Detail; !strings.HasSuffix(detail, "team.yaml\"") || len(detail) > scanreport.MaxText {
						t.Fatalf("inputs %q: gap does not end in the file name: %q", input, detail)
					}
				}
				redacted := mustScan(t, knowledge, "--now", testNow, "--redact")
				if rest := kubeletUndeclared(t, redacted.Report, longSteps...); len(rest.Gaps) != 1 || strings.Contains(rest.Gaps[0].Detail, "team.yaml") {
					t.Fatalf("redacted gap %+v", redacted.Report.Gaps)
				}
			})
		})
	}
}
