// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"slices"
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
		// unread expects the gap for an items array that was not read.
		unread bool
	}{
		{"control", []string{"control.yaml"}, scanreport.ExitPass, 0, false},
		{"configuration", []string{"control.yaml", "settings.yaml"}, scanreport.ExitPass, 1, false},
		{"items in its own file", []string{"control.yaml", "hidden-document.yaml"}, scanreport.ExitUnknown, 0, true},
		{"items after a separator", []string{"hidden-stream.yaml"}, scanreport.ExitUnknown, 0, true},
		{"items in a list item", []string{"hidden-list.yaml"}, scanreport.ExitUnknown, 0, true},
		{"item of a paginated list", []string{"control.yaml", "paginated-list.yaml"}, scanreport.ExitUnknown, 0, false},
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
			_, paths := files(t, contents)
			result := mustScan(t, knowledge, args(paths, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4")...)
			if result.Exit != tc.exit || len(result.Report.Omitted) != tc.omitted {
				t.Fatalf("exit %d, want %d; omitted %+v; gaps %v", result.Exit, tc.exit, result.Report.Omitted, gapReasons(result.Report))
			}
			unresolved := scanreport.NewGap(kubernetesSlug, nil, scanreport.GapDocumentsUnresolved).Reason
			if got := slices.Contains(gapReasons(result.Report), unresolved); tc.unread && !got {
				t.Fatalf("unresolved documents gap %v; gaps %v", got, gapReasons(result.Report))
			}
		})
	}
}
