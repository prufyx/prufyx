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
// inputs is omitted only when it holds nothing but configuration keys. One
// that carries other content is read, so what it holds cannot disappear
// behind a pass.
func TestScanConfigDocumentOmission(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	for _, tc := range []struct {
		name     string
		fixtures []string
		exit     int
		omitted  int
	}{
		{"control", []string{"control.yaml"}, scanreport.ExitPass, 0},
		{"configuration", []string{"control.yaml", "settings.yaml"}, scanreport.ExitPass, 1},
		{"items in its own file", []string{"control.yaml", "hidden-document.yaml"}, scanreport.ExitUnknown, 0},
		{"items after a separator", []string{"hidden-stream.yaml"}, scanreport.ExitUnknown, 0},
		{"items in a list item", []string{"hidden-list.yaml"}, scanreport.ExitUnknown, 0},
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
			if got := slices.Contains(gapReasons(result.Report), unresolved); got != (tc.exit == scanreport.ExitUnknown) {
				t.Fatalf("unresolved documents gap %v; gaps %v", got, gapReasons(result.Report))
			}
		})
	}
}
