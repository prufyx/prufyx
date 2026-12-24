// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A name the catalog lists without a component identity is taken and set aside:
// it is never a PASS, it decides nothing, and it does not hide a blocker of
// another component. A misspelling of it is still refused.
func TestScanCataloguedNameWithoutComponentIsNeverAPass(t *testing.T) {
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	const slug = "curiefense"
	if _, ok := embedded.Component(slug); ok {
		t.Skip(slug + " has a component identity now")
	}
	for name, tc := range map[string]struct {
		input string
		exit  int
	}{
		"beside a passing input": {cronjobV1, scanreport.ExitUnknown},
		"beside a blocker":       {cronjobV1beta1, scanreport.ExitBlocked},
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := files(t, map[string]string{"a.yaml": tc.input})
			inDir(t, dir, func() {
				result := mustScan(t, embedded, args([]string{"a.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.16", "--kubelet-version-min", "1.24.17", "--from", slug+"=1.2.0", "--to", slug+"=1.3.0")...)
				requireSetAside(t, result, slug)
				if result.Exit != tc.exit {
					t.Fatalf("exit %d, want %d: %v", result.Exit, tc.exit, gapReasons(result.Report))
				}
			})
		})
	}
	_, err = scan(t, embedded, args([]string{"missing.yaml"}, "--to", slug+"x=1.3.0")...)
	var usageError *UsageError
	if !errors.As(err, &usageError) {
		t.Fatalf("a misspelled name: %v", err)
	}
}
