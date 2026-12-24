// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanrun

import (
	"os"
	"path/filepath"
	"testing"
)

// TestNothingCheckedCharts: a declared chart hop is checked when values were
// read and a chart rule ran over them; manifests beside it are not evaluated
// by that route.
func TestNothingCheckedCharts(t *testing.T) {
	knowledge := installCharts(t, baseChartEntries(""))
	wantNothingChecked(t, "values", chartScan(t, knowledge, []string{"auth:\n  token: x\n"}, "--helm-values-complete", "--to", "kubernetes=1.31.0"), false)
	wantNothingChecked(t, "no values", chartScan(t, knowledge, nil), true)

	dir := t.TempDir()
	manifest, values := filepath.Join(dir, "manifest.yaml"), filepath.Join(dir, "values.yaml")
	for path, content := range map[string]string{manifest: templatedDoc, values: "auth:\n  token: x\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := []string{manifest, "--now", testNow, "--chart", "keda=keda", "--from", "keda=2.15.0", "--to", "keda=2.16.0"}
	wantNothingChecked(t, "values beside templated manifests", mustScan(t, knowledge, append(base, "--helm-values", values)...), false)
	wantNothingChecked(t, "templated manifests only", mustScan(t, knowledge, base...), true)
}
