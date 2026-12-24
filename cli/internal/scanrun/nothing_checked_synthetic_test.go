// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanrun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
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
	wantNothingChecked(t, "values beside templated manifests", mustScan(t, knowledge, append(base, "--helm-values", values, "--helm-values-complete")...), false)
	wantNothingChecked(t, "templated manifests only", mustScan(t, knowledge, base...), true)
	wantNothingChecked(t, "no rule decided", valuesOnlyScan(t, knowledge), true)
}

// valuesOnlyScan scans the keda chart hop with one values file beside a
// manifest that cannot be read, so nothing but the values can count.
func valuesOnlyScan(t *testing.T, knowledge Knowledge, extra ...string) Result {
	t.Helper()
	dir := t.TempDir()
	manifest, values := filepath.Join(dir, "manifest.yaml"), filepath.Join(dir, "values.yaml")
	for path, content := range map[string]string{manifest: templatedDoc, values: "auth:\n  token: x\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return mustScan(t, knowledge, append([]string{manifest, "--now", testNow, "--chart", "keda=keda", "--from", "keda=2.15.0", "--to", "keda=2.16.0", "--helm-values", values}, extra...)...)
}

// TestNothingCheckedChartEveryRuleLeftOut: values are read and rules overlap
// the hop, but the trust policy leaves every one out.
func TestNothingCheckedChartEveryRuleLeftOut(t *testing.T) {
	knowledge := installCharts(t, baseChartEntries("mechanical"))
	result := valuesOnlyScan(t, knowledge, "--helm-values-complete", "--require-basis", "reviewed")
	if result.Report.TrustPolicy == nil || result.Report.TrustPolicy.ExcludedRules == 0 || len(result.Report.Passes) != 0 {
		t.Fatalf("fixture: %+v %+v", result.Report.TrustPolicy, result.Report.Passes)
	}
	wantNothingChecked(t, "all excluded", result, true)
}

// TestNothingCheckedChartDeclarationRuleOnly: a rule that reads only declared
// versions decides nothing about the values that were read.
func TestNothingCheckedChartDeclarationRuleOnly(t *testing.T) {
	kube := chartEntry(chartKubeID, "require_component_version", kedaChartSubject("2.15.0", "2.16.0"),
		`"dependency":{"side":"proposed","component":"pkg:github/kubernetes/kubernetes","comparison":"gte","version":"1.30.0"}`, "")
	knowledge := installCharts(t, []cncfcheck.Entry{kube})
	// A declared chart with a Kubernetes target also plans the Kubernetes
	// upgrade; over the unreadable manifest that checks nothing either.
	result := valuesOnlyScan(t, knowledge, "--to", "kubernetes=1.30.0")
	if len(result.Report.Passes) == 0 {
		t.Fatalf("fixture: the version rule did not pass: %v", gapReasons(result.Report))
	}
	wantNothingChecked(t, "version rule only", result, true)
}
