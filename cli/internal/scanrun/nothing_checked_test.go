// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const templatedDoc = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n{{- if .Values.x }}\ndata: {}\n{{- end }}\n"

// TestFailOnNothingChecked: a scan that checked nothing of the input keeps
// exit 11 under blocked, with a note that says so; only none passes it. A
// decided blocker keeps the codes it had.
func TestFailOnNothingChecked(t *testing.T) {
	t.Parallel()
	const (
		pass, blocked, unknown = scanreport.ExitPass, scanreport.ExitBlocked, scanreport.ExitUnknown
	)
	report := scanreport.Report{Verdict: "UNKNOWN", Summary: scanreport.Summary{NothingChecked: true}}
	for _, c := range []struct {
		failOn                 string
		onPass, onBlock, onUnk int
	}{
		{FailOnUnknown, pass, blocked, unknown},
		{FailOnBlocked, pass, blocked, unknown},
		{FailOnNone, pass, pass, pass},
	} {
		request := Request{FailOn: c.failOn}
		for verdict, want := range map[int]int{pass: c.onPass, blocked: c.onBlock, unknown: c.onUnk} {
			if got := request.ExitCode(report, verdict); got != want {
				t.Errorf("%s: verdict exit %d mapped to %d, want %d", c.failOn, verdict, got, want)
			}
		}
	}
	want := "prufyx: note: nothing of the input was read or checked, so --fail-on blocked keeps exit 11; only --fail-on none reports it as exit 0"
	if note := (Request{FailOn: FailOnBlocked}).ExitNote(report, unknown); note != want {
		t.Errorf("note %q", note)
	}
	for name, c := range map[string]struct {
		failOn  string
		verdict int
	}{"default": {FailOnUnknown, unknown}, "blocker": {FailOnBlocked, blocked}} {
		if note := (Request{FailOn: c.failOn}).ExitNote(report, c.verdict); note != "" {
			t.Errorf("%s: note %q", name, note)
		}
	}
}

func wantNothingChecked(t *testing.T, name string, result Result, want bool) {
	t.Helper()
	if result.Report.Summary.NothingChecked != want {
		t.Errorf("%s: nothingChecked %v, want %v (%s, %v)", name, !want, want, result.Report.Headline, gapReasons(result.Report))
	}
	code := scanreport.ExitPass
	if want {
		code = scanreport.ExitUnknown
	}
	if result.Exit == scanreport.ExitUnknown {
		if got := (Request{FailOn: FailOnBlocked}).ExitCode(result.Report, result.Exit); got != code {
			t.Errorf("%s: --fail-on blocked exit %d, want %d", name, got, code)
		}
	}
}

// TestNothingCheckedCustomResources: a custom-resource set is checked when a
// reviewed line or rule decided it over documents that were read.
func TestNothingCheckedCustomResources(t *testing.T) {
	t.Parallel()
	att := crdLineAttestation(constraintengine.BasisMechanical)
	reviewed := newAttestedCRD(t, &att)
	versions := []string{"--from", "strimzi=0.50.1", "--to", "strimzi=0.51.0", "--resource-scope-complete"}
	wantNothingChecked(t, "reviewed line", crdScan(t, reviewed, []string{kafkaV1beta2Doc}, versions...), false)
	wantNothingChecked(t, "reviewed line, templated input", crdScan(t, reviewed, []string{templatedDoc}, versions...), true)
	none := newAttestedCRD(t, nil)
	wantNothingChecked(t, "no rule and no review", crdScan(t, none, []string{kafkaV1beta2Doc}, versions...), true)
}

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

// TestNothingCheckedChartWithoutRules: values are read, but the knowledge has
// no rule for the chart, so nothing was checked.
func TestNothingCheckedChartWithoutRules(t *testing.T) {
	t.Parallel()
	dir := helmDir(t, map[string]string{"values.yaml": "image: {tag: x}\n"})
	result := mustScan(t, embeddedKnowledge(t), filepath.Join(dir, "manifest.yaml"), "--now", testNow, "--chart", "keda=keda", "--from", "keda=2.15.0", "--to", "keda=2.16.0",
		"--helm-values", filepath.Join(dir, "values.yaml"))
	wantNothingChecked(t, "no chart rule", result, true)
}
