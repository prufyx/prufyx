// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

func kubernetesNativeAPIArgs(path, from, to, format string, extra ...string) []string {
	args := []string{"check", "cncf", "--project", "kubernetes", "--native-resource", path, "--from", from, "--to", to, "--distribution", "official_upstream", "--target-api-apply-required", "--resource-scope-complete", "--now", supersedeids.ClockString(), "--format", format}
	return append(args, extra...)
}

// A resource at an API version the target does not serve is never a pass on
// the native route, whatever the output format.
func TestKubernetesNativeResource_RemovedOrUnservedAPIIsUnknown(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, raw, from, to string
	}{
		{"Ingress extensions/v1beta1 1.25 to 1.26", `{"apiVersion":"extensions/v1beta1","kind":"Ingress","metadata":{"name":"a"}}`, "1.25.0", "1.26.0"},
		{"CronJob batch/v1beta1 1.25 to 1.26", `{"apiVersion":"batch/v1beta1","kind":"CronJob","metadata":{"name":"a"}}`, "1.25.0", "1.26.0"},
		{"ClusterCIDR v1alpha1 1.28 to 1.29", `{"apiVersion":"networking.k8s.io/v1alpha1","kind":"ClusterCIDR","metadata":{"name":"a"}}`, "1.28.0", "1.29.0"},
		{"made-up apps/v1beta9", `{"apiVersion":"apps/v1beta9","kind":"Deployment","metadata":{"name":"a"}}`, "1.25.0", "1.26.0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeCNCFFile(t, "kubernetes.json", []byte(test.raw), 0o600)
			for _, format := range []string{"human", "json"} {
				for _, strict := range []bool{false, true} {
					var extra []string
					want := ExitUnknown
					if strict {
						extra = []string{"--strict-exit"}
					}
					code, stdout, stderr := runCNCFCLI(t, kubernetesNativeAPIArgs(path, test.from, test.to, format, extra...)...)
					if code != want || strings.Contains(stdout, "PASS") && format == "human" {
						t.Fatalf("%s strict=%v: code=%d stdout=%q stderr=%q", format, strict, code, stdout, stderr)
					}
					if format == "human" && !strings.HasPrefix(stdout, "UNKNOWN") {
						t.Fatalf("headline not UNKNOWN: %q", stdout)
					}
					if format == "json" && !strings.Contains(stdout, `"apiVersionGaps"`) {
						t.Fatalf("json lacks apiVersionGaps: %q", stdout)
					}
				}
			}
		})
	}
}

// Control: a served apps/v1 Deployment has no API gap. The answer is UNKNOWN
// only because the route takes no kubelet version.
func TestKubernetesNativeResource_ServedAPIHasNoAPIGap(t *testing.T) {
	t.Parallel()
	path := writeCNCFFile(t, "kubernetes.json", []byte(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"a"}}`), 0o600)
	code, stdout, stderr := runCNCFCLI(t, kubernetesNativeAPIArgs(path, "1.31.0", "1.32.0", "human")...)
	if code != ExitUnknown || !strings.HasPrefix(stdout, "UNKNOWN") || !strings.Contains(stdout, nativeKubeletNote) || !strings.Contains(stdout, "passed; this is not a pass") || strings.Contains(stdout, "not shown served") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestKubernetesNativeResource_ShapesOfInput(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, raw string
		want      int
		gap       string
	}{
		{"multi-document with one removed", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: a\n---\napiVersion: extensions/v1beta1\nkind: Ingress\nmetadata:\n  name: b\n", ExitUnknown, "extensions/v1beta1 Ingress"},
		{"List with one removed", `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"a"}},{"apiVersion":"batch/v1beta1","kind":"CronJob","metadata":{"name":"b"}}]}`, ExitUnknown, "batch/v1beta1 CronJob"},
		// A row whose gap is the kubelet note has no API gap: its rules pass and
		// only the missing kubelet version keeps it UNKNOWN.
		{"List all served", `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"a"}},{"apiVersion":"v1","kind":"Service","metadata":{"name":"b"}}]}`, ExitUnknown, nativeKubeletNote},
		// This case expected exit 0 before. A custom resource alone leaves no
		// object of the Kubernetes API groups to evaluate, so the pass was a
		// pass over nothing: nothing evaluated is UNKNOWN (exit 11), the same
		// rule as scan.
		{"custom resource alone is unknown", `{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"a"}}`, ExitUnknown, noObjectsStep},
		{"custom resources in a List are unknown", `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"a"}},{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"b"}}]}`, ExitUnknown, noObjectsStep},
		{"custom resource beside a Deployment has no API gap", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: a\n---\napiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: b\n", ExitUnknown, nativeKubeletNote},
		{"uppercase group", `{"apiVersion":"Extensions/v1beta1","kind":"Ingress","metadata":{"name":"a"}}`, ExitUnknown, ""},
		{"whitespace group", `{"apiVersion":" extensions/v1beta1","kind":"Ingress","metadata":{"name":"a"}}`, ExitUnknown, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeCNCFFile(t, "kubernetes.json", []byte(test.raw), 0o600)
			if !strings.HasPrefix(test.raw, "{") {
				path = writeCNCFFile(t, "kubernetes.yaml", []byte(test.raw), 0o600)
			}
			code, stdout, stderr := runCNCFCLI(t, kubernetesNativeAPIArgs(path, "1.31.0", "1.32.0", "human")...)
			noAPIGap := test.gap == nativeKubeletNote
			if code != test.want || (test.gap != "" && !strings.Contains(stdout, test.gap)) || (noAPIGap && (!strings.Contains(stdout, "passed; this is not a pass") || strings.Contains(stdout, "not shown served"))) {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		})
	}
}

const noObjectsStep = "no object of the Kubernetes API groups in the input; add the manifests of your workloads"

// A custom resource alone is UNKNOWN in every format, with and without
// --strict-exit: no PASS line is listed, also with --show-passes, and the
// JSON report names the next step beside its unchanged claims.
func TestKubernetesNativeResource_NothingEvaluated(t *testing.T) {
	t.Parallel()
	path := writeCNCFFile(t, "kubernetes.json", []byte(`{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"a"}}`), 0o600)
	for _, extra := range [][]string{nil, {"--strict-exit"}, {"--show-passes"}, {"-v", "--show-passes"}} {
		code, stdout, stderr := runCNCFCLI(t, kubernetesNativeAPIArgs(path, "1.31.0", "1.32.0", "human", extra...)...)
		if code != ExitUnknown || !strings.HasPrefix(stdout, "UNKNOWN") || !strings.Contains(stdout, "Nothing was checked for Kubernetes") || !strings.Contains(stdout, noObjectsStep) || strings.Contains(stdout, "PASS") {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", extra, code, stdout, stderr)
		}
	}
	code, stdout, stderr := runCNCFCLI(t, kubernetesNativeAPIArgs(path, "1.31.0", "1.32.0", "json")...)
	if code != ExitUnknown || !strings.Contains(stdout, `"apiVersionGaps":["`+noObjectsStep+`"]`) {
		t.Fatalf("json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

// A custom resource alone that already exits non-zero for another reason
// still names the next step and lists and counts no PASS; the exit code is
// the one it had.
func TestKubernetesNativeResource_NothingEvaluatedBesideAnotherReason(t *testing.T) {
	t.Parallel()
	path := writeCNCFFile(t, "kubernetes.json", []byte(`{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"a"}}`), 0o600)
	passed := regexp.MustCompile(`[1-9][0-9]* passed|(?m)^\s*PASS`)
	for name, test := range map[string]struct {
		from, to string
		extra    []string
	}{
		"pre-release target":           {"1.31.0", "1.32.0-rc.1", nil},
		"pre-release target, 1.25":     {"1.24.0", "1.25.0-rc.1", nil},
		"basis mechanical":             {"1.24.0", "1.25.0", []string{"--require-basis", "mechanical"}},
		"basis reviewed":               {"1.24.0", "1.25.0", []string{"--require-basis", "reviewed"}},
		"basis mechanical, 1.32":       {"1.31.0", "1.32.0", []string{"--require-basis", "mechanical"}},
		"basis reviewed, 1.32":         {"1.31.0", "1.32.0", []string{"--require-basis", "reviewed"}},
		"pair across several releases": {"1.24.0", "1.32.0", nil},
	} {
		t.Run(name, func(t *testing.T) {
			extra := append([]string{"--show-passes"}, test.extra...)
			code, stdout, stderr := runCNCFCLI(t, kubernetesNativeAPIArgs(path, test.from, test.to, "human", extra...)...)
			if code != ExitUnknown || !strings.Contains(stdout, noObjectsStep) || passed.MatchString(stdout) {
				t.Errorf("human: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			code, stdout, stderr = runCNCFCLI(t, kubernetesNativeAPIArgs(path, test.from, test.to, "json", test.extra...)...)
			if code != ExitUnknown || !strings.Contains(stdout, `"apiVersionGaps":["`+noObjectsStep+`"]`) {
				t.Errorf("json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		})
	}
}

// The store and replay routes add the next step whatever the exit code, and
// leave the exit code as it is.
func TestKubernetesNativeResource_StoreRouteNothingEvaluated(t *testing.T) {
	t.Parallel()
	report := []byte(`{"knowledge":{"evaluatedAt":"` + supersedeids.Clock().Format(time.RFC3339) + `"}}`)
	gate := func(evaluatedAt time.Time) []string {
		return kubernetesNativeAPIGaps(cncfcheck.TrustPolicy{}, []byte(`{"apiVersion":"example.com/v1","kind":"Widget"}`), "1.32.0", evaluatedAt)
	}
	for in, want := range map[int]int{ExitOK: ExitUnknown, ExitUnknown: ExitUnknown, ExitBlocked: ExitBlocked} {
		exit, gaps := gateExit(gate, in, report)
		if exit != want || len(gaps) != 1 || gaps[0] != noObjectsStep {
			t.Errorf("exit %d: got %d %q, want %d", in, exit, gaps, want)
		}
	}
}

// The store and replay routes gate a pass at the report's own evaluation
// time (never the wall clock) and print the same UNKNOWN block and JSON member.
func TestKubernetesNativeResource_StoreRouteGate(t *testing.T) {
	t.Parallel()
	at := supersedeids.Clock().Format(time.RFC3339)
	report := []byte(`{"knowledge":{"evaluatedAt":"` + at + `"}}`)
	gateFor := func(raw string) apiGate {
		return func(evaluatedAt time.Time) []string {
			return kubernetesNativeAPIGaps(cncfcheck.TrustPolicy{}, []byte(raw), "1.32.0", evaluatedAt)
		}
	}
	removed := gateFor(`{"apiVersion":"extensions/v1beta1","kind":"Ingress"}`)
	exit, gaps := gateExit(removed, ExitOK, report)
	if exit != ExitUnknown || len(gaps) != 1 {
		t.Fatalf("exit=%d gaps=%q", exit, gaps)
	}
	if exit, gaps = gateExit(removed, ExitBlocked, report); exit != ExitBlocked || gaps != nil {
		t.Fatalf("blocked changed: %d %q", exit, gaps)
	}
	if exit, _ = gateExit(nil, ExitOK, report); exit != ExitOK {
		t.Fatalf("nil gate changed exit: %d", exit)
	}
	served := gateFor(`{"apiVersion":"apps/v1","kind":"Deployment"}`)
	// The wall clock is long past the list's validity; the replay still
	// judges at the report's evaluation time and stays the same.
	if exit, gaps = gateExit(served, ExitOK, report); exit != ExitOK || gaps != nil {
		t.Fatalf("served object gated: %d %q", exit, gaps)
	}
	// A report without a readable evaluation time is never a pass.
	if exit, _ = gateExit(served, ExitOK, []byte(`{}`)); exit != ExitUnknown {
		t.Fatalf("unreadable clock exit=%d", exit)
	}
	head := strings.Join(apiGapHeadline(gaps2(removed, report)), "\n")
	if !strings.HasPrefix(head, "UNKNOWN") || !strings.Contains(head, "extensions/v1beta1 Ingress") {
		t.Fatalf("headline=%q", head)
	}
	spliced, err := spliceAPIVersionGaps([]byte("{\"a\":1}\n"), gaps2(removed, report))
	if err != nil || !strings.Contains(string(spliced), `"apiVersionGaps":["extensions/v1beta1 Ingress`) {
		t.Fatalf("spliced=%q err=%v", spliced, err)
	}
}

func gaps2(gate apiGate, report []byte) []string {
	_, gaps := gateExit(gate, ExitOK, report)
	return gaps
}

// The store route with the synthetic fixture knowledge holds no Kubernetes
// rule, so it is UNKNOWN before the gate; the route must still run the gate.
func TestKubernetesNativeResource_StoreRouteCLI(t *testing.T) {
	t.Parallel()
	fixture := makeExternalCLIFixture(t)
	raw := []byte(`{"apiVersion":"extensions/v1beta1","kind":"Ingress","metadata":{"name":"a"}}`)
	path := writeCNCFFile(t, "kubernetes.json", raw, 0o600)
	for _, format := range []string{"human", "json"} {
		args := []string{"check", "cncf", "--project", "kubernetes", "--native-resource", path, "--native-resource-digest", cncfDigest(raw),
			"--from", "1.25.0", "--to", "1.26.0", "--distribution", "official_upstream", "--target-api-apply-required", "--resource-scope-complete",
			"--knowledge-db", fixture.store, "--knowledge-revision", "1", "--knowledge-bundle-digest", fixture.manifest.Revisions[0].BundleDigest,
			"--knowledge-trust-receipt-digest", fixture.receipt1.TrustReceiptDigest, "--format", format}
		code, stdout, stderr := runCNCFCLI(t, args...)
		wantStderr := ""
		if format == "json" {
			wantStderr = nativeStderr(ExitUnknown)
		}
		if code != ExitUnknown || strings.Contains(stdout, "PASS") || stderr != wantStderr || format == "human" && !strings.Contains(stdout, nativeKubeletNote) {
			t.Fatalf("%s code=%d stdout=%q stderr=%q", format, code, stdout, stderr)
		}
	}
}
