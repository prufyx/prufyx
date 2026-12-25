// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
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
	want := "prufyx: note: nothing of the input was checked, so --fail-on blocked keeps exit 11; only --fail-on none reports it as exit 0. Custom resources and chart values usually count only when declared complete (--resource-scope-complete, --helm-values-complete, or prufyx.yaml); declare only what is true"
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
	wantNothingChecked(t, "reviewed line, set not declared complete", crdScan(t, reviewed, []string{kafkaV1beta2Doc}, versions[:len(versions)-1]...), true)
}

// TestNothingCheckedStepUpstreamDoesNotAllow: on a step an upgrade order limit
// does not allow, no line review decides the custom resources, so they alone
// are nothing checked. The allowed step is the control.
func TestNothingCheckedStepUpstreamDoesNotAllow(t *testing.T) {
	t.Parallel()
	knowledge := embeddedKnowledge(t)
	_, paths := files(t, map[string]string{"db.yaml": "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: a, namespace: db}\n"})
	step := func(to string) Result {
		return mustScan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--resource-scope-complete",
			"--from", "mariadb-operator=0.34.0", "--to", "mariadb-operator="+to)...)
	}
	wantNothingChecked(t, "allowed step", step("0.35.0"), false)
	skipping := step("0.36.0")
	if skipping.Exit != scanreport.ExitUnknown {
		t.Fatalf("skipping step: exit %d, %v", skipping.Exit, gapReasons(skipping.Report))
	}
	wantNothingChecked(t, "skipping step", skipping, true)
}

// TestNothingCheckedCustomResourceTargetWithoutItsObjects: an empty set counts
// as complete and lets a line or a rule decide the pair, but no object of the
// input was evaluated, so nothing of the input was checked. Nor was it when
// the trust policy leaves every rule out.
func TestNothingCheckedCustomResourceTargetWithoutItsObjects(t *testing.T) {
	t.Parallel()
	att := crdLineAttestation(constraintengine.BasisMechanical)
	versions := []string{"--from", "strimzi=0.50.1", "--to", "strimzi=0.51.0", "--resource-scope-complete"}
	wantNothingChecked(t, "reviewed line, ConfigMap only", crdScan(t, newAttestedCRD(t, &att), []string{settingsDoc}, versions...), true)
	ruled := newAttestedCRD(t, nil, crdLineRule)
	wantNothingChecked(t, "rule, ConfigMap only", crdScan(t, ruled, []string{settingsDoc}, versions...), true)
	wantNothingChecked(t, "rule, its object", crdScan(t, ruled, []string{kafkaV1Doc}, versions...), false)
	wantNothingChecked(t, "every rule left out", crdScan(t, ruled, []string{kafkaV1Doc}, append(versions, "--require-basis", "empirical")...), true)
}

// TestNothingCheckedClientSideConfiguration: a file a client or a component
// reads from disk is no object of the cluster, so it alone is nothing checked.
func TestNothingCheckedClientSideConfiguration(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	for name, manifest := range map[string]string{
		"kustomization":         "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [a.yaml]\n",
		"kustomize component":   "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n",
		"kubeconfig":            "apiVersion: v1\nkind: Config\nclusters: []\n",
		"kubeadm configuration": "apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\n",
		"kubelet configuration": "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\n",
		"audit policy":          "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules: []\n",
		"egress selector":       "apiVersion: apiserver.k8s.io/v1beta1\nkind: EgressSelectorConfiguration\n",
		"client authentication": "apiVersion: client.authentication.k8s.io/v1\nkind: ExecCredential\n",
	} {
		_, paths := files(t, map[string]string{"kustomization.yaml": manifest})
		wantNothingChecked(t, name, mustScan(t, knowledge, args(paths, "--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4")...), true)
	}
}

// TestNothingCheckedNeedsPositiveEvidence: an object counts only when the
// served list of the target names it or a removal matched it. With no served
// list the manifests cannot be checked, and an object no list names (another
// tool's file) was not checked either.
func TestNothingCheckedNeedsPositiveEvidence(t *testing.T) {
	t.Parallel()
	listed := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	unlisted := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current", noServedList: true})
	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"
	for name, c := range map[string]struct {
		knowledge Knowledge
		manifest  string
		nothing   bool
	}{
		"listed object":                     {listed, configMap, false},
		"no served list":                    {unlisted, configMap, true},
		"group without a dot":               {listed, "apiVersion: skaffold/v4beta11\nkind: Config\n", true},
		"unlisted kind of a listed version": {listed, "apiVersion: v1\nkind: Nothing\nmetadata: {name: a}\n", true},
	} {
		_, paths := files(t, map[string]string{"applyset.yaml": c.manifest})
		wantNothingChecked(t, name, mustScan(t, c.knowledge, args(paths, "--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4")...), c.nothing)
	}
	// A matched removal is evidence without a served list. Its gap keeps the
	// exit code under every value, so only the field is judged.
	_, paths := files(t, map[string]string{"applyset.yaml": "apiVersion: batch/v1beta1\nkind: CronJob\nmetadata: {name: a}\n"})
	result := mustScan(t, unlisted, args(paths, "--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4")...)
	if result.Report.Summary.NothingChecked || !ReportHasNotServedGap(result.Report) {
		t.Errorf("removal matched: nothingChecked %v, gaps %v", result.Report.Summary.NothingChecked, gapReasons(result.Report))
	}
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
