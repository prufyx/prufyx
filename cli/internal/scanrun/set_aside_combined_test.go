// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A scan configuration document among the inputs, which is not the file the
// scan reads with --config.
const otherConfigDoc = "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\ncurrent: {kubernetes: 1.29.6}\n"

// setAsideNames are the components the calls below set aside.
var setAsideNames = []string{"traefik", "linkerd"}

// withoutSetAside are the gaps that do not concern a component set aside.
func withoutSetAside(report scanreport.Report) []scanreport.Gap {
	var out []scanreport.Gap
	for _, gap := range report.Gaps {
		if !slices.Contains(setAsideNames, gap.Component) {
			out = append(out, gap)
		}
	}
	return out
}

// requireNothingChecked holds what a call that names only components set aside
// must give, with or without a knowledge database: an answer (never a failure
// of the database), UNKNOWN, and a gap that says which component was not
// checked and why.
func requireNothingChecked(t *testing.T, label string, result Result, err error, component, reason, want string) {
	t.Helper()
	if err != nil {
		var storeErr *StoreError
		t.Fatalf("%s: refused: %v (database failure %v)", label, err, errors.As(err, &storeErr))
	}
	report := result.Report
	if result.Exit != scanreport.ExitUnknown || report.Verdict != scanreport.VerdictUnknown {
		t.Fatalf("%s: exit %d verdict %s", label, result.Exit, report.Verdict)
	}
	if result.Exit == scanreport.ExitPass || report.Verdict == scanreport.VerdictPass {
		t.Fatalf("%s: PASS", label)
	}
	checkInvariants(t, report)
	found := false
	for _, gap := range report.Gaps {
		if gap.Reason == scanreport.ReasonProjectNotInKnowledge {
			t.Fatalf("%s: gap about the project the database was opened for: %+v", label, gap)
		}
		if gap.Component == component && gap.Reason == reason {
			found = true
			if !strings.Contains(gap.Detail, want) || gap.Action == "" {
				t.Fatalf("%s: gap does not say what is missing: %+v", label, gap)
			}
		}
	}
	if !found {
		t.Fatalf("%s: no %s gap for %s: %v", label, reason, component, gapReasons(report))
	}
	if len(report.Findings) != 0 || len(report.Passes) != 0 {
		t.Fatalf("%s: findings %d passes %d", label, len(report.Findings), len(report.Passes))
	}
}

// A Kubernetes version declared as the current one, with only a component set
// aside as the target, is the call the database check once failed on: the
// answer is the same as without a database. The same holds for edge versions
// of linkerd alone.
func TestScanSetAsideBesideKubernetesCurrentWithDatabase(t *testing.T) {
	t.Parallel()
	calls := []struct {
		name      string
		extra     []string
		component string
		reason    string
		want      string
	}{
		{"traefik target, kubernetes current", []string{"--from", "kubernetes=1.30.4", "--to", "traefik=3.8.2"},
			"traefik", scanreport.ReasonComponentNotCovered, "scan has no knowledge about traefik"},
		{"traefik both versions, kubernetes current", []string{"--from", "kubernetes=1.30.4", "--from", "traefik=3.8.1", "--to", "traefik=3.8.2"},
			"traefik", scanreport.ReasonComponentNotCovered, "from 3.8.1 to 3.8.2"},
		{"linkerd edge target, kubernetes current", []string{"--from", "kubernetes=1.30.4", "--to", "linkerd=edge-24.11.8"},
			"linkerd", scanreport.ReasonVersionSchemeUnsupported, "edge-24.11.8"},
		{"linkerd edge target alone", []string{"--to", "linkerd=edge-24.11.8"},
			"linkerd", scanreport.ReasonVersionSchemeUnsupported, "edge-24.11.8"},
		{"linkerd edge both versions", []string{"--from", "linkerd=edge-24.11.5", "--to", "linkerd=edge-24.11.8"},
			"linkerd", scanreport.ReasonVersionSchemeUnsupported, "edge-24.11."},
	}
	for _, call := range calls {
		_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
		embedded, embeddedErr := scan(t, nil, args(paths, call.extra...)...)
		requireNothingChecked(t, call.name+": embedded", embedded, embeddedErr, call.component, call.reason, call.want)
		for _, layout := range storeLayouts {
			fixture := newStoreFixture(t, layout)
			fixture.importPack(nil, "5")
			result, err := setAsideRun(t, fixture.store, call.extra)
			requireNothingChecked(t, call.name+": "+layout, result, err, call.component, call.reason, call.want)
			if !reflect.DeepEqual(result.Report.Gaps, embedded.Report.Gaps) || result.Exit != embedded.Exit {
				t.Fatalf("%s: %s: gaps %v exit %d, embedded gaps %v exit %d", call.name, layout,
					gapReasons(result.Report), result.Exit, gapReasons(embedded.Report), embedded.Exit)
			}
			if store := result.Report.Provenance.KnowledgeStore; store == nil || len(store.Projects) != 0 || len(store.UnreadableProjects) != 0 {
				t.Fatalf("%s: %s: provenance %+v", call.name, layout, store)
			}
			if result.KnowledgeAge != "" {
				t.Fatalf("%s: %s: age note %q", call.name, layout, result.KnowledgeAge)
			}
		}
	}
}

// A Kubernetes upgrade over no Kubernetes object is UNKNOWN with its own gap
// and nothing covered; a component set aside beside it adds its own gap and
// changes nothing of the Kubernetes answer. A patch step inside one line, or
// an edge version, of the component set aside does not become a pass.
func TestScanSetAsideBesideZeroKubernetesObjects(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	kube := []string{"--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4"}
	_, paths := files(t, map[string]string{"applyset.yaml": fooDoc})
	alone := mustScan(t, knowledge, args(paths, kube...)...)
	if alone.Exit != scanreport.ExitUnknown || len(noObjectGaps(alone.Report)) != 1 {
		t.Fatalf("control: exit %d gaps %v", alone.Exit, gapReasons(alone.Report))
	}
	asides := map[string][]string{
		"patch step": {"--from", "traefik=3.8.1", "--to", "traefik=3.8.2"},
		"target":     {"--to", "traefik=3.8.2"},
		"edge":       {"--to", "linkerd=edge-24.11.8"},
	}
	for name, aside := range asides {
		with := mustScan(t, knowledge, args(paths, append(slices.Clone(kube), aside...)...)...)
		if with.Exit != scanreport.ExitUnknown || with.Report.Verdict != scanreport.VerdictUnknown {
			t.Fatalf("%s: exit %d verdict %s", name, with.Exit, with.Report.Verdict)
		}
		if len(noObjectGaps(with.Report)) != 1 || len(with.Report.Gaps) != len(alone.Report.Gaps)+1 {
			t.Fatalf("%s: gaps %v", name, gapReasons(with.Report))
		}
		if !reflect.DeepEqual(withoutSetAside(with.Report), alone.Report.Gaps) {
			t.Fatalf("%s: the gaps of Kubernetes changed: %v vs %v", name, gapReasons(with.Report), gapReasons(alone.Report))
		}
		if len(with.Report.Passes) != 0 || len(with.Report.Findings) != 0 || len(patchSteps(with.Report)) != 0 {
			t.Fatalf("%s: passes %d findings %d patch steps %d", name, len(with.Report.Passes), len(with.Report.Findings), len(patchSteps(with.Report)))
		}
		for _, path := range with.Report.Paths {
			for _, hop := range path.Hops {
				if hop.Status == scanreport.HopCovered {
					t.Fatalf("%s: a hop of %s is covered over nothing: %+v", name, path.Component, hop)
				}
			}
		}
		if text := string(scanreport.Human(with.Report, scanreport.HumanOptions{})); strings.Contains(text, "PASS within") {
			t.Fatalf("%s: human text:\n%s", name, text)
		}
	}
}

// A patch step inside one reviewed line beside a component set aside: the
// patch step, its hop and the gap are those of the call without the component
// set aside, and the set-aside component's own patch step is no patch step.
func TestScanSetAsideBesidePatchStep(t *testing.T) {
	t.Parallel()
	att := patchAttestation()
	knowledge := newAttestedCRD(t, &att)
	docs := []string{settingsDoc, kafkaV1Doc}
	alone := crdScan(t, knowledge, docs, patchArgs...)
	for name, aside := range map[string][]string{
		"patch step": {"--from", "traefik=3.8.1", "--to", "traefik=3.8.2"},
		"target":     {"--to", "traefik=3.8.2"},
		"edge":       {"--to", "linkerd=edge-24.11.8"},
	} {
		with := crdScan(t, knowledge, docs, append(slices.Clone(patchArgs), aside...)...)
		requireNeverCovered(t, with)
		if with.Exit != scanreport.ExitUnknown || with.Report.Verdict != scanreport.VerdictUnknown {
			t.Fatalf("%s: exit %d verdict %s", name, with.Exit, with.Report.Verdict)
		}
		if !reflect.DeepEqual(patchSteps(with.Report), patchSteps(alone.Report)) || len(patchSteps(with.Report)) != 1 {
			t.Fatalf("%s: patch steps %+v, alone %+v", name, patchSteps(with.Report), patchSteps(alone.Report))
		}
		if !reflect.DeepEqual(strimziHop(t, with.Report), strimziHop(t, alone.Report)) {
			t.Fatalf("%s: strimzi hop changed: %+v vs %+v", name, strimziHop(t, with.Report), strimziHop(t, alone.Report))
		}
		if !reflect.DeepEqual(withoutSetAside(with.Report), alone.Report.Gaps) || len(with.Report.Gaps) != len(alone.Report.Gaps)+1 {
			t.Fatalf("%s: gaps %v vs %v", name, gapReasons(with.Report), gapReasons(alone.Report))
		}
		if len(with.Report.Passes) != 0 || len(with.Report.Findings) != 0 {
			t.Fatalf("%s: passes %d findings %d", name, len(with.Report.Passes), len(with.Report.Findings))
		}
	}
}

// A scan configuration document among the inputs is listed, and no longer
// hides the input: beside a component set aside the gap of the document and
// the gap of the component both stand, a blocked Kubernetes answer stays
// blocked, and a call whose only input is that document is answered, not
// refused as an input without documents.
func TestScanSetAsideBesideConfigDocument(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	kube := []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3"}
	aside := []string{"--from", "traefik=3.8.1", "--to", "traefik=3.8.2"}
	otherConfig := func(report scanreport.Report) int {
		n := 0
		for _, gap := range report.Gaps {
			if gap.Component == "input" && gap.Reason == scanreport.ReasonDocumentsNotEvaluated && strings.Contains(gap.Detail, "ScanConfig") {
				n++
			}
		}
		return n
	}
	for name, manifest := range map[string]string{"clean": cronjobV1, "blocked": cronjobV1beta1} {
		_, paths := files(t, map[string]string{"applyset.yaml": manifest, "other.yaml": otherConfigDoc})
		alone := mustScan(t, knowledge, args(paths, kube...)...)
		with := mustScan(t, knowledge, args(paths, append(slices.Clone(kube), aside...)...)...)
		requireSetAsideGap := func() {
			if _, found := listedGap(with.Report, "traefik"); !found {
				t.Fatalf("%s: no gap for traefik: %v", name, gapReasons(with.Report))
			}
		}
		requireSetAsideGap()
		if otherConfig(alone.Report) != 1 || otherConfig(with.Report) != 1 {
			t.Fatalf("%s: configuration document gaps: alone %d, with %d (%v)", name, otherConfig(alone.Report), otherConfig(with.Report), gapReasons(with.Report))
		}
		if !reflect.DeepEqual(withoutSetAside(with.Report), alone.Report.Gaps) {
			t.Fatalf("%s: gaps changed: %v vs %v", name, gapReasons(with.Report), gapReasons(alone.Report))
		}
		if !reflect.DeepEqual(with.Report.Findings, alone.Report.Findings) || !reflect.DeepEqual(with.Report.Omitted, alone.Report.Omitted) {
			t.Fatalf("%s: findings or omitted documents changed", name)
		}
		want := scanreport.ExitUnknown
		if name == "blocked" {
			want = scanreport.ExitBlocked
		}
		if with.Exit != want || alone.Exit != want {
			t.Fatalf("%s: exit %d (alone %d), want %d", name, with.Exit, alone.Exit, want)
		}
	}
	// The configuration document is the only input and the only name is set
	// aside: nothing was checked, and both gaps are in the answer.
	_, paths := files(t, map[string]string{"other.yaml": otherConfigDoc})
	result := mustScan(t, knowledge, args(paths, "--to", "traefik=3.8.2")...)
	requireSetAside(t, result, "traefik")
	if result.Exit != scanreport.ExitUnknown || otherConfig(result.Report) != 1 || len(result.Report.Omitted) != 1 {
		t.Fatalf("only input: exit %d gaps %v omitted %v", result.Exit, gapReasons(result.Report), result.Report.Omitted)
	}
}
