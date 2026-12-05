// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// withdrawnCRDLines are the custom-resource version line reviews withdrawn
// because the extractor no longer supports them. Publishing one of them again
// means removing it here in the same change.
var withdrawnCRDLines = []struct {
	slug, component string
	lines           []string
}{
	{"cert-manager", "pkg:github/cert-manager/cert-manager", []string{"1.17", "1.18", "1.19", "1.20", "1.21"}},
	{"chaosblade-operator", "pkg:github/chaosblade-io/chaosblade-operator", []string{"1.5"}},
	{"cloudnativepg", "pkg:github/cloudnative-pg/cloudnative-pg", []string{"1.26", "1.27", "1.28", "1.29", "1.30"}},
	{"crossplane", "pkg:github/crossplane/crossplane", []string{"2.3", "2.4"}},
	{"istio", "pkg:github/istio/istio", []string{"1.27", "1.28", "1.29", "1.30", "1.31"}},
	{"gateway-api", "pkg:github/kubernetes-sigs/gateway-api", []string{"1.2", "1.3", "1.5"}},
	{"longhorn", "pkg:github/longhorn/longhorn", []string{"1.11", "1.12", "1.13"}},
	{"openkruise", "pkg:github/openkruise/kruise", []string{"1.5", "1.6", "1.7", "1.8", "1.9"}},
	{"vault-secrets-operator", "pkg:github/ricoberger/vault-secrets-operator", []string{"1.24", "1.25"}},
	{"rook", "pkg:github/rook/rook", []string{"1.17"}},
	{"strimzi", "pkg:github/strimzi/strimzi-kafka-operator", []string{"0.50", "0.51", "1.1", "1.2", "1.3"}},
	{"velero", "pkg:github/velero-io/velero", []string{"1.14", "1.15", "1.16", "1.17", "1.18"}},
}

// lineHop scans the upgrade from the first release of the minor line before
// line to the first release of line, over a complete set without custom
// resources: the input a quiet line review would pass.
func lineHop(t *testing.T, knowledge Knowledge, slug, line string) (Result, scanreport.Hop) {
	t.Helper()
	major, minor, ok := strings.Cut(line, ".")
	n, err := strconv.Atoi(minor)
	if !ok || err != nil || n < 1 {
		t.Fatalf("line %q", line)
	}
	_, paths := files(t, map[string]string{"settings.yaml": settingsDoc})
	result := mustScan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--resource-scope-complete",
		"--from", fmt.Sprintf("%s=%s.%d.0", slug, major, n-1), "--to", fmt.Sprintf("%s=%s.0", slug, line))...)
	for _, path := range result.Report.Paths {
		if path.Component == slug && len(path.Hops) == 1 {
			return result, path.Hops[0]
		}
	}
	t.Fatalf("%s %s: no single hop in %+v", slug, line, result.Report.Paths)
	return Result{}, scanreport.Hop{}
}

// An upgrade into a withdrawn line is UNKNOWN with the embedded knowledge:
// never PASS, no family result and no line review.
func TestScanWithdrawnCRDLinesAreUnknown(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.RFC3339, testNow)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, w := range withdrawnCRDLines {
		for _, line := range w.lines {
			total++
			if got := knowledge.AttestationsFor(w.component, line, lineattest.FamilyCustomResourceVersions, now); len(got) != 0 {
				t.Errorf("%s %s is reviewed: %+v", w.slug, line, got)
			}
			result, hop := lineHop(t, knowledge, w.slug, line)
			if result.Exit != 11 || result.Report.Verdict == scanreport.VerdictPass || result.Report.Verdict == scanreport.VerdictBlocked {
				t.Errorf("%s %s: exit %d verdict %s", w.slug, line, result.Exit, result.Report.Verdict)
			}
			if len(hop.Families) != 0 || hop.Attestation != nil || hop.Status == scanreport.HopCovered || hop.Status == scanreport.HopBlocked {
				t.Errorf("%s %s: hop %+v", w.slug, line, hop)
			}
			if human := string(scanreport.Human(result.Report, scanreport.HumanOptions{})); strings.Contains(human, "PASS within") {
				t.Errorf("%s %s: a scoped pass:\n%s", w.slug, line, human)
			}
		}
	}
	if total != 42 {
		t.Fatalf("%d withdrawn lines, want 42", total)
	}
	// The control: a line that is still reviewed is found and decided by the
	// same scan, so the checks above are not empty.
	if _, hop := lineHop(t, knowledge, "dapr", "1.15"); hop.Attestation == nil || len(hop.Families) != 1 || hop.Families[0].Status != scanreport.FamilyPass {
		t.Fatalf("control: hop %+v attestation %+v", hop, hop.Attestation)
	}
}
