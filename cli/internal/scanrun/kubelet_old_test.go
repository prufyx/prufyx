// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	threeBehind = "is three minors behind Kubernetes"
	notDeclared = "the lowest kubelet version is not declared"
)

func policyFindings(report scanreport.Report) []scanreport.Finding {
	var found []scanreport.Finding
	for _, finding := range report.Findings {
		if strings.HasPrefix(finding.RuleID, kubeletPolicyPrefix) {
			found = append(found, finding)
		}
	}
	return found
}

func minorVersion(minor int) string { return fmt.Sprintf("1.%d.0", minor) }

// TestScanKubeletPolicyOnEveryStep is the table of the steps no published skew
// rule covers: older than the limit blocks (three minors, two for a kubelet
// below 1.25), three behind is UNKNOWN because the policy says two things, no
// declaration is UNKNOWN, and only a kubelet inside both statements passes.
func TestScanKubeletPolicyOnEveryStep(t *testing.T) {
	t.Parallel()
	for to := 26; to <= 32; to++ {
		from := to - 1
		threeBehindExit := scanreport.ExitUnknown
		if to-3 < 25 {
			threeBehindExit = scanreport.ExitBlocked
		}
		for _, row := range []struct {
			name  string
			extra []string
			exit  int
		}{
			{"at current", []string{"--kubelet-version-min", minorVersion(from)}, scanreport.ExitPass},
			{"two behind the target", []string{"--kubelet-version-min", minorVersion(to - 2)}, scanreport.ExitPass},
			{"three behind the target", []string{"--kubelet-version-min", minorVersion(to - 3)}, threeBehindExit},
			{"four behind the target", []string{"--kubelet-version-min", minorVersion(to - 4)}, scanreport.ExitBlocked},
			{"not declared", nil, scanreport.ExitUnknown},
		} {
			t.Run(minorVersion(to)+" "+row.name, func(t *testing.T) {
				t.Parallel()
				result := stepScan(t, minorVersion(from), minorVersion(to), row.extra...)
				if result.Exit != row.exit {
					t.Fatalf("exit %d, want %d: gaps %v", result.Exit, row.exit, gapReasons(result.Report))
				}
				if got := len(policyFindings(result.Report)) == 1; got != (row.exit == scanreport.ExitBlocked) {
					t.Fatalf("findings %+v", result.Report.Findings)
				}
				if got := hasDetail(result.Report, threeBehind); got != (row.exit == scanreport.ExitUnknown && row.extra != nil) {
					t.Fatalf("edge gap %v: %v", got, gapReasons(result.Report))
				}
				if got := hasDetail(result.Report, notDeclared); got != (row.extra == nil) {
					t.Fatalf("declaration gap %v", got)
				}
				if got := slices.Contains(result.Report.Omissions, scanreport.OmissionNodeSkewDeclared); got != (row.extra != nil) {
					t.Fatalf("scope line says evaluated: %v", got)
				}
			})
		}
	}
}

// TestScanKubeletPolicyFinding pins what a block says and shows that the next
// step it gives passes.
func TestScanKubeletPolicyFinding(t *testing.T) {
	t.Parallel()
	result := stepScan(t, "1.31.0", "1.32.0", "--kubelet-version-min", "1.20.0")
	findings := policyFindings(result.Report)
	if result.Exit != scanreport.ExitBlocked || len(findings) != 1 {
		t.Fatalf("exit %d findings %+v", result.Exit, result.Report.Findings)
	}
	finding := findings[0]
	if finding.RuleID != "kubernetes.kubelet-version-skew.policy.1-32" ||
		finding.Fix != "Before this step (1.31.0 -> 1.32.0), upgrade kubelets to a version between 1.30.0 and 1.31.0, then scan again with the versions the nodes run." ||
		!strings.Contains(finding.Computed, "1.20.0") || len(finding.Citations) != 1 {
		t.Fatalf("finding %+v", finding)
	}
	for _, followed := range []string{"1.30.0", "1.31.0"} {
		if next := stepScan(t, "1.31.0", "1.32.0", "--kubelet-version-min", followed); next.Exit != scanreport.ExitPass {
			t.Fatalf("%s: exit %d gaps %v", followed, next.Exit, gapReasons(next.Report))
		}
	}
}

// TestScanKubeletPolicyFirstRaise: over a span the answer names the first step
// at which the kubelets have to be raised and to what, and following it leaves
// that step without a kubelet block or gap.
func TestScanKubeletPolicyFirstRaise(t *testing.T) {
	t.Parallel()
	// heldHop is the first hop a kubelet gap or finding holds back, or 0.
	heldHop := func(report scanreport.Report) int {
		for _, path := range report.Paths {
			for _, hop := range path.Hops {
				held := func(ref *scanreport.HopRef) bool { return ref != nil && ref.Index == hop.Index }
				if slices.ContainsFunc(report.Gaps, func(g scanreport.Gap) bool { return held(g.Hop) && strings.Contains(g.Detail, "kubelet") }) ||
					slices.ContainsFunc(policyFindings(report), func(f scanreport.Finding) bool { return held(&f.Hop) }) {
					return hop.Index
				}
			}
		}
		return 0
	}
	for _, row := range []struct {
		name, from, to, kubelet, says, raised string
	}{
		{
			"1.25, met at three behind", "1.25.0", "1.32.0", "1.25.0",
			"raise the kubelets to 1.26.0 or newer (never newer than the control plane) before the step to 1.28", "1.26.0",
		},
		{
			"below 1.25, two minor limit", "1.23.0", "1.28.0", "1.23.0",
			"upgrade kubelets to a version between 1.24.0 and 1.25", "1.24.0",
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			result := stepScan(t, row.from, row.to, "--kubelet-version-min", row.kubelet)
			var messages []string
			for _, gap := range result.Report.Gaps {
				messages = append(messages, gap.Detail+" - "+gap.Action)
			}
			for _, finding := range result.Report.Findings {
				messages = append(messages, finding.Fix)
			}
			if !slices.ContainsFunc(messages, func(m string) bool { return strings.Contains(m, row.says) }) {
				t.Fatalf("no %q in %q", row.says, messages)
			}
			before := heldHop(result.Report)
			after := heldHop(stepScan(t, row.from, row.to, "--kubelet-version-min", row.raised).Report)
			if before != 3 || after != 0 && after <= before {
				t.Fatalf("first held hop %d, after following the advice %d", before, after)
			}
		})
	}
}

// TestScanKubeletPolicyOverSpans: every single step counts.
func TestScanKubeletPolicyOverSpans(t *testing.T) {
	t.Parallel()
	for _, row := range []struct {
		kubelet string
		exit    int
	}{
		{"1.20.0", scanreport.ExitBlocked},
		{"1.22.0", scanreport.ExitBlocked},
		{"1.25.0", scanreport.ExitBlocked},
		// Newer than the current control plane, and too old for the last hop.
		{"1.28.0", scanreport.ExitBlocked},
		// Newer than the current control plane, three behind the last hop.
		{"1.29.0", scanreport.ExitUnknown},
		{"", scanreport.ExitUnknown},
	} {
		t.Run("1.25 to 1.32 kubelet "+row.kubelet, func(t *testing.T) {
			t.Parallel()
			var extra []string
			if row.kubelet != "" {
				extra = []string{"--kubelet-version-min", row.kubelet}
			}
			result := stepScan(t, "1.25.0", "1.32.0", extra...)
			if result.Exit != row.exit {
				t.Fatalf("exit %d, want %d: gaps %v", result.Exit, row.exit, gapReasons(result.Report))
			}
			for _, path := range result.Report.Paths {
				last := path.Hops[len(path.Hops)-1]
				if last.Status == scanreport.HopCovered {
					t.Fatalf("last hop %s", last.Status)
				}
				if path.Jump == nil || path.Jump.Hops[len(path.Jump.Hops)-1].Status == scanreport.JumpHopPass {
					t.Fatalf("jump %+v", path.Jump)
				}
			}
		})
	}
}

// TestScanKubeletPolicyOtherShapes: patch steps, an older major, a mixed fleet,
// another distribution and the steps the published rules cover.
func TestScanKubeletPolicyOtherShapes(t *testing.T) {
	t.Parallel()
	for _, row := range []struct {
		name, from, to string
		extra          []string
		exit           int
	}{
		{"patch step below 1.33", "1.32.0", "1.32.5", []string{"--kubelet-version-min", "1.28.0"}, scanreport.ExitBlocked},
		{"patch step above 1.33", "1.35.0", "1.35.2", []string{"--kubelet-version-min", "1.31.0"}, scanreport.ExitBlocked},
		{"older major", "1.31.0", "1.32.0", []string{"--kubelet-version-min", "0.31.0"}, scanreport.ExitBlocked},
		{"mixed fleet", "1.31.0", "1.32.0", []string{"--kubelet-version-min", "1.28.0", "--kubelet-version-max", "1.31.0"}, scanreport.ExitBlocked},
		{"three behind where a rule passes it", "1.32.0", "1.33.0", []string{"--kubelet-version-min", "1.30.0"}, scanreport.ExitUnknown},
		{"two behind where a rule passes it", "1.32.0", "1.33.0", []string{"--kubelet-version-min", "1.31.0"}, scanreport.ExitPass},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			result := stepScan(t, row.from, row.to, row.extra...)
			if result.Exit != row.exit {
				t.Fatalf("exit %d, want %d: gaps %v", result.Exit, row.exit, gapReasons(result.Report))
			}
		})
	}
	t.Run("a published block gets no second finding", func(t *testing.T) {
		t.Parallel()
		result := stepScan(t, "1.32.0", "1.33.0", "--kubelet-version-min", "1.29.0")
		if result.Exit != scanreport.ExitBlocked || len(policyFindings(result.Report)) != 0 || len(result.Report.Findings) != 1 {
			t.Fatalf("exit %d findings %+v", result.Exit, result.Report.Findings)
		}
	})
	t.Run("other distribution", func(t *testing.T) {
		t.Parallel()
		embedded, err := LoadEmbedded()
		if err != nil {
			t.Fatal(err)
		}
		command := append(append([]string{}, kubeletManifest(t)...), "--distribution", "custom_build", "--resource-scope-complete", "--target-api-apply-required",
			"--now", testNow, "--from", "kubernetes=1.31.0", "--to", "kubernetes=1.32.0", "--kubelet-version-min", "1.20.0")
		result := mustScan(t, embedded, command...)
		if result.Exit != scanreport.ExitUnknown || !hasDetail(result.Report, "is too old for Kubernetes") {
			t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
		}
		if slices.Contains(result.Report.Omissions, scanreport.OmissionNodeSkewDeclared) {
			t.Fatal("scope line says evaluated though nothing was compared")
		}
		// The jump of a span says the same as the scope limit.
		command[len(command)-3] = "kubernetes=1.34.0"
		span := mustScan(t, embedded, command...)
		for _, path := range span.Report.Paths {
			if path.Jump == nil || strings.Contains(path.Jump.Scope, "was checked") || !strings.Contains(path.Jump.Scope, "kubelet skew not checked") {
				t.Fatalf("jump %+v", path.Jump)
			}
		}
		if len(span.Report.Paths) == 0 {
			t.Fatal("no path")
		}
	})
}
