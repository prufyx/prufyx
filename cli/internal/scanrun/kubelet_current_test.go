// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const newerThanCurrent = "is newer than the current Kubernetes"

// stepScan runs one scan of a ConfigMap over the embedded knowledge with
// complete upstream declarations, from and to being exact versions.
func stepScan(t *testing.T, from, to string, extra ...string) Result {
	t.Helper()
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	return mustScan(t, embedded, args(kubeletManifest(t), append([]string{"--from", "kubernetes=" + from, "--to", "kubernetes=" + to, "--show-passes"}, extra...)...)...)
}

func skewPasses(report scanreport.Report) []string {
	var found []string
	for _, pass := range report.Passes {
		if strings.HasPrefix(pass.RuleID, "kubernetes.kubelet-version-skew.") {
			found = append(found, pass.RuleID)
		}
	}
	return found
}

// TestScanKubeletAgainstCurrentControlPlane: a kubelet must not be newer than
// the control plane that runs now, so a declaration above the --from minor is
// never a pass, whatever the target allows.
func TestScanKubeletAgainstCurrentControlPlane(t *testing.T) {
	t.Parallel()
	for from := 32; from <= 36; from++ {
		to := from + 1
		version := func(minor int) string { return fmt.Sprintf("1.%d.0", minor) }
		rows := []struct {
			name  string
			extra []string
			exit  int
			ahead bool
		}{
			{"kubelet at current", []string{"--kubelet-version-min", version(from)}, scanreport.ExitPass, false},
			{"newer patch of the current minor", []string{"--kubelet-version-min", fmt.Sprintf("1.%d.9", from)}, scanreport.ExitPass, false},
			{"kubelet newer than current", []string{"--kubelet-version-min", version(to)}, scanreport.ExitUnknown, true},
			{"maximum newer than current", []string{"--kubelet-version-min", version(from), "--kubelet-version-max", version(to)}, scanreport.ExitUnknown, true},
			{"maximum at current", []string{"--kubelet-version-min", version(from - 1), "--kubelet-version-max", version(from)}, scanreport.ExitPass, false},
			{"newer than target", []string{"--kubelet-version-min", version(to + 1)}, scanreport.ExitBlocked, true},
			{"too old", []string{"--kubelet-version-min", version(to - 4)}, scanreport.ExitBlocked, false},
			{"not declared", nil, scanreport.ExitUnknown, false},
		}
		for _, row := range rows {
			t.Run(fmt.Sprintf("%s to %s %s", version(from), version(to), row.name), func(t *testing.T) {
				t.Parallel()
				result := stepScan(t, version(from), version(to), row.extra...)
				if result.Exit != row.exit {
					t.Fatalf("exit %d, want %d: gaps %v", result.Exit, row.exit, gapReasons(result.Report))
				}
				if got := hasDetail(result.Report, newerThanCurrent); got != row.ahead {
					t.Fatalf("newer-than-current gap %v, want %v", got, row.ahead)
				}
				if passes := skewPasses(result.Report); row.ahead && len(passes) != 0 {
					t.Fatalf("skew rules listed as passed: %v", passes)
				}
			})
		}
	}
}

// TestScanKubeletAheadNamesVersionsAndNextStep pins the sentence.
func TestScanKubeletAheadNamesVersionsAndNextStep(t *testing.T) {
	t.Parallel()
	result := stepScan(t, "1.32.0", "1.33.0", "--kubelet-version-min", "1.32.0", "--kubelet-version-max", "1.33.0")
	for _, gap := range result.Report.Gaps {
		if !strings.Contains(gap.Detail, newerThanCurrent) {
			continue
		}
		if gap.Reason != scanreport.ReasonDeclarationMismatch ||
			gap.Detail != "declared kubelet 1.33.0 is newer than the current Kubernetes 1.32.0; a kubelet must never be newer" ||
			gap.Action != "declare what runs now; if a node really runs 1.33.0, it is already outside the supported skew: check it by hand before the upgrade" {
			t.Fatalf("gap %+v", gap)
		}
		return
	}
	t.Fatalf("no gap: %v", gapReasons(result.Report))
}

// TestScanKubeletAheadOnAStepWithoutSkewRules: the check does not depend on a
// published rule, so a step without one is not a pass either.
func TestScanKubeletAheadOnAStepWithoutSkewRules(t *testing.T) {
	t.Parallel()
	for _, step := range [][2]string{{"1.29.0", "1.30.0"}, {"1.30.0", "1.31.0"}, {"1.31.0", "1.32.0"}} {
		result := stepScan(t, step[0], step[1], "--kubelet-version-min", step[1])
		if result.Exit == scanreport.ExitPass || !hasDetail(result.Report, newerThanCurrent) {
			t.Fatalf("%v: exit %d gaps %v", step, result.Exit, gapReasons(result.Report))
		}
	}
}

func TestScanKubeletAheadOverSeveralHops(t *testing.T) {
	t.Parallel()
	for _, row := range []struct {
		name  string
		extra []string
		exit  int
	}{
		{"newer than target", []string{"--kubelet-version-min", "1.38.0"}, scanreport.ExitBlocked},
		{"too old for the last hops", []string{"--kubelet-version-min", "1.33.0"}, scanreport.ExitBlocked},
		{"at target", []string{"--kubelet-version-min", "1.37.0"}, scanreport.ExitBlocked},
		{"at current", []string{"--kubelet-version-min", "1.32.0"}, scanreport.ExitBlocked},
		{"not declared", nil, scanreport.ExitUnknown},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			result := stepScan(t, "1.32.0", "1.37.0", row.extra...)
			if result.Exit != row.exit {
				t.Fatalf("exit %d, want %d", result.Exit, row.exit)
			}
		})
	}
	// A span short enough for one kubelet version: no hop of the path is a
	// pass when that version is newer than the current control plane.
	result := stepScan(t, "1.32.0", "1.35.0", "--kubelet-version-min", "1.33.0")
	if result.Exit == scanreport.ExitPass || !hasDetail(result.Report, newerThanCurrent) {
		t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
	}
	for _, path := range result.Report.Paths {
		if path.Jump == nil {
			t.Fatal("no jump")
		}
		for _, hop := range path.Jump.Hops {
			if hop.Status == scanreport.JumpHopPass {
				t.Fatalf("hop %d passes", hop.Index)
			}
		}
	}
}

// TestScanKubeletAheadOtherDistribution: never a pass, and still named.
func TestScanKubeletAheadOtherDistribution(t *testing.T) {
	t.Parallel()
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	command := append(append([]string{}, kubeletManifest(t)...), "--distribution", "custom_build", "--resource-scope-complete", "--target-api-apply-required",
		"--now", testNow, "--from", "kubernetes=1.32.0", "--to", "kubernetes=1.33.0", "--kubelet-version-min", "1.33.0")
	result := mustScan(t, embedded, command...)
	if result.Exit == scanreport.ExitPass || !hasDetail(result.Report, newerThanCurrent) {
		t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
	}
}
