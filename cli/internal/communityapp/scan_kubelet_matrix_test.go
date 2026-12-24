// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const kubeletMatrixConfigMap = `apiVersion: v1
kind: ConfigMap
metadata:
  name: a
  namespace: default
data:
  a: b
`

// kubeletMatrixOnlyCustom holds nothing a Kubernetes rule reads.
const kubeletMatrixOnlyCustom = `apiVersion: foo.example.com/v1
kind: Foo
metadata:
  name: a
  namespace: default
`

// kubeletMatrixHiddenBlocker carries a removed batch/v1beta1 CronJob inside a
// ScanConfig document.
const kubeletMatrixHiddenBlocker = kubeletMatrixConfigMap + `---
apiVersion: prufyx.io/v1alpha1
kind: ScanConfig
items:
  - apiVersion: batch/v1beta1
    kind: CronJob
    metadata:
      name: hidden
      namespace: default
    spec:
      schedule: "0 2 * * *"
      jobTemplate:
        spec:
          template:
            spec:
              containers:
                - name: report
                  image: example/report:1.0
              restartPolicy: OnFailure
`

const (
	// kubeletUndeclared marks a row without --kubelet-version-min.
	kubeletUndeclared = -1
	kubeletSkewPrefix = "kubernetes.kubelet-version-skew."
)

type kubeletAnswer int

const (
	answerBlocked kubeletAnswer = iota // exit 10 on a kubelet skew rule
	answerNotPass                      // blocked or unknown
	answerPass                         // exit 0
	answerUnknown                      // exit 11
)

// wantKubeletAnswer is the right answer for a scan from 1.from to 1.to with a
// lowest kubelet of 1.kubelet. It is written from the version-skew policy, not
// from what the program prints: a kubelet may not be newer than the API server,
// neither the current one nor the target one, nor more than three minor
// versions older than it. completeInput says that the manifests are ones the
// scan can answer for in full.
func wantKubeletAnswer(from, to, kubelet int, completeInput bool) kubeletAnswer {
	switch {
	case kubelet == kubeletUndeclared:
		return answerUnknown
	case kubelet > to || kubelet < to-3:
		return answerBlocked
	case kubelet > from || !completeInput:
		return answerNotPass
	default:
		return answerPass
	}
}

// TestScanKubeletVersionMatrix runs the scan command with the embedded
// knowledge over every single step from 1.32 to 1.37 and over the whole span,
// with each declared kubelet position, and requires the right answer.
func TestScanKubeletVersionMatrix(t *testing.T) {
	t.Parallel()
	inputs := []struct {
		name, manifest string
		complete       bool
	}{
		{"one-core", kubeletMatrixConfigMap, true},
		{"only-custom", kubeletMatrixOnlyCustom, false},
		{"hidden-blocker", kubeletMatrixHiddenBlocker, false},
	}
	spans := []struct{ from, to int }{{32, 33}, {33, 34}, {34, 35}, {35, 36}, {36, 37}, {32, 37}}
	for _, input := range inputs {
		path := filepath.Join(t.TempDir(), input.name+".yaml")
		if err := os.WriteFile(path, []byte(input.manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, span := range spans {
			kubelets := []struct {
				name  string
				minor int
			}{
				{"newer-than-target", span.to + 1},
				{"older-than-target-by-4", span.to - 4},
				{"equal-to-target", span.to},
				{"equal-to-from", span.from},
				{"not-declared", kubeletUndeclared},
			}
			for _, kubelet := range kubelets {
				want := wantKubeletAnswer(span.from, span.to, kubelet.minor, input.complete)
				args := []string{path,
					"--from", fmt.Sprintf("kubernetes=1.%d.0", span.from),
					"--to", fmt.Sprintf("kubernetes=1.%d.0", span.to),
					"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required",
					"--knowledge", "embedded", "--now", supersedeids.ClockString(), "--format", "json"}
				if kubelet.minor != kubeletUndeclared {
					args = append(args, "--kubelet-version-min", fmt.Sprintf("1.%d.0", kubelet.minor))
				}
				name := fmt.Sprintf("%s/1.%d-to-1.%d/%s", input.name, span.from, span.to, kubelet.name)
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					checkKubeletAnswer(t, want, args)
				})
			}
		}
	}
}

// checkKubeletAnswer requires a report in every case, so that a refused command
// or a broken run never counts as "not a pass".
func checkKubeletAnswer(t *testing.T, want kubeletAnswer, args []string) {
	t.Helper()
	code, stdout, stderr := runScan(t, args...)
	report, err := scanreport.DecodeJSON([]byte(stdout))
	if err != nil {
		t.Fatalf("exit %d, no report: %v\n%s", code, err, stderr)
	}
	var ok bool
	var wanted string
	switch want {
	case answerBlocked:
		skew := false
		for _, finding := range report.Findings {
			skew = skew || strings.HasPrefix(finding.RuleID, kubeletSkewPrefix)
		}
		ok = code == scanreport.ExitBlocked && report.Verdict == scanreport.VerdictBlocked && skew
		wanted = "BLOCKED (exit 10) by a kubelet version skew rule"
	case answerNotPass:
		ok = (code == scanreport.ExitBlocked && report.Verdict == scanreport.VerdictBlocked) ||
			(code == scanreport.ExitUnknown && report.Verdict == scanreport.VerdictUnknown)
		wanted = "BLOCKED (exit 10) or UNKNOWN (exit 11), never a pass"
	case answerPass:
		ok = code == scanreport.ExitPass && report.Verdict == scanreport.VerdictPass
		wanted = "PASS (exit 0)"
	case answerUnknown:
		ok = code == scanreport.ExitUnknown && report.Verdict == scanreport.VerdictUnknown
		wanted = "UNKNOWN (exit 11)"
	default:
		t.Fatalf("no expectation %d", want)
	}
	if !ok {
		t.Fatalf("exit %d verdict %s, want %s", code, report.Verdict, wanted)
	}
}
