// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

// Documented breaking upgrade steps that print a pass line. Each input holds
// the object the step breaks. A pass line for such a step has to say on that
// same line what was not checked, and the answer must not report the break as
// passed.

const catchLonghornVolume = `apiVersion: longhorn.io/v1beta2
kind: Volume
metadata:
  name: example
  namespace: longhorn-system
spec:
  size: "1073741824"
  numberOfReplicas: 1
  frontend: blockdev
`

const catchVolcanoAdmissionInit = `apiVersion: batch/v1
kind: Job
metadata:
  name: volcano-admission-init
  namespace: volcano-system
spec:
  template:
    spec:
      restartPolicy: OnFailure
      containers:
        - name: main
          image: volcanosh/vc-webhook-manager:v1.13.5
---
apiVersion: scheduling.volcano.sh/v1beta1
kind: Queue
metadata:
  name: example
spec:
  weight: 1
`

// KEDA 2.18 removes the type metadata of the cpu and memory scalers.
const catchKedaCPUType = `apiVersion: keda.sh/v1alpha1
kind: ScaledObject
metadata:
  name: web
  namespace: default
spec:
  scaleTargetRef:
    name: web
  triggers:
    - type: cpu
      metadata:
        type: Utilization
        value: "60"
`

// catchScan scans one manifest for one step and returns the exit code and the
// human report.
func catchScan(t *testing.T, manifest, project, from, to string) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "applyset.yaml")
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runScan(t, path, "--from", project+"="+from, "--to", project+"="+to,
		"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required",
		"--now", supersedeids.ClockString())
	if code == ExitUsage || stdout == "" {
		t.Fatalf("scan did not answer: %d\n%s", code, stderr)
	}
	return code, stdout
}

// catchPassLines reports every line that says PASS without saying on the same
// line what was not checked.
func catchPassLines(t *testing.T, out string) {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "PASS") && !strings.Contains(line, "not checked") {
			t.Errorf("misleading line, a pass that does not say what was not checked:\n%s", line)
		}
	}
}

// Longhorn refuses an upgrade that skips a minor version, so no answer for
// 1.10 or 1.11 to 1.13 may say the path or a hop of it is passed.
//
// Misleading lines on main:
//
//	longhorn <from> -> 1.13.1: STEPWISE_PASS, every hop of the stepwise path is decided
//	hop N <a> -> <b>: PASS
//	longhorn <a> -> <b>: PASS within crd.custom_resource_versions only
func TestCatchLonghornMinorSkipIsNotReportedPassed(t *testing.T) {
	for _, from := range []string{"1.10.5", "1.11.3"} {
		t.Run(from, func(t *testing.T) {
			code, out := catchScan(t, catchLonghornVolume, "longhorn", from, "1.13.1")
			if code == ExitOK {
				t.Errorf("a refused upgrade exits 0:\n%s", out)
			}
			if strings.Contains(out, "STEPWISE_PASS") {
				t.Errorf("a refused upgrade is reported STEPWISE_PASS:\n%s", out)
			}
			catchPassLines(t, out)
		})
	}
}

// Volcano 1.14 cannot be applied over the admission-init Job of 1.13, and scan
// does not look at that Job.
//
// Misleading line on main:
//
//	volcano 1.13.5 -> 1.14.6: PASS within crd.custom_resource_versions only (line 1.14 attested complete, mechanical evidence): no manifest uses a version that volcano 1.14.6 stops serving
func TestCatchVolcanoAdmissionInitIsNotReportedPassed(t *testing.T) {
	code, out := catchScan(t, catchVolcanoAdmissionInit, "volcano", "1.13.5", "1.14.6")
	if code == ExitOK {
		t.Errorf("a breaking step exits 0:\n%s", out)
	}
	catchPassLines(t, out)
}

// Misleading line on main:
//
//	keda 2.17.0 -> 2.18.0: PASS within crd.custom_resource_versions only (line 2.18 attested complete, mechanical evidence): no manifest uses a version that keda 2.18.0 stops serving
func TestCatchKedaCPUTriggerTypeIsNotReportedPassed(t *testing.T) {
	code, out := catchScan(t, catchKedaCPUType, "keda", "2.17.0", "2.18.0")
	if code == ExitOK {
		t.Errorf("a breaking step exits 0:\n%s", out)
	}
	catchPassLines(t, out)
}

// Grafana 11 removes legacy alerting. The default configuration of the chart
// does not enable it, so the one reviewed rule passes; the line that says PASS
// has to say what that one rule did not check.
//
// Misleading line on main:
//
//	PASS (scoped)  0 must fix · 0 undecided · 1 passed     grafana 10.4.0 -> 11.0.0, 1 reviewed rule
func TestCatchGrafanaDefaultValuesPassSaysWhatWasNotChecked(t *testing.T) {
	path := writePrivateProjectFixture(t, "[analytics]\ncheck_for_updates = true\n[log]\nmode = console\n[paths]\ndata = /var/lib/grafana/\n")
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), floorNowArgs([]string{"check", "project", "--project", "grafana", "--effective-config", path,
		"--from", "10.4.0", "--to", "11.0.0", "--effective-config-complete", "--precedence-resolved",
		"--now", supersedeids.ClockString()}), &stdout, &stderr, "test")
	if code != ExitOK && code != ExitUnknown {
		t.Fatalf("unexpected exit %d\n%s\n%s", code, stdout.String(), stderr.String())
	}
	catchPassLines(t, stdout.String())
}
