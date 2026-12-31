// SPDX-License-Identifier: AGPL-3.0-only

package certmanagervalues

import (
	"strings"
	"testing"
)

// TestValuesUnderTheChartNameDoNotPass: the values of a parent chart put this
// chart's keys under its name, where they are not read, so the file is not a
// pass. A removed key at the top level still blocks.
func TestValuesUnderTheChartNameDoNotPass(t *testing.T) {
	const under = `"cert-manager":{"prometheus":{"servicemonitor":{"path":"/custom"}}}`
	for name, tc := range map[string]struct{ values, status string }{
		"only under the name":   {`{` + under + `}`, "UNKNOWN"},
		"beside a clean parent": {`{"prometheus":{"enabled":true},` + under + `}`, "UNKNOWN"},
		"empty under the name":  {`{"cert-manager":{}}`, "UNKNOWN"},
		"at the top as well":    {`{"prometheus":{"servicemonitor":{"path":"/custom"}},` + under + `}`, "BLOCKED"},
	} {
		t.Run(name, func(t *testing.T) {
			artifact, err := ParseArtifact([]byte(tc.values), "")
			if err != nil {
				t.Fatal(err)
			}
			report, err := Evaluate(Request{Values: artifact, From: CurrentVersion, To: TargetVersion})
			if err != nil {
				t.Fatal(err)
			}
			if report.Claim.Status != tc.status || tc.status == "UNKNOWN" && !strings.Contains(report.Claim.Reason, "chart name") {
				t.Fatalf("claim %+v", report.Claim)
			}
		})
	}
}
