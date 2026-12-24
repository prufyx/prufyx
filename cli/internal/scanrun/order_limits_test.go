// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// A line review reads definitions, not the order of versions: on a step an
// upstream limit does not allow it decides nothing. The allowed step is the
// control that the review itself is current.
func TestScanLineReviewNeverDecidesAStepUpstreamDoesNotAllow(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	result, allowed := lineHop(t, knowledge, "mariadb-operator", "0.35") // 0.34.0 -> 0.35.0
	if len(allowed.Families) != 1 || result.Exit != 11 {
		t.Fatalf("control: families %+v exit %d", allowed.Families, result.Exit)
	}
	for _, line := range []string{"0.36", "0.38"} { // skips 0.35.1 and 0.37.1
		result, hop := lineHop(t, knowledge, "mariadb-operator", line)
		if len(hop.Families) != 0 || result.Exit != 11 {
			t.Errorf("%s: families %+v exit %d", line, hop.Families, result.Exit)
		}
		// The scan says which limit and where upstream states it.
		var report bytes.Buffer
		if err := json.NewEncoder(&report).Encode(result.Report); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(report.String(), "upgrade order limit: no skipping below 26.0.0") || !strings.Contains(report.String(), "UPGRADE_25.10.0.md#L6") {
			t.Errorf("%s: the report names no limit: %s", line, report.String())
		}
	}
}
