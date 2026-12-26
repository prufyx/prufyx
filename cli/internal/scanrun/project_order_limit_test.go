// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// MariaDB Operator has a custom-resource run, which names the upgrade order
// limit on each hop of the way, in the words of the asked step. The project
// checks beside it neither take a line away nor add one.
func TestScanProjectCheckKeepsTheUpgradeOrderLimit(t *testing.T) {
	t.Parallel()
	const want = "upgrade order limit: 25.8.4 to 25.10.4: no skipping below 26.0.0; this step skips 25.10.0, 25.10.1 and 2 more; source: https://github.com/mariadb-operator/mariadb-operator/blob/c5f29eb908b0/docs/releases/UPGRADE_25.10.0.md#L6"
	for name, spec := range map[string]string{"blocker": "{maxScale: {enabled: true}}", "open": "{replicas: 3}"} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"a.yaml": "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data}\nspec: " + spec + "\n"})
			result, err := scan(t, nil, append(paths, "--now", "2026-12-25T08:00:00Z", "--from", "mariadb-operator=25.8.4", "--to", "mariadb-operator=25.10.4")...)
			if err != nil {
				t.Fatal(err)
			}
			checkInvariants(t, result.Report)
			var hops []string
			for _, gap := range result.Report.Gaps {
				if !strings.HasPrefix(gap.Detail, "upgrade order limit: ") {
					continue
				}
				if gap.Detail != want || gap.Component != "mariadb-operator" || gap.Reason != scanreport.ReasonRuleNotDecided || gap.Hop == nil {
					t.Fatalf("gap %+v", gap)
				}
				hops = append(hops, gap.Hop.From+" "+gap.Hop.To)
			}
			if len(hops) != 2 || hops[0] == hops[1] {
				t.Fatalf("the order limit is named on the hops %q, want once on each of two", hops)
			}
		})
	}
}
