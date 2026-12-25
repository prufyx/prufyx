// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

func limitGaps(report scanreport.Report) []scanreport.Gap {
	var out []scanreport.Gap
	for _, gap := range report.Gaps {
		if strings.HasPrefix(gap.Detail, "upgrade order limit: ") {
			out = append(out, gap)
		}
	}
	return out
}

// A project that scan holds no knowledge for still has its upgrade order limit
// named, not only the missing knowledge. The verdict and the exit code are the
// ones without the limit.
func TestScanSetAsideProjectNamesItsUpgradeOrderLimit(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	for _, c := range []struct{ from, to, sentence, source string }{
		{"15.2.17", "20.2.4", "upstream's steps to 20.2 start at 18.2.0 or later, not at 15.2.17", "tentacle.rst#L1815"},
		{"17.2.7", "18.2.0", "18.2.0 was published before 17.2.7", "tentacle.rst#L15"},
	} {
		result, err := scan(t, knowledge, args(paths, "--from", "ceph="+c.from, "--to", "ceph="+c.to)...)
		if err != nil {
			t.Fatalf("%s: %v", c.from, err)
		}
		checkInvariants(t, result.Report)
		if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
			t.Fatalf("%s: exit %d verdict %s", c.from, result.Exit, result.Report.Verdict)
		}
		requireSetAside(t, result, "ceph")
		gaps := limitGaps(result.Report)
		if len(gaps) != 1 || gaps[0].Component != "ceph" || !strings.Contains(gaps[0].Detail, c.sentence) || !strings.Contains(gaps[0].Detail, c.source) {
			t.Errorf("%s to %s: limit gaps %+v", c.from, c.to, gaps)
		}
	}
	// A step that keeps the limit gets no limit gap; the missing knowledge stays.
	result, err := scan(t, knowledge, args(paths, "--from", "ceph=18.2.0", "--to", "ceph=20.2.4")...)
	if err != nil {
		t.Fatal(err)
	}
	requireSetAside(t, result, "ceph")
	if gaps := limitGaps(result.Report); len(gaps) != 0 || result.Exit != scanreport.ExitUnknown {
		t.Errorf("an allowed step: exit %d, limit gaps %+v", result.Exit, gaps)
	}
	// A project without a limit: unchanged.
	result, err = scan(t, knowledge, args(paths, "--from", "traefik=1.0.1", "--to", "traefik=1.0.2")...)
	if err != nil {
		t.Fatal(err)
	}
	if gaps := limitGaps(result.Report); len(gaps) != 0 {
		t.Errorf("traefik: limit gaps %+v", gaps)
	}
	// Only one version declared: nothing is compared, nothing is invented.
	result, err = scan(t, knowledge, args(paths, "--to", "ceph=20.2.4")...)
	if err != nil {
		t.Fatal(err)
	}
	if gaps := limitGaps(result.Report); len(gaps) != 0 || result.Exit != scanreport.ExitUnknown {
		t.Errorf("target only: exit %d, limit gaps %+v", result.Exit, gaps)
	}
}

// The reason of a limit speaks of the step that was asked, from and to as the
// call gave them, and not of a version in between that the planned route
// stops at.
func TestScanLimitReasonNamesTheAskedStep(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	_, paths := files(t, map[string]string{"settings.yaml": settingsDoc})
	for _, c := range []struct{ slug, from, to string }{
		{"mariadb-operator", "0.38.1", "25.10.4"},
		{"mariadb-operator", "0.34.0", "25.8.4"},
	} {
		result, err := scan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--resource-scope-complete",
			"--from", c.slug+"="+c.from, "--to", c.slug+"="+c.to)...)
		if err != nil {
			t.Fatal(err)
		}
		if result.Exit != scanreport.ExitUnknown {
			t.Errorf("%s to %s: exit %d", c.from, c.to, result.Exit)
		}
		found := 0
		for _, gap := range limitGaps(result.Report) {
			found++
			if gap.Component != c.slug || !strings.Contains(gap.Detail, c.from) || !strings.Contains(gap.Detail, c.to) {
				t.Errorf("%s to %s: the reason does not name the asked step: %s", c.from, c.to, gap.Detail)
			}
		}
		if found == 0 {
			t.Errorf("%s to %s: no limit named in any hop", c.from, c.to)
		}
	}
}
