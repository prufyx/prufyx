// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// printedWay reads the lines a refusal tells the user to go through, or nil.
func printedWay(t *testing.T, sentence string) []string {
	t.Helper()
	_, way, found := strings.Cut(sentence, "; go through ")
	if !found {
		return nil
	}
	way, found = strings.CutSuffix(way, " first.")
	if !found {
		t.Fatalf("a way that cannot be read: %q", sentence)
	}
	span, every := strings.CutPrefix(way, "every minor from ")
	if !every {
		return strings.Split(way, " and then ")
	}
	first, last, _ := strings.Cut(span, " to ")
	firstMajor, firstMinor, _ := strings.Cut(first, ".")
	lastMajor, lastMinor, _ := strings.Cut(last, ".")
	from, errFrom := strconv.Atoi(firstMinor)
	to, errTo := strconv.Atoi(lastMinor)
	if errFrom != nil || errTo != nil {
		t.Fatalf("a way that cannot be read: %q", sentence)
	}
	var out []string
	if firstMajor != lastMajor {
		// Across 1 and 2 the only way is over 1.20.
		for ; from <= 20; from++ {
			out = append(out, firstMajor+"."+strconv.Itoa(from))
		}
		from = 0
	}
	for ; from <= to; from++ {
		out = append(out, lastMajor+"."+strconv.Itoa(from))
	}
	return out
}

// Every step of a printed way is itself not refused, for all three projects:
// scan never sends the user into a step it would refuse.
func TestRefusedStepPrintsOnlyAllowedSteps(t *testing.T) {
	t.Parallel()
	var versions []string
	for major := 0; major <= 2; major++ {
		for minor := 0; minor <= 23; minor++ {
			versions = append(versions, fmt.Sprintf("%d.%d.0", major, minor))
		}
	}
	for _, component := range []string{longhornComponent, veleroComponent, crossplaneComponent} {
		ways := 0
		for _, from := range versions {
			for _, to := range versions {
				refusal, refused := refusedStep(component, from, to)
				way := printedWay(t, refusal.sentence)
				if !refused || way == nil {
					continue
				}
				ways++
				previous := from
				for _, next := range append(way, to) {
					if next != to {
						next += ".0"
					}
					if why, broken := refusedStep(component, previous, next); broken {
						t.Errorf("%s %s -> %s prints a way through %v, and its step %s -> %s is refused: %s", component, from, to, way, previous, next, why.sentence)
						return
					}
					previous = next
				}
			}
		}
		if ways == 0 {
			t.Errorf("%s: no way printed at all", component)
		}
	}
}

// Velero goes one minor at a time. A way is named only into a target whose
// upgrade page is pinned, through lines whose page is pinned, and cites the
// page of the target.
func TestRefusedStepVelero(t *testing.T) {
	t.Parallel()
	const page = "https://github.com/vmware-tanzu/velero/blob/2257ad89c910/site/content/docs/"
	for _, c := range []struct{ from, to, way, source string }{
		{"1.16.2", "1.19.0", "go through 1.17 and then 1.18 first", page + "v1.19/upgrade-to-1.19.md#L8"},
		{"1.16.0", "1.18.0", "go through 1.17 first", page + "v1.18/upgrade-to-1.18.md#L8"},
		{"1.17.9", "1.19.0", "go through 1.18 first", page + "v1.19/upgrade-to-1.19.md#L8"},
		{"1.15.0", "1.17.0", "go through 1.16 first", page + "v1.17/upgrade-to-1.17.md#L8"},
	} {
		why, refused := refusedStep(veleroComponent, c.from, c.to)
		if !refused || !strings.Contains(why.sentence, c.way) || why.source != c.source {
			t.Errorf("%s -> %s: %t %q %q", c.from, c.to, refused, why.sentence, why.source)
		}
	}
	// No pinned page: no way is named, the step is only not confirmed.
	for _, c := range []struct{ from, to string }{
		{"1.17.9", "1.20.0"}, {"1.18.0", "1.20.0"}, {"1.14.0", "1.19.0"}, {"1.14.0", "1.16.0"},
		{"0.11.0", "1.19.0"}, {"1.18.0", "2.0.0"}, {"1.19", "1.20.0"},
	} {
		why, refused := refusedStep(veleroComponent, c.from, c.to)
		if !refused || !strings.Contains(why.sentence, "could not be") || strings.Contains(why.sentence, "go through") {
			t.Errorf("%s -> %s: %t %q", c.from, c.to, refused, why.sentence)
		}
	}
	for _, c := range []struct{ from, to string }{{"1.17.0", "1.18.0"}, {"1.18.0", "1.19.0"}, {"1.16.0", "1.17.0"}, {"1.19.0", "1.19.2"}} {
		if why, refused := refusedStep(veleroComponent, c.from, c.to); refused {
			t.Errorf("%s -> %s: %q", c.from, c.to, why.sentence)
		}
	}
}

// Only 1.20 goes into Crossplane 2, so a 0.x source is refused too, and a
// change of major of the other two projects is never taken as allowed.
func TestRefusedStepAcrossMajors(t *testing.T) {
	t.Parallel()
	why, refused := refusedStep(crossplaneComponent, "0.14.0", "2.0.0")
	if !refused || !strings.Contains(why.sentence, "only 1.20") || !strings.Contains(why.source, "upgrade-to-crossplane-v2.md#L16") {
		t.Errorf("crossplane 0.14.0 -> 2.0.0: %t %q %q", refused, why.sentence, why.source)
	}
	for _, c := range []struct{ component, from, to string }{
		{crossplaneComponent, "0.14.0", "1.20.0"},
		{longhornComponent, "1.13.0", "2.0.0"},
	} {
		if why, refused := refusedStep(c.component, c.from, c.to); !refused || !strings.Contains(why.sentence, "could not be confirmed") {
			t.Errorf("%s %s -> %s: %t %q", c.component, c.from, c.to, refused, why.sentence)
		}
	}
}

// The end of a very long way is the minor before the target.
func TestRefusedStepLongWayNamesItsLastLine(t *testing.T) {
	t.Parallel()
	why, refused := refusedStep(longhornComponent, "1.4.0", "1.300.0")
	if !refused || !strings.Contains(why.sentence, "every minor from 1.5 to 1.299 first") {
		t.Errorf("%t %q", refused, why.sentence)
	}
}

// etcd and Harbor have no custom-resource table: scan still names their limit.
// The verdict and the exit code are the ones without it.
func TestScanNotCoveredProjectNamesItsUpgradeOrderLimit(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ slug, from, to, sentence string }{
		{"etcd", "3.5.17", "3.6.0", "upstream's steps to 3.6 start at 3.5.32 or later, not at 3.5.17"},
		{"etcd", "3.5.31", "3.6.0", "upstream's steps to 3.6 start at 3.5.32 or later, not at 3.5.31"},
		{"harbor", "2.11.2", "2.15.2", "upstream's steps to 2.15 start at 2.12.0"},
	} {
		result := refusedScan(t, settingsDoc, c.slug, c.from, c.to)
		if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
			t.Errorf("%s: exit %d verdict %s", c.slug, result.Exit, result.Report.Verdict)
		}
		gaps := limitGaps(result.Report)
		if len(gaps) != 1 || gaps[0].Component != c.slug || !strings.Contains(gaps[0].Detail, c.sentence) || !strings.Contains(gaps[0].Detail, "source: https://github.com/") {
			t.Errorf("%s: limit gaps %+v", c.slug, gaps)
		}
		raw, err := json.Marshal(result.Report)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), scanreport.JumpStepwisePass) {
			t.Errorf("%s: holds %s", c.slug, scanreport.JumpStepwisePass)
		}
		for _, path := range result.Report.Paths {
			if path.Component == c.slug && path.Jump != nil && !strings.Contains(path.Jump.StepNotAllowed, c.sentence) {
				t.Errorf("%s: jump does not say it: %+v", c.slug, path.Jump)
			}
		}
	}
	for _, c := range []struct{ slug, from, to string }{{"etcd", "3.5.32", "3.6.0"}, {"harbor", "2.12.4", "2.15.2"}} {
		result := refusedScan(t, settingsDoc, c.slug, c.from, c.to)
		if gaps := limitGaps(result.Report); len(gaps) != 0 || result.Exit != scanreport.ExitUnknown {
			t.Errorf("%s %s: exit %d, limit gaps %+v", c.slug, c.from, result.Exit, gaps)
		}
	}
}
