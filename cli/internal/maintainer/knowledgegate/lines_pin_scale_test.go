// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// Many projects added at once to the shipped pin pass the floor check of the
// gate. The catalogue rows and tags are synthetic, so the test does not depend
// on which projects the shipped pin already holds: it bounds the size of such a
// change and its effect on the floor, not what real tags would admit.
func TestRepinLinesAdmitsManyProjects(t *testing.T) {
	t.Parallel()
	const n = 250
	base, head := shippedSlice(t), shippedSlice(t)
	versions := []string{"v1.0.0", "v1.1.0", "v1.2.0", "v1.3.0", "v1.4.0", "v1.5.0", "v1.6.0", "v1.7.0"}
	source := &pinTags{tags: map[string][]string{}}
	listings := map[string][]byte{}
	var rows [][2]string
	var want []string
	for i := range n {
		slug := fmt.Sprintf("zz-scale-%03d", i)
		want = append(want, slug)
		rows = append(rows, [2]string{slug, "https://github.com/zz-scale/" + slug})
		source.tags["github.com/zz-scale/"+slug] = versions
		listings[slug] = lsRemoteOf(versions...)
	}
	for _, tr := range []Tree{base, head} {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath)), landscapeOf(rows...))
	}
	gate := gateDate(t)
	got, err := RepinLines(base, listings, gate.UTC().Format("2006-01-02"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Added, want) {
		t.Fatalf("added %d of %d, kept %v", len(got.Added), len(want), got.Kept)
	}
	writeFile(t, pinPath(head), got.Pin)
	r := &Report{}
	r.coverageFloorCheck(Options{Layout: DefaultLayout(), Base: base, Head: head, Now: gate, Source: pinReader{TagSource: source}})
	if !r.Checks[0].OK {
		t.Fatalf("the floor check refuses: %s", r.Checks[0].Detail)
	}
	report, _, _, err := coverageReportOf(head, defaultTablePath)
	if err != nil {
		t.Fatal(err)
	}
	before, _, _, err := coverageReportOf(base, defaultTablePath)
	if err != nil {
		t.Fatal(err)
	}
	old, err := base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	if report.Fleet.A+report.Fleet.B != before.Fleet.A+before.Fleet.B {
		t.Fatalf("decided pairs %d -> %d by adding projects", before.Fleet.A+before.Fleet.B, report.Fleet.A+report.Fleet.B)
	}
	t.Logf("added %d; pin %d -> %d bytes (bound %d); pairs %d -> %d", len(got.Added), len(old), len(got.Pin), MaxFileBytes, before.Fleet.Pairs, report.Fleet.Pairs)
}
