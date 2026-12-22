// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// A snapshot entry that names no component, of a community row of the table
// with attestations and no rule and no target, shows its decided pairs. A
// component something else names stays where it is.
func TestCommunityTableComponentIsAttributed(t *testing.T) {
	s := gatewayScenario("1.1", "1.2", "1.3")
	var atts []lineattest.LineAttestation
	for _, line := range []string{"1.2", "1.3"} {
		prev, _ := lineattest.PreviousLine("", line)
		atts = append(atts, s.attestation(t, line, prev))
	}
	section, err := lineattest.Marshal(atts)
	if err != nil {
		t.Fatal(err)
	}
	pack := []byte(`{"schema":"test","revision":"synthetic","entries":[],"lineAttestations":` + string(section) + `}`)
	set := func(catalog customresources.Catalog) *CatalogSet {
		return NewCatalogSet([]customresources.Project{{Slug: s.slug, Catalog: catalog, Component: s.component}})
	}
	community := set(customresources.CatalogCommunity)
	cases := []struct {
		name    string
		catalog *CatalogSet
		other   string // the component of a second snapshot entry
		targets map[string]string
		want    string
	}{
		{name: "community row", catalog: community, want: "AA"},
		{name: "another entry names the component", catalog: community, other: s.component, want: "GG"},
		{name: "another project's target claims it", catalog: community, targets: map[string]string{"other": s.component}, want: "GG"},
		{name: "its own target names another component", catalog: community, targets: map[string]string{s.slug: "pkg:github/example/else"}, want: "GG"},
		{name: "a CNCF row", catalog: set("cncf"), want: "GG"},
		{name: "no row", catalog: NewCatalogSet(nil), want: "GG"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, err := MarshalLines(LinesFile{Schema: LinesSchema, CapturedOn: allCaptured, Projects: map[string]ProjectLines{
				s.slug:  {Lines: s.lines, Releases: s.releases},
				"other": {Lines: []string{"1.0", "1.1"}, Component: c.other},
			}})
			if err != nil {
				t.Fatal(err)
			}
			compute := func(cat *CatalogSet) Report {
				t.Helper()
				r, err := Compute(Input{Pack: pack, Lines: raw, Now: allNow, All: true, Catalog: cat, CRDTargetComponents: c.targets})
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			r := compute(c.catalog)
			if got := statuses(rowOf(t, r, s.slug)); got != c.want {
				t.Fatalf("statuses %s, want %s", got, c.want)
			}
			if c.want != "AA" {
				return
			}
			// The CNCF figures are those of the same row without a component.
			bare := compute(NewCatalogSet([]customresources.Project{{Slug: s.slug, Catalog: customresources.CatalogCommunity}}))
			if jsonOf(t, r.Fleet) != jsonOf(t, bare.Fleet) || jsonOf(t, r.Priority) != jsonOf(t, bare.Priority) || jsonOf(t, r.Families) != jsonOf(t, bare.Families) {
				t.Fatalf("CNCF figures moved: %s -> %s", jsonOf(t, bare.Fleet), jsonOf(t, r.Fleet))
			}
		})
	}
}
