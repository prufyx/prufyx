package coveragescorecard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

func TestZZPairs(t *testing.T) {
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	asOf := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	in, err := FromTree(root, asOf)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := Compute(in)
	if err != nil {
		t.Fatal(err)
	}
	linesRaw, err := os.ReadFile(filepath.Join(root, coveragereport.PinnedLinesPath))
	if err != nil {
		t.Fatal(err)
	}
	lines, err := coveragereport.ParseLines(linesRaw)
	if err != nil {
		t.Fatal(err)
	}
	rulesRaw, err := os.ReadFile(filepath.Join(root, "cli/internal/cncfcheck/data/rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		LineAttestations []lineattest.LineAttestation `json:"lineAttestations"`
	}
	if err := json.Unmarshal(rulesRaw, &pack); err != nil {
		t.Fatal(err)
	}
	crdExempt := map[string]bool{}
	for _, e := range in.Applicability.Exemptions {
		if e.Family == CRDFamily {
			crdExempt[e.Project] = true
		}
	}
	for _, slug := range []string{"kubernetes", "keda", "envoy", "gateway-api", "harbor"} {
		var proj *coveragereport.Project
		for i := range in.Report.Projects {
			if in.Report.Projects[i].Project == slug {
				proj = &in.Report.Projects[i]
			}
		}
		for _, r := range rows {
			if r.Slug == slug {
				t.Logf("ROW %s level=L%d", slug, r.Level)
				for _, i := range []int{0, 1, 2, 3, 9} {
					t.Logf("ROW %s %s=%s %s(%s)", slug, Names[i], r.Checks[i].State, r.Checks[i].Reason, r.Checks[i].Input)
				}
			}
		}
		if proj == nil {
			t.Logf("PROJ %s: no report entry (no window)", slug)
			continue
		}
		pl := lines.Projects[slug]
		t.Logf("PROJ %s component=%q capturedOn=%q crdExempt=%v window=%v", slug, pl.Component, pl.CapturedOn, crdExempt[slug], proj.Window)
		for _, pr := range proj.Pairs {
			dec, derr := decidedPair(pr, crdExempt[slug])
			crd := false
			if pr.Status == coveragereport.StatusA || pr.Status == coveragereport.StatusB {
				for _, f := range pr.Families {
					if f == lineattest.FamilyCustomResourceVersions {
						crd = true
					}
				}
			}
			typed := false
			var decl []string
			for _, d := range in.Declared.Declarations {
				if d.Project == slug && d.From == pr.From && d.To == pr.To {
					ok := currentWithAction(d, asOf)
					decl = append(decl, d.Family+"/"+d.Reason+"/valid="+d.ValidUntil)
					if ok {
						typed = true
					}
				}
			}
			t.Logf("PAIR %s %s->%s status=%s families=%v changelog=%v C2decided=%v(err=%v) C4crd=%v C10typed=%v declared=%v",
				slug, pr.From, pr.To, pr.Status, pr.Families, pr.Changelog, dec, derr, crd, typed, decl)
			for _, a := range pack.LineAttestations {
				if a.Line != pr.To || !a.HopFrom(pr.From) {
					continue
				}
				if a.Component != pl.Component {
					continue
				}
				ex := ""
				if a.Evidence.Extractor != nil {
					ex = a.Evidence.Extractor.ID
				}
				var rid []string
				rid = append(rid, a.RuleIDs...)
				t.Logf("ATT %s %s->%s family=%s extractor=%s ruleIds=%s basis=%s reviewed=%s validUntil=%s",
					slug, pr.From, pr.To, a.FactFamily, ex, strings.Join(rid, ","), a.Evidence.Basis, a.Evidence.ReviewedAt, a.Evidence.ValidUntil)
			}
		}
	}
}
