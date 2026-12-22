// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

const (
	rowLater = "2027-02-01T00:00:00Z"
	rowPast  = "2026-12-19T00:00:00Z"
	rowOwn   = "pkg:github/o/delta"
	// An attestation that counts needs a member of its family.
	rowMemberRepo = "ansible/awx-operator"
)

func rowProject(slug, repo string) customresources.Project {
	url, sha := "https://github.com/"+repo, strings.Repeat("a", 40)
	return customresources.Project{
		Slug: slug, Catalog: customresources.CatalogCommunity, FactProject: "made_up", Component: "pkg:github/" + repo,
		Upstream: customresources.Upstream{Name: "Made Up", Repository: url, License: "Apache-2.0", LicenseSource: url + "/blob/" + sha + "/LICENSE"},
		Groups:   []customresources.Group{{Name: "made-up.dev", Source: url + "/blob/" + sha + "/crd.yaml"}},
	}
}

func rowTable(t *testing.T, slug, repo string) []byte {
	t.Helper()
	raw, err := customresources.CanonicalTable([]customresources.Project{rowProject(slug, repo)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func rowEntry(slug, component, operator, state, validUntil string) string {
	return fmt.Sprintf(`{"project":%q,"rule":{"id":"made-up-%s","operator":%q,"subject":{"component":%q,"from":"0.1.0","to":"0.2.0"},"evidence":{"state":%q,"reviewedAt":"2026-12-01T00:00:00Z","validUntil":%q}}}`,
		slug, slug, operator, component, state, validUntil)
}

func rowPack(entries ...string) string {
	return `{"schema":"s","revision":"r","entries":[` + strings.Join(entries, ",") + `]}`
}

const rowForbid = "forbid_set_member"

// rowRule is a current rule of delta about component.
func rowRule(component string) string {
	return rowEntry("delta", component, rowForbid, "active", rowLater)
}

func rowAttestation(component, family, validUntil string) string {
	sha, repo := strings.Repeat("a", 40), strings.TrimPrefix(component, "pkg:github/")
	return fmt.Sprintf(`{"schema":"s","revision":"r","entries":[],"lineAttestations":[{"component":%q,"line":"2.15","factFamily":%q,"completeness":"COMPLETE_REVIEWED_RULES_FOR_LINE","ruleIds":[],"releases":{"from":[{"version":"2.14.0","commit":%q}],"to":[{"version":"2.15.0","commit":%q}]},"evidence":{"basis":"mechanical","extractor":{"id":"crd.version-removal.awx-operator","version":"2.21.0","codeDigest":"sha256:%s"},"derivedAt":"2026-12-01T00:00:00Z","reviewedAt":"2026-12-01T00:00:00Z","validUntil":%q,"sources":[{"id":"crds-2-15-0","url":"https://github.com/%s/blob/%s/crd.yaml","revision":%q,"contentDigest":"sha256:%s","startLine":1,"endLine":2}]}}]}`,
		component, family, sha, sha, strings.Repeat("b", 64), validUntil, repo, sha, sha, strings.Repeat("c", 64))
}

// rowCase is delta, which the landscape does not list, added by a re-pin.
type rowCase struct {
	name, repo      string
	cncf, community string
	noAuthority     bool
	noTable         bool
	headOnly        bool // the authority row, table and pack are only in the head
	target          bool // a target file names the repository
	landscape       []byte
	want            string // empty: admitted
}

func (c rowCase) run(t *testing.T) {
	repo := c.repo
	if repo == "" {
		repo = "o/delta"
	}
	landscape := c.landscape
	if landscape == nil {
		landscape = baseLandscape()
	}
	head := admitHead()
	b, h := pinTrees(t, basePin(), head, landscape)
	bindPin(t, h, head, map[string]string{"delta": repo})
	to := b
	if c.headOnly {
		to = h
	}
	put := func(rel string, raw []byte) { writeFile(t, filepath.Join(to.Root, filepath.FromSlash(rel)), raw) }
	if !c.noAuthority {
		put(authPath, authFile(rowOf("delta", repo)))
	}
	if !c.noTable {
		put(defaultTablePath, rowTable(t, "delta", repo))
	}
	if c.target {
		put("cli/internal/extract/crdversions/target-delta.json", []byte(fmt.Sprintf(`{"schema":"prufyx.io/crd-version-target/v1","target":{"project":"delta","name":"Made Up","repo":"github.com/%s","component":"pkg:github/%s","factProject":"made_up","tagPrefixes":["v"],"minFrom":"0.1","paths":[{"path":"crd.yaml"}],"exclude":[]}}`, repo, repo)))
	}
	cncf := c.cncf
	if cncf == "" {
		cncf = rowPack()
	}
	put(cncfRulesPath, []byte(cncf))
	if c.community != "" {
		put(commRulesPath, []byte(c.community))
	}
	src := admitSource()
	src.tags["github.com/"+repo] = src.tags["github.com/o/delta"]
	err := linesIntegrity(b, h, src, pinNow)
	if c.want != "" {
		wantRefused(t, err, c.want)
		wantReads(t, src)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(src.calls, "github.com/"+repo) {
		t.Fatalf("read %v", src.calls)
	}
}

func TestLinesPinAdmitsRowByAuthorityAndEvidence(t *testing.T) {
	t.Parallel()
	const refused = "delta: added, but the base branch names no one GitHub repository"
	const crd = lineattest.FamilyCustomResourceVersions
	rule := rowPack(rowRule(rowOwn))
	cases := []rowCase{
		{name: "rule in the CNCF pack", cncf: rule},
		{name: "rule in the community pack only", community: rule, want: refused},
		{name: "listed project with a rule", noTable: true, cncf: rule, landscape: admitLandscape([2]string{"delta", "https://github.com/o"})},
		{name: "listed project with an attestation nothing attributes", repo: rowMemberRepo, noTable: true, cncf: rowAttestation("pkg:github/"+rowMemberRepo, crd, rowLater), landscape: admitLandscape([2]string{"delta", "https://github.com/o"}), want: refused},
		{name: "current attestation", repo: rowMemberRepo, cncf: rowAttestation("pkg:github/"+rowMemberRepo, crd, rowLater)},
		{name: "table and target only", noAuthority: true, target: true, cncf: rule, want: refused},
		{name: "authority row without evidence", want: refused},
		{name: "authority row and target without evidence", target: true, want: refused},
		{name: "expired rule", cncf: rowPack(rowEntry("delta", rowOwn, rowForbid, "active", rowPast)), want: refused},
		{name: "withdrawn rule", cncf: rowPack(rowEntry("delta", rowOwn, rowForbid, "withdrawn", rowLater)), want: refused},
		{name: "rule without a verdict", cncf: rowPack(rowEntry("delta", rowOwn, constraintengine.OperatorNoticeOneWay, "active", rowLater)), want: refused},
		{name: "rule of another project", cncf: rowPack(rowEntry("sigma", "pkg:github/o/sigma", rowForbid, "active", rowLater)), want: refused},
		{name: "expired attestation", repo: rowMemberRepo, cncf: rowAttestation("pkg:github/"+rowMemberRepo, crd, rowPast), want: refused},
		{name: "changelog list only", cncf: rowAttestation(rowOwn, lineattest.FamilyChangelogListedEntries, rowLater), want: refused},
		{name: "not in a catalogue", noTable: true, cncf: rule, want: refused},
		{name: "row, table and pack only in the head", headOnly: true, cncf: rule, want: refused},
		{name: "repository of another landscape row", cncf: rule, landscape: admitLandscape([2]string{"sigma", "https://github.com/o/delta"}), want: refused},
		{name: "component of another project's rule", cncf: rowPack(rowRule(rowOwn), rowEntry("sigma", rowOwn, rowForbid, "active", rowLater)), want: refused},
		{name: "unreadable CNCF pack", cncf: "{", want: "rule pack"},
		{name: "unreadable community pack", cncf: rule, community: "{", want: "rule pack"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.run(t)
		})
	}
}

// The producer admits the same row, and the gate reproduces it.
func TestRepinLinesAdmitsRowByAuthorityAndEvidence(t *testing.T) {
	t.Parallel()
	tree := func(t *testing.T, evidence bool) Tree {
		tr := produceTree(t)
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath)), admitLandscape())
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(authPath)), authFile(rowOf("delta", "o/delta")))
		table, err := readTableTree(tr, defaultTablePath)
		if err != nil {
			t.Fatal(err)
		}
		projects := append(slices.Clone(table.projects), rowProject("delta", "o/delta"))
		slices.SortFunc(projects, func(a, b customresources.Project) int { return strings.Compare(a.Slug, b.Slug) })
		raw, err := customresources.CanonicalTable(projects, table.reserved)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(defaultTablePath)), raw)
		if !evidence {
			return tr
		}
		// The shipped CNCF pack with one more rule.
		old, err := tr.Read(cncfRulesPath, MaxFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]json.RawMessage
		var entries []json.RawMessage
		if err := json.Unmarshal(old, &doc); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(doc["entries"], &entries); err != nil {
			t.Fatal(err)
		}
		if doc["entries"], err = json.Marshal(append(entries, json.RawMessage(rowRule(rowOwn)))); err != nil {
			t.Fatal(err)
		}
		pack, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(cncfRulesPath)), pack)
		return tr
	}
	got, err := RepinLines(tree(t, false), produceListings(), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(got.Added, "delta") || !strings.Contains(got.Kept["delta"], "admits no project") {
		t.Fatalf("without evidence: added %v kept %v", got.Added, got.Kept)
	}
	base := tree(t, true)
	got, err = RepinLines(base, produceListings(), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got.Added, "delta") {
		t.Fatalf("added %v kept %v held %v", got.Added, got.Kept, got.Held)
	}
	head := tree(t, true)
	writeFile(t, pinPath(head), got.Pin)
	if err := linesIntegrity(base, head, admitSource(), pinNow); err != nil {
		t.Fatal(err)
	}
}
