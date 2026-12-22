// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

const ownTargetsDir = "cli/internal/extract/crdversions/"

func ownTarget(slug, repo string) string {
	return fmt.Sprintf(`{"schema":"prufyx.io/crd-version-target/v1","target":{"project":%q,"name":"Made Up","repo":"github.com/%s","component":"pkg:github/%s","factProject":"made_up","tagPrefixes":["v"],"minFrom":"0.1","paths":[{"path":"crd.yaml"}],"exclude":[]}}`, slug, repo, repo)
}

// ownTable is a table of one community project.
func ownTable(t *testing.T, slug, repo string) string {
	t.Helper()
	url, sha := "https://github.com/"+repo, strings.Repeat("a", 40)
	raw, err := customresources.CanonicalTable([]customresources.Project{{
		Slug: slug, Catalog: customresources.CatalogCommunity, FactProject: "made_up", Component: "pkg:github/" + repo,
		Upstream: customresources.Upstream{Name: "Made Up", Repository: url, License: "Apache-2.0", LicenseSource: url + "/blob/" + sha + "/LICENSE"},
		Groups:   []customresources.Group{{Name: "made-up.dev", Source: url + "/blob/" + sha + "/crd.yaml"}},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func ownRule(slug, component, operator, state, validUntil string) string {
	return fmt.Sprintf(`{"schema":"s","revision":"r","entries":[{"project":%q,"rule":{"id":"made-up-rule","operator":%q,"subject":{"component":%q,"from":"0.1.0","to":"0.2.0"},"evidence":{"state":%q,"reviewedAt":"2026-12-01T00:00:00Z","validUntil":%q}}}]}`,
		slug, operator, component, state, validUntil)
}

const ownAttestedRepo = "ansible/awx-operator"

func ownAttestation(family, validUntil string) string {
	sha := strings.Repeat("a", 40)
	return fmt.Sprintf(`{"schema":"s","revision":"r","entries":[],"lineAttestations":[{"component":"pkg:github/%s","line":"2.15","factFamily":%q,"completeness":"COMPLETE_REVIEWED_RULES_FOR_LINE","ruleIds":[],"releases":{"from":[{"version":"2.14.0","commit":%q}],"to":[{"version":"2.15.0","commit":%q}]},"evidence":{"basis":"mechanical","extractor":{"id":"crd.version-removal.awx-operator","version":"2.21.0","codeDigest":"sha256:%s"},"derivedAt":"2026-12-01T00:00:00Z","reviewedAt":"2026-12-01T00:00:00Z","validUntil":%q,"sources":[{"id":"crds-2-15-0","url":"https://github.com/%s/blob/%s/crd.yaml","revision":%q,"contentDigest":"sha256:%s","startLine":1,"endLine":2}]}}]}`,
		ownAttestedRepo, family, sha, sha, strings.Repeat("b", 64), validUntil, ownAttestedRepo, sha, sha, strings.Repeat("c", 64))
}

func ownFiles(t *testing.T, tr Tree, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(rel)), []byte(body))
	}
}

// gammaHead is headPin with gamma, which no catalogue lists, read and bound.
func gammaHead(repo string) coveragereport.LinesFile {
	f := headPin()
	p := entryOf("3.0.0", "3.1.0")
	p.Repository = repo
	f.Projects["gamma"] = p
	return f
}

func gammaSource(tags ...string) *pinTags {
	src := pinSource()
	src.tags["github.com/o/gamma"] = tags
	return src
}

func TestLinesPinOwnFileRepository(t *testing.T) {
	t.Parallel()
	target := ownTargetsDir + "target-gamma.json"
	cases := []struct {
		name      string
		files     func(*testing.T) map[string]string
		headOnly  bool
		repo      string // the head entry's repository
		tags      []string
		bound     string // the base entry's repository
		unchanged bool   // the head moves alpha alone
		older     bool   // the base entry also holds line 2.9
		want      []string
	}{
		{name: "target file", files: func(*testing.T) map[string]string { return map[string]string{target: ownTarget("gamma", "o/gamma")} }},
		{name: "table row", files: func(t *testing.T) map[string]string { return map[string]string{defaultTablePath: ownTable(t, "gamma", "o/gamma")} }},
		{name: "both agree", files: func(t *testing.T) map[string]string {
			return map[string]string{target: ownTarget("gamma", "o/gamma"), defaultTablePath: ownTable(t, "gamma", "o/gamma")}
		}},
		{name: "target and table differ", files: func(t *testing.T) map[string]string {
			return map[string]string{target: ownTarget("gamma", "o/gamma"), defaultTablePath: ownTable(t, "gamma", "o/other")}
		}, want: []string{"gamma", "target-gamma.json", "table.json", "github.com/o/gamma", "github.com/o/other"}},
		{name: "two target files", files: func(*testing.T) map[string]string {
			return map[string]string{target: ownTarget("gamma", "o/gamma"), ownTargetsDir + "target-gamma-two.json": ownTarget("gamma", "o/other")}
		}, want: []string{"gamma", "target-gamma.json", "target-gamma-two.json", "github.com/o/gamma", "github.com/o/other"}},
		{name: "invalid target file stops the run", unchanged: true, files: func(*testing.T) map[string]string {
			return map[string]string{ownTargetsDir + "target-omega.json": "{"}
		}, want: []string{"target-omega.json"}},
		{name: "target file the loader refuses", unchanged: true, files: func(*testing.T) map[string]string {
			return map[string]string{ownTargetsDir + "target-omega.json": ownTarget("sigma", "o/sigma")}
		}, want: []string{"target-omega.json"}},
		{name: "invalid table stops the run", unchanged: true, files: func(*testing.T) map[string]string {
			return map[string]string{defaultTablePath: "{}"}
		}, want: []string{"table"}},
		{name: "file only in the head", headOnly: true, files: func(*testing.T) map[string]string { return map[string]string{target: ownTarget("gamma", "o/gamma")} }, want: []string{"gamma: the base branch names no one GitHub repository"}},
		{name: "first binding lacks a line", older: true, files: func(*testing.T) map[string]string { return map[string]string{target: ownTarget("gamma", "o/gamma")} }, want: []string{"gamma: a first binding through the project's own files", "they lack 1 of its 2: 2.9"}},
		{name: "entry left unbound", repo: "-", files: func(*testing.T) map[string]string { return map[string]string{target: ownTarget("gamma", "o/gamma")} }, want: []string{"gamma: its entry must carry the repository o/gamma"}},
		{name: "bound repository edited in the file", bound: "o/gamma", repo: "o/other", files: func(*testing.T) map[string]string { return map[string]string{target: ownTarget("gamma", "o/other")} }, want: []string{"gamma: its repository is replaced"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			repo := "o/gamma"
			if c.repo == "-" {
				repo = ""
			} else if c.repo != "" {
				repo = c.repo
			}
			head := gammaHead(repo)
			if c.unchanged {
				head = headPin()
			}
			base := basePin()
			if c.older {
				base.Projects["gamma"] = entryOf("2.9.0", "3.0.0")
			}
			if c.bound != "" {
				p := base.Projects["gamma"]
				p.Repository = c.bound
				base.Projects["gamma"] = p
			}
			b, h := pinTrees(t, base, head, baseLandscape())
			to := b
			if c.headOnly {
				to = h
			}
			ownFiles(t, to, c.files(t))
			tags := c.tags
			if tags == nil {
				tags = []string{"v3.0.0", "v3.1.0"}
			}
			src := gammaSource(tags...)
			err := linesIntegrity(b, h, src, pinNow)
			if c.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Contains(src.calls, "github.com/o/gamma") {
					t.Fatalf("read %v", src.calls)
				}
				return
			}
			for _, want := range c.want {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("want a refusal containing %q, got %v", want, err)
				}
			}
		})
	}
}

// The landscape wins: a file naming another repository changes nothing.
func TestLinesPinLandscapeBeatsOwnFiles(t *testing.T) {
	t.Parallel()
	b, h := pinTrees(t, basePin(), headPin(), baseLandscape())
	ownFiles(t, b, map[string]string{ownTargetsDir + "target-alpha.json": ownTarget("alpha", "o/elsewhere")})
	src := pinSource()
	if err := linesIntegrity(b, h, src, pinNow); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(src.calls, []string{"github.com/o/alpha"}) {
		t.Fatalf("read %v", src.calls)
	}
}

func TestLinesPinAdmitsCommunityRowWithEvidence(t *testing.T) {
	t.Parallel()
	const later, past = "2027-02-01T00:00:00Z", "2026-12-19T00:00:00Z"
	const own = "pkg:github/o/delta"
	const forbid = "forbid_set_member"
	const crd = "crd.custom_resource_versions"
	cases := []struct {
		name, repo, pack string
		targetOnly       bool
		headOnly         bool
		landscape        []byte
		admitted         bool
	}{
		{name: "valid rule", pack: ownRule("delta", own, forbid, "active", later), admitted: true},
		{name: "current attestation", repo: ownAttestedRepo, pack: ownAttestation(crd, later), admitted: true},
		{name: "no evidence", pack: `{"schema":"s","revision":"r","entries":[]}`},
		{name: "expired rule", pack: ownRule("delta", own, forbid, "active", past)},
		{name: "withdrawn rule", pack: ownRule("delta", own, forbid, "withdrawn", later)},
		{name: "neutral rule only", pack: ownRule("delta", own, constraintengine.OperatorNoticeOneWay, "active", later)},
		{name: "rule of another project", pack: ownRule("sigma", own, forbid, "active", later)},
		{name: "rule of another component", pack: ownRule("delta", "pkg:github/o/sigma", forbid, "active", later)},
		{name: "expired attestation", repo: ownAttestedRepo, pack: ownAttestation(crd, past)},
		{name: "unreadable pack", pack: "{"},
		{name: "target file without a table row", targetOnly: true, pack: ownRule("delta", own, forbid, "active", later)},
		{name: "table and pack only in the head", headOnly: true, pack: ownRule("delta", own, forbid, "active", later)},
		{name: "repository already listed under another slug", pack: ownRule("delta", own, forbid, "active", later),
			landscape: admitLandscape([2]string{"sigma", "https://github.com/o/delta"})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			repo := c.repo
			if repo == "" {
				repo = "o/delta"
			}
			head := admitHead()
			p := head.Projects["delta"]
			p.Repository = repo
			head.Projects["delta"] = p
			landscape := c.landscape
			if landscape == nil {
				landscape = baseLandscape()
			}
			b, h := pinTrees(t, basePin(), head, landscape)
			files := map[string]string{cncfRulesPath: c.pack}
			if c.targetOnly {
				files[ownTargetsDir+"target-delta.json"] = ownTarget("delta", repo)
			} else {
				files[defaultTablePath] = ownTable(t, "delta", repo)
			}
			to := b
			if c.headOnly {
				to = h
			}
			ownFiles(t, to, files)
			src := admitSource()
			src.tags["github.com/"+repo] = src.tags["github.com/o/delta"]
			err := linesIntegrity(b, h, src, pinNow)
			if c.admitted && err != nil {
				t.Fatal(err)
			}
			if !c.admitted && err == nil {
				t.Fatal("admitted without current evidence")
			}
		})
	}
}

func TestRepinLinesReadsOwnFileRepository(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	ownFiles(t, base, map[string]string{ownTargetsDir + "target-gamma.json": ownTarget("gamma", "o/gamma")})
	got, err := RepinLines(base, produceListings(), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got.Refreshed, "gamma") {
		t.Fatalf("refreshed %v, kept %v", got.Refreshed, got.Kept)
	}
}

// The repository's own files resolve without a conflict.
func TestPinRepositoriesShippedFiles(t *testing.T) {
	t.Parallel()
	if _, err := pinRepositories(Tree{Root: repoRoot}); err != nil {
		t.Fatal(err)
	}
}
