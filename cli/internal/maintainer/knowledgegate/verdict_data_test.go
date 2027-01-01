// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// gatedDataFiles are the embedded data files that decide a verdict and that no
// automation writes: a change needs the owner.
var gatedDataFiles = []string{
	"cli/internal/certmanagervalues/source-contract-v1-latest.json",
	"cli/internal/certmanagervalues/source-contract-v1.json",
	"cli/internal/chartidentity/data/chart-app-versions.json",
	"cli/internal/cloudeventsstructuredjson/data/capability.json",
	"cli/internal/cloudeventsstructuredjson/data/profile.json",
	"cli/internal/cncfcheck/data/landscape-components.json",
	"cli/internal/cncfcheck/data/landscape-projects.json",
	"cli/internal/cncfcheck/data/priority-portfolio.json",
	"cli/internal/cncfprepare/cloudcustodian_latest_source_contract.json",
	"cli/internal/cncfprepare/opencost_latest_source_contract.json",
	"cli/internal/extract/helmvalues/targets.json",
	"cli/internal/extract/supersedefixture/reviewed-kubernetes-entries.json",
	"cli/internal/imageidentity/data/image-sources.json",
	"cli/internal/knowledgepin/root.json",
	"cli/internal/localcollector/assets/component-configuration-adapters-v3.json",
	"cli/internal/localcollector/assets/component-configuration-adapters.json",
	"cli/internal/projectcheck/data/projects.json",
	"cli/internal/prometheusmode/expected-vectors-v1.json",
	"cli/internal/prometheusmode/source-contract-v1.json",
	"cli/internal/scanlisted/data/readme-projects.json",
	"cli/internal/scanrun/data/kubernetes-removed.json",
	"cli/internal/spiffex509svid/data/capability.json",
	"cli/internal/spiffex509svid/data/profile.json",
	"cli/internal/tikvgcpv2/data/capability.json",
	"cli/internal/tikvgcpv2/data/profile.json",
}

// ungatedEmbeds are the embedded files that are not gate paths, each with why.
var ungatedEmbeds = map[string]string{
	cncfRulesPath:  "judged rule by rule by the gate",
	commRulesPath:  "judged rule by rule by the gate",
	cncfAttestPath: "regenerated and compared by the gate",
	commAttestPath: "regenerated and compared by the gate",
	"cli/internal/chartidentity/data/chart-sources.json":                    "written by the evidence renewal; a changed row is counted",
	"cli/internal/customresources/table.json":                               "written by onboarding; a changed row is counted",
	"cli/internal/extract/changelogentries/targets.json":                    "written by the changelog rows lane; a changed row is counted",
	"cli/internal/maintainer/coveragereport/data/declared-unknown.json":     "coverage report only, no verdict",
	"cli/internal/maintainer/coveragereport/data/family-applicability.json": "coverage report only, no verdict",
	"cli/internal/maintainer/coveragereport/data/tiers.json":                "coverage report only, no verdict",
	"cli/internal/maintainer/onboardbundle/schema.json":                     "shape of an onboarding bundle, no verdict",
	"cli/internal/tools/kindval/controls.json":                              "controls of a test tool, no verdict",
}

// crdTargets are the extractor targets: onboarding adds them, and one that
// attests is a gate change (attest_paths.go).
const crdTargets = "cli/internal/extract/crdversions/target-"

// Every file the module embeds is a gate path or is on the list above with a
// reason, so a new data file cannot arrive outside the gate unnoticed.
func TestEmbeddedDataIsGatedOrListed(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-f", "{{range .EmbedFiles}}{{$.Dir}}/{{.}}\n{{end}}", "./...")
	cmd.Dir = filepath.Join(root, cliDir)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	l := DefaultLayout()
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		// The extractors embed their own Go sources to digest them; those
		// are code, not data.
		if line == "" || strings.HasSuffix(line, ".go") {
			continue
		}
		rel, err := filepath.Rel(root, line)
		if err != nil {
			t.Fatal(err)
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, crdTargets) {
			continue
		}
		seen[rel] = true
		listed := ungatedEmbeds[rel] != ""
		switch {
		case l.gatePath(rel) && listed:
			t.Errorf("%s is a gate path and also listed as ungated", rel)
		case !l.gatePath(rel) && !listed:
			t.Errorf("%s is embedded, not a gate path and not listed with a reason", rel)
		}
	}
	for rel := range ungatedEmbeds {
		if !seen[rel] {
			t.Errorf("%s is listed but no package embeds it", rel)
		}
	}
	for _, rel := range gatedDataFiles {
		if !seen[rel] {
			t.Errorf("%s is named as gated data but no package embeds it", rel)
		}
	}
}

// editedFixture is a change of one data file by a trailing newline: the bytes
// differ and the content stays valid.
func editedFixture(t *testing.T, file string) gatePathFixture {
	t.Helper()
	base, head := trees(t)
	f := gatePathFixture{signFixture: pinFixture(t, base, head, "unused"), file: file}
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}
	f.write(t, f.base, string(raw))
	f.write(t, f.head, string(raw)+"\n")
	return f
}

func gatePathCheckOK(t *testing.T, r *Report) bool {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == checkGatePaths {
			return c.OK
		}
	}
	t.Fatal("no gate-paths check")
	return false
}

func TestVerdictDataFilesNeedOwnerApproval(t *testing.T) {
	t.Parallel()
	for _, file := range gatedDataFiles {
		t.Run(file, func(t *testing.T) {
			f := editedFixture(t, file)
			if gatePathCheckOK(t, f.run(t, "pr-42")) {
				t.Fatal("admitted without an approval")
			}
			f.sign(t, "pr-42")
			if !gatePathCheckOK(t, f.run(t, "pr-42")) {
				t.Fatal("the owner approval is not accepted")
			}
		})
	}
}

func TestVerdictDataFilesRefuseBotKey(t *testing.T) {
	t.Parallel()
	for _, file := range gatedDataFiles {
		t.Run(file, func(t *testing.T) {
			if botGatePathAllowed(file) {
				t.Fatal("bot-signable")
			}
			f := editedFixture(t, file)
			l := newBotLab(t)
			l.base, l.head = f.base, f.head
			l.pin()
			subject, _, err := GatePathsApprovalSubject(l.layout, l.base, l.head, "pr-42")
			if err != nil {
				t.Fatal(err)
			}
			l.both(l.head, l.gate, ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-42", DecidedAt: rfc(gateNow.Add(-time.Hour)),
				Decision: "approve", Identity: botG, Pack: GatePathsPack, RuleID: "pr-42", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths})
			r := runGate(t, Options{Base: l.base, Head: l.head, CandidateID: "pr-42", BotBaseIsTip: true})
			requireFail(t, r, "switched off")
		})
	}
}

const (
	chartSourcesPath = "cli/internal/chartidentity/data/chart-sources.json"
	targetsPath      = "cli/internal/extract/changelogentries/targets.json"

	tableFixture = `{"projects":[
{"slug":"a","catalog":"community","upstream":{"repository":"https://github.com/o/a","license":"x"},"factProject":"a","component":"pkg:a","groups":[{"name":"a.io","source":"s1"},{"name":"s.io","source":"s2","kinds":["K","L"]}]},
{"slug":"b","catalog":"cncf","factProject":"b","component":"pkg:b","groups":[{"name":"b.io","source":"s3"}]}],
"reserved":[{"name":"r.io","owner":"a","repository":"https://github.com/o/a","reason":"x"}]}`

	chartFixture = `{"records":[
{"repoURL":"https://c.example","chart":"a","component":"pkg:a","project":"a","evidence":{"state":"active","reviewedAt":"2026-01-01T00:00:00Z","validUntil":"2027-01-01T00:00:00Z","sources":["one"]}},
{"repoURL":"https://c.example","chart":"b","component":"pkg:b","project":"b","evidence":{"state":"withdrawn","reviewedAt":"2026-01-01T00:00:00Z","validUntil":"2027-01-01T00:00:00Z","sources":["one"]}}]}`

	targetsFixture = `{"rows":[
{"component":"a","repo":"github.com/o/a","form":"changelog-file","path":"CHANGELOG.md","boundaryStyles":["x"]},
{"component":"b","repo":"github.com/o/b","form":"post-tag"}]}`
)

// verdictDataCases are head edits of the three fixtures with the number of rows
// each counts as loosened.
var verdictDataCases = []struct {
	name, file, base, old, new string
	want                       int
}{
	{"table unchanged", defaultTablePath, tableFixture, "", "", 0},
	{"table project removed", defaultTablePath, tableFixture, "},\n{\"slug\":\"b\",\"catalog\":\"cncf\",\"factProject\":\"b\",\"component\":\"pkg:b\",\"groups\":[{\"name\":\"b.io\",\"source\":\"s3\"}]}]", "}]", 1},
	{"table group removed", defaultTablePath, tableFixture, `{"name":"a.io","source":"s1"},`, "", 1},
	{"table kind removed", defaultTablePath, tableFixture, `["K","L"]`, `["K"]`, 1},
	{"table whole group narrowed", defaultTablePath, tableFixture, `"source":"s1"}`, `"source":"s1","kinds":["K"]}`, 1},
	{"table component re-pointed", defaultTablePath, tableFixture, `"component":"pkg:b"`, `"component":"pkg:z"`, 1},
	{"table repository re-pointed", defaultTablePath, tableFixture, `"upstream":{"repository":"https://github.com/o/a"`, `"upstream":{"repository":"https://github.com/o/z"`, 1},
	{"table reserved owner changed", defaultTablePath, tableFixture, `"owner":"a"`, `"owner":"b"`, 1},
	{"table two rows", defaultTablePath, tableFixture, `"factProject"`, `"factProjectX"`, 2},
	{"table kind added", defaultTablePath, tableFixture, `["K","L"]`, `["K","L","M"]`, 1},
	{"table group added", defaultTablePath, tableFixture, `{"name":"a.io","source":"s1"},`, `{"name":"a.io","source":"s1"},{"name":"n.io","source":"s4"},`, 1},
	{"table group and kind added to one project", defaultTablePath, tableFixture, `{"name":"a.io","source":"s1"},{"name":"s.io","source":"s2","kinds":["K","L"]}`, `{"name":"a.io","source":"s1"},{"name":"n.io","source":"s4"},{"name":"s.io","source":"s2","kinds":["K","L","M"]}`, 1},
	{"table project added", defaultTablePath, tableFixture, `{"projects":[`, `{"projects":[{"slug":"c","catalog":"cncf","factProject":"c","component":"pkg:c","groups":[{"name":"c.io","source":"s5"}]},`, 1},
	{"table reserved added", defaultTablePath, tableFixture, `"reserved":[`, `"reserved":[{"name":"q.io","owner":"b","repository":"https://github.com/o/b","reason":"x"},`, 1},
	{"table kinds reordered", defaultTablePath, tableFixture, `["K","L"]`, `["L","K"]`, 0},
	{"table provenance changed", defaultTablePath, tableFixture, `"source":"s3"`, `"source":"s9"`, 0},
	{"chart row removed", chartSourcesPath, chartFixture, `{"repoURL":"https://c.example","chart":"a","component":"pkg:a","project":"a","evidence":{"state":"active","reviewedAt":"2026-01-01T00:00:00Z","validUntil":"2027-01-01T00:00:00Z","sources":["one"]}},`, "", 1},
	{"chart row renamed", chartSourcesPath, chartFixture, `"chart":"a"`, `"chart":"c"`, 2},
	{"chart re-pointed", chartSourcesPath, chartFixture, `"component":"pkg:a"`, `"component":"pkg:z"`, 1},
	{"chart withdrawn", chartSourcesPath, chartFixture, `"state":"active"`, `"state":"withdrawn"`, 1},
	{"chart expires earlier", chartSourcesPath, chartFixture, `"validUntil":"2027-01-01T00:00:00Z","sources":["one"]}},`, `"validUntil":"2026-02-01T00:00:00Z","sources":["one"]}},`, 1},
	{"chart expiry unreadable", chartSourcesPath, chartFixture, `"validUntil":"2027-01-01T00:00:00Z","sources":["one"]}},`, `"validUntil":"never","sources":["one"]}},`, 1},
	{"chart renewal", chartSourcesPath, chartFixture, `"reviewedAt":"2026-01-01T00:00:00Z","validUntil":"2027-01-01T00:00:00Z","sources":["one"]`, `"reviewedAt":"2026-06-01T00:00:00Z","validUntil":"2027-06-01T00:00:00Z","sources":["two"]`, 2},
	{"chart new evidence, same end", chartSourcesPath, chartFixture, `"reviewedAt":"2026-01-01T00:00:00Z","validUntil":"2027-01-01T00:00:00Z","sources":["one"]`, `"reviewedAt":"2026-06-01T00:00:00Z","validUntil":"2027-01-01T00:00:00Z","sources":["two"]`, 0},
	{"chart row added", chartSourcesPath, chartFixture, `{"records":[`, `{"records":[{"repoURL":"https://c.example","chart":"n","component":"pkg:n","project":"n","evidence":{"state":"active","validUntil":"2027-01-01T00:00:00Z"}},`, 1},
	{"chart reactivated", chartSourcesPath, chartFixture, `"state":"withdrawn"`, `"state":"active"`, 1},
	{"chart expires later", chartSourcesPath, chartFixture, `"validUntil":"2027-01-01T00:00:00Z","sources":["one"]}},`, `"validUntil":"2028-01-01T00:00:00Z","sources":["one"]}},`, 1},
	{"targets row removed", targetsPath, targetsFixture, `,
{"component":"b","repo":"github.com/o/b","form":"post-tag"}`, "", 1},
	{"targets row renamed", targetsPath, targetsFixture, `"component":"b"`, `"component":"c"`, 2},
	{"targets row repeated unchanged", targetsPath, targetsFixture, `"form":"post-tag"}`, `"form":"post-tag"},{"component":"b","repo":"github.com/o/b","form":"post-tag"}`, 0},
	{"targets row repeated weaker", targetsPath, targetsFixture, `"form":"post-tag"}`, `"form":"post-tag"},{"component":"b","repo":"github.com/z/b","form":"post-tag"}`, 1},
	{"targets weaker copy first", targetsPath, targetsFixture, `{"component":"b",`, `{"component":"b","repo":"github.com/z/b","form":"post-tag"},{"component":"b",`, 1},
	{"targets re-pointed", targetsPath, targetsFixture, `"path":"CHANGELOG.md"`, `"path":"NOTES.md"`, 1},
	{"targets field dropped", targetsPath, targetsFixture, `,"boundaryStyles":["x"]`, "", 1},
	{"targets row added", targetsPath, targetsFixture, `"form":"post-tag"}`, `"form":"post-tag"},{"component":"d","repo":"github.com/o/d","form":"post-tag"}`, 1},
	{"targets respaced", targetsPath, targetsFixture, `["x"]`, `[ "x" ]`, 0},
	{"targets members reordered", targetsPath, targetsFixture, `"repo":"github.com/o/b","form":"post-tag"`, `"form":"post-tag","repo":"github.com/o/b"`, 0},
	{"targets floor added", targetsPath, targetsFixture, `"form":"post-tag"}`, `"form":"post-tag","floor":"9.0.0"}`, 1},
	{"targets floor changed", targetsPath, targetsFloorFixture, `"floor":"1.0.0"`, `"floor":"9.0.0"`, 1},
	{"targets minimum added", targetsPath, targetsFixture, `"form":"post-tag"}`, `"form":"post-tag","minLocatedNewest":1}`, 1},
	{"targets minimum changed", targetsPath, targetsFloorFixture, `"minLocatedNewest":9007199254740993`, `"minLocatedNewest":9007199254740992`, 1},
}

const targetsFloorFixture = `{"rows":[{"component":"a","floor":"1.0.0","minLocatedNewest":9007199254740993}]}`

// The daily count reads main's history through an export limited to the paths
// classification reads; the three counted files must be among them.
func TestDailyCountCountsVerdictDataRows(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	for name, c := range map[string]struct {
		file, base, old, new string
		want                 int
	}{
		"table group":   {defaultTablePath, tableFixture, `{"name":"a.io","source":"s1"},`, "", 1},
		"chart row":     {chartSourcesPath, chartFixture, `"chart":"a"`, `"chart":"c"`, 2},
		"targets row":   {targetsPath, targetsFixture, `"component":"b"`, `"component":"c"`, 2},
		"targets added": {targetsPath, targetsFixture, `"form":"post-tag"}`, `"form":"post-tag"},{"component":"d"}`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			work, _ := trees(t)
			f := gatePathFixture{file: c.file}
			f.write(t, work, c.base)
			gitIn(t, work.Root, "init", "-q")
			root := commitAll(t, work.Root, "base")
			f.write(t, work, strings.ReplaceAll(c.base, c.old, c.new))
			head := commitAll(t, work.Root, "bot edits data")
			bot := DefaultBotLogin
			n, err := DailyCount(context.Background(), DefaultLayout(), filepath.Join(work.Root, ".git"),
				[]DailyCommit{{SHA: head, Parent: &root, Author: &bot}}, DefaultBotLogin)
			if err != nil || n != c.want {
				t.Fatalf("count %d err %v, want %d", n, err, c.want)
			}
		})
	}
}

// Row order says nothing; a file that is new in the head adds all its rows.
func TestVerdictDataRowOrderAndNewFile(t *testing.T) {
	t.Parallel()
	loosening := func(t *testing.T, b, h Tree) int {
		t.Helper()
		r, err := Limits(Options{Layout: DefaultLayout(), Base: b, Head: h, Now: gateNow})
		if err != nil {
			t.Fatal(err)
		}
		return r.Totals.Loosening
	}
	for _, c := range []struct {
		file, fixture, member string
		rows                  int
	}{
		{defaultTablePath, tableFixture, "projects", 3},
		{chartSourcesPath, chartFixture, "records", 2},
		{targetsPath, targetsFixture, "rows", 2},
	} {
		t.Run(c.member, func(t *testing.T) {
			var doc map[string][]json.RawMessage
			if err := json.Unmarshal([]byte(c.fixture), &doc); err != nil {
				t.Fatal(err)
			}
			slices.Reverse(doc[c.member])
			reversed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			b, h := dataTrees(t, c.file, c.fixture, string(reversed))
			if n := loosening(t, b, h); n != 0 {
				t.Fatalf("reordered rows: loosening %d", n)
			}
			if err := os.Remove(filepath.Join(b.Root, filepath.FromSlash(c.file))); err != nil {
				t.Fatal(err)
			}
			if n := loosening(t, b, h); n != c.rows {
				t.Fatalf("new file: loosening %d, want %d", n, c.rows)
			}
		})
	}
}

func dataTrees(t *testing.T, file, base, head string) (Tree, Tree) {
	t.Helper()
	b, h := trees(t)
	f := gatePathFixture{file: file}
	f.write(t, b, base)
	f.write(t, h, head)
	return b, h
}

func TestVerdictDataRowsCountAsLoosening(t *testing.T) {
	t.Parallel()
	for _, c := range verdictDataCases {
		t.Run(c.name, func(t *testing.T) {
			head := c.base
			if c.old != "" {
				if !strings.Contains(c.base, c.old) {
					t.Fatal("the edit does not apply")
				}
				head = strings.ReplaceAll(c.base, c.old, c.new)
			}
			b, h := dataTrees(t, c.file, c.base, head)
			r, err := Limits(Options{Layout: DefaultLayout(), Base: b, Head: h, Now: gateNow})
			if err != nil {
				t.Fatal(err)
			}
			if r.Totals.Loosening != c.want || r.Limits.Loosening != c.want {
				t.Fatalf("loosening %d, limit %d, want %d", r.Totals.Loosening, r.Limits.Loosening, c.want)
			}
		})
	}
}

// What a counted row does: the cap, the daily cap and the kill switch refuse
// it. Below them the gate passes without an approval.
func TestVerdictDataLooseningLimits(t *testing.T) {
	t.Parallel()
	head := strings.ReplaceAll(targetsFixture, "github.com/o/", "github.com/z/")
	limits := func(t *testing.T, mut func(Tree, *Options)) *Report {
		b, h := dataTrees(t, targetsPath, targetsFixture, head)
		o := Options{Layout: DefaultLayout(), Base: b, Head: h, Now: gateNow}
		if mut != nil {
			mut(h, &o)
		}
		r, err := Limits(o)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := limits(t, nil); !r.Passed() || r.Totals.Loosening != 2 {
		t.Fatalf("under the caps: pass %v, loosening %d", r.Passed(), r.Totals.Loosening)
	}
	requireFail(t, limits(t, func(_ Tree, o *Options) { o.MaxLoosening = 1 }), "limits")
	day := DefaultMaxDailyLoosening - 1
	requireFail(t, limits(t, func(_ Tree, o *Options) { o.DailyLoosening = &day }), "limits/daily")
	requireFail(t, limits(t, func(h Tree, _ *Options) {
		writeFile(t, filepath.Join(h.Root, filepath.FromSlash(DefaultLayout().PausePath)), []byte("x"))
	}), "kill-switch")
}

// A changed data file the gate cannot read is refused, never counted as zero.
func TestVerdictDataUnreadableRefused(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ file, base, head string }{
		"not json":         {defaultTablePath, tableFixture, "nonsense"},
		"repeated member":  {targetsPath, targetsFixture, `{"rows":[],"rows":[]}`},
		"unreadable base":  {targetsPath, "nonsense", targetsFixture},
		"row without name": {targetsPath, targetsFixture, `{"rows":[{"repo":"x"}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			b, h := dataTrees(t, c.file, c.base, c.head)
			if _, err := Limits(Options{Layout: DefaultLayout(), Base: b, Head: h, Now: gateNow}); err == nil {
				t.Fatal("no error")
			}
		})
	}
	t.Run("file deleted", func(t *testing.T) {
		b, h := dataTrees(t, chartSourcesPath, chartFixture, chartFixture)
		if err := os.Remove(filepath.Join(h.Root, filepath.FromSlash(chartSourcesPath))); err != nil {
			t.Fatal(err)
		}
		r, err := Limits(Options{Layout: DefaultLayout(), Base: b, Head: h, Now: gateNow})
		if err != nil {
			t.Fatal(err)
		}
		if r.Totals.Loosening != 2 {
			t.Fatalf("loosening %d, want 2", r.Totals.Loosening)
		}
	})
}
