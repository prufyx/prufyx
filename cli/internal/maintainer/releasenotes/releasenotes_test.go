// SPDX-License-Identifier: AGPL-3.0-only

package releasenotes

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func fixtureRules(entries string, lines string) string {
	return `{"entries":[` + entries + `],"lineAttestations":[` + lines + `]}`
}

func entry(project, id string) string {
	return `{"project":"` + project + `","rule":{"id":"` + id + `"}}`
}

func att(component, line string) string {
	return `{"component":"pkg:github/` + component + `","line":"` + line + `"}`
}

const k8s = "kubernetes/kubernetes"

func fromFiles() map[string]string {
	return map[string]string{
		cncfRulesPath: fixtureRules(strings.Join([]string{entry("a", "a.1"), entry("a", "a.2"), entry("b", "b.1")}, ","),
			strings.Join([]string{att(k8s, "1.36"), att("x/lib", "1.9")}, ",")),
		projectRulesPath: fixtureRules("", ""),
		inventoryPath: `{"counts":{"selectedSourceProjects":2,"selectedSourceOnlyProjects":0,"executableProjects":2,"cncfSourceRules":3,"cncfRuleProjects":2,"communityProjectSourceRules":0,"communityProjectRuleProjects":0},
"projects":[{"projectID":"a","displayName":"A","supportState":"executable"},{"projectID":"b","displayName":"B","supportState":"selected_source_only"}],"withdrawnRules":[]}`,
	}
}

func toFiles() map[string]string {
	return map[string]string{
		cncfRulesPath: fixtureRules(strings.Join([]string{entry("a", "a.1"), entry("a", "a.3"), entry("b", "b.1"), entry("c", "c.1"), entry("c", "c.2")}, ","),
			strings.Join([]string{att(k8s, "1.36"), att(k8s, "1.37"), att("x/lib", "1.9"), att("x/lib", "1.10")}, ",")),
		projectRulesPath: fixtureRules(entry("d", "d.1"), ""),
		inventoryPath: `{"counts":{"selectedSourceProjects":5,"selectedSourceOnlyProjects":1,"executableProjects":4,"cncfSourceRules":4,"cncfRuleProjects":3,"communityProjectSourceRules":1,"communityProjectRuleProjects":1},
"projects":[{"projectID":"a","displayName":"A","supportState":"executable"},{"projectID":"b","displayName":"B","supportState":"executable_with_selected_source_records"},
{"projectID":"c","displayName":"C","supportState":"executable"},{"projectID":"d","displayName":"D","supportState":"executable"},{"projectID":"e","displayName":"E","supportState":"selected_source_only"}],
"withdrawnRules":[{"ruleID":"a.3"}]}`,
		onboardingDir + "/ob-1.json": `{"schema":"s","record":{"batchId":"ob-1","decision":"approve","projects":[
{"slug":"dex","catalog":"cncf","kind":"new","proof":{"pair":{"fromTag":"v2.45.0","toTag":"v2.46.0"}}},
{"slug":"k8up","catalog":"cncf","kind":"new","proof":{"pair":{"fromTag":"v2.15.0","toTag":"v2.16.0"}}}]}}`,
		onboardingDir + "/ob-3.json": `{"schema":"s","record":{"batchId":"ob-3","decision":"approve","projects":[]}}`,
		onboardingDir + "/ob-2.json": `{"schema":"s","record":{"batchId":"ob-2","decision":"reject","projects":[
{"slug":"zed","catalog":"community","kind":"new","proof":{"pair":{"fromTag":"v1","toTag":"v2"}}}]}}`,
	}
}

func render(t *testing.T, from, to map[string]string) string {
	t.Helper()
	a, err := ReadSnapshot(DirTree{writeTree(t, from)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ReadSnapshot(DirTree{writeTree(t, to)})
	if err != nil {
		t.Fatal(err)
	}
	return mustRender(t, a, b, Options{FromLabel: "v1", ToLabel: "main", PRs: []PR{{Number: 7, Title: "Add thing"}, {Title: "Merge branch 'x'"}}})
}

func TestRenderFixtureTrees(t *testing.T) {
	out := render(t, fromFiles(), toFiles())
	for _, want := range []string{
		"| Projects with at least one executable check | 2 | 4 | +2 |",
		"| Projects catalogued with retained public sources | 2 | 5 | +3 |",
		"| CNCF source rules, active | 3 | 4 | +1 |",
		"| Line attestations | 2 | 4 | +2 |",
		"| Kubernetes minors with a line attestation | 1 | 2 | +1 |",
		"| A/B decided (whole release-line pair; Kubernetes served-API only pairs excluded) | 2 | 2 | 0 |",
		"| Kubernetes served-API (decided) | 0 | 0 | 0 |",
		"| Gap (G) | 1 | 2 | +1 |",
		"| Upgrades between consecutive release lines | 4 | 6 | +2 |",
		"### Coverage since the previous release",
		"### Projects added to the support inventory (3)",
		"- `c` (C): executable check",
		"- `e` (E): source-only, no check",
		"### Catalogued projects that gained their first executable check (1)\n\n- `b` (B)",
		"### Rules by project (4 added, 1 removed)",
		"| CNCF | `a` | 1 | 1 | 2 |",
		"| CNCF | `c` | 2 | 0 | 2 |",
		"| community-project | `d` | 1 | 0 | 1 |",
		"### Rules newly withdrawn (1)\n\n- `a.3`",
		"- `x/lib`: 2 now; new lines 1.10",
		"- `kubernetes/kubernetes`: 2 now; new lines 1.37",
		"Lines with a line attestation (2): 1.36, 1.37. New since `v1`: 1.37.",
		"### Onboarding batches (2 approved, 2 project entries)",
		"- batch `ob-1`, decision `approve`:\n  - `dex` (cncf, new): proof pair v2.45.0 to v2.46.0",
		"- batch `ob-2`, decision `reject`:",
		"- batch `ob-3`, decision `approve`:",
		"- #7 Add thing\n- Merge branch 'x'",
		"decided is not safe",
		"A catalogued project is not tested coverage",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "does not exist") {
		t.Errorf("unexpected missing-file note:\n%s", out)
	}
	if again := render(t, fromFiles(), toFiles()); again != out {
		t.Error("output is not deterministic")
	}
}

func TestRenderEmptyFromTree(t *testing.T) {
	out := render(t, map[string]string{"unrelated": "x"}, toFiles())
	for _, want := range []string{
		"`" + cncfRulesPath + "` does not exist in `v1`; it counts as empty there.",
		"| Projects with at least one executable check | n/a | n/a | n/a |",
		"### Projects added to the support inventory (5)",
		"### Rules by project (6 added, 0 removed)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
}

func TestRenderNoChange(t *testing.T) {
	out := render(t, toFiles(), toFiles())
	for _, want := range []string{
		"### Projects added to the support inventory (0)\n\nNo project was added.",
		"No rule was added or removed.",
		"### Onboarding batches (0 approved, 0 project entries)",
		"No line attestation was added or removed.",
		"| Projects with at least one executable check | 4 | 4 | 0 |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
}

func TestReadSnapshotRejectsBadData(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"bad json":          {cncfRulesPath: "{"},
		"rule without id":   {cncfRulesPath: `{"entries":[{"project":"a","rule":{}}]}`},
		"batch without id":  {onboardingDir + "/x.json": `{"record":{}}`},
		"inventory garbage": {inventoryPath: `[]`},
	} {
		if _, err := ReadSnapshot(DirTree{writeTree(t, files)}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// A content-bound onboarding file (cb-<change digest>.json) holds a bundle and
// has no batchId. The snapshot reads the change its name names, labelled
// cb-<first 12 of the digest>, and no other change of the bundle.
func TestReadSnapshotContentBoundFile(t *testing.T) {
	own := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	name := onboardingDir + "/cb-" + own + ".json"
	body := `{"schema":"prufyx.io/knowledge-approval/content-v1","record":{"decision":"approve","kind":"onboarding","bundle":[
{"changeDigest":"sha256:` + other + `","projects":[{"slug":"zed","catalog":"cncf","kind":"new","proof":{"pair":{"fromTag":"v1","toTag":"v2"}}}]},
{"changeDigest":"sha256:` + own + `","projects":[{"slug":"dex","catalog":"cncf","kind":"new","proof":{"pair":{"fromTag":"v2.45.0","toTag":"v2.46.0"}}}]}]}}`
	s, err := ReadSnapshot(DirTree{writeTree(t, map[string]string{name: body})})
	if err != nil {
		t.Fatalf("content-bound file: %v", err)
	}
	got := s.Onboarding["cb-"+own[:12]]
	if len(got) != 1 || got[0].Slug != "dex" || got[0].FromTag != "v2.45.0" || got[0].Decision != "approve" {
		t.Errorf("onboarding = %+v", s.Onboarding)
	}
	if len(s.Onboarding) != 1 {
		t.Errorf("only the named change is read, got %v", s.Onboarding)
	}
}

func TestReadSnapshotContentBoundFileFailsClosed(t *testing.T) {
	own := strings.Repeat("ab", 32)
	name := onboardingDir + "/cb-" + own + ".json"
	for label, body := range map[string]string{
		"no item for the name": `{"record":{"decision":"approve","bundle":[{"changeDigest":"sha256:` + strings.Repeat("cd", 32) + `","projects":[]}]}}`,
		"empty bundle":         `{"record":{"decision":"approve","bundle":[]}}`,
		"bad json":             `{`,
		"two items for the name": `{"record":{"decision":"approve","bundle":[{"changeDigest":"sha256:` + own + `","projects":[]},{"changeDigest":"sha256:` + own + `","projects":[]}]}}`,
	} {
		if _, err := ReadSnapshot(DirTree{writeTree(t, map[string]string{name: body})}); err == nil {
			t.Errorf("%s: no error", label)
		}
	}
	// A name that is not exactly cb-<64 lower-case hex>.json keeps the strict
	// batchId rule, so a near-miss never reads as a content-bound file.
	good := `{"record":{"decision":"approve","bundle":[{"changeDigest":"sha256:` + own + `","projects":[]}]}}`
	for label, n := range map[string]string{
		"upper-case hex": onboardingDir + "/cb-" + strings.ToUpper(own) + ".json",
		"short digest":   onboardingDir + "/cb-" + own[:62] + ".json",
	} {
		if _, err := ReadSnapshot(DirTree{writeTree(t, map[string]string{n: good})}); err == nil {
			t.Errorf("%s: no error", label)
		}
	}
	// A content-bound file beside a legacy batch file reads both.
	both := map[string]string{
		name:                       good,
		onboardingDir + "/ob-9.json": `{"record":{"batchId":"ob-9","decision":"approve","projects":[]}}`,
	}
	s, err := ReadSnapshot(DirTree{writeTree(t, both)})
	if err != nil {
		t.Fatalf("both kinds: %v", err)
	}
	if _, ok := s.Decisions["cb-"+own[:12]]; !ok || s.Decisions["ob-9"] != "approve" {
		t.Errorf("decisions = %v", s.Decisions)
	}
}

func TestLineOrder(t *testing.T) {
	got := sortedLines(map[string]bool{"1.10": true, "1.9": true, "0.50": true, "1.2": true, "1.1": true})
	if want := "0.50 1.1 1.2 1.9 1.10"; strings.Join(got, " ") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
}

func TestParsePRs(t *testing.T) {
	log := "Merge pull request #12 from prufyx/feat/x\x1f\nAdd the thing\n\nMore text\x1e\n" +
		"Merge pull request #13 from prufyx/feat/y\x1f\x1e\n" +
		"Merge branch 'main' of somewhere\x1f\x1e\n"
	got := parsePRs(log)
	want := []PR{{12, "Add the thing"}, {13, "Merge pull request #13 from prufyx/feat/y"}, {0, "Merge branch 'main' of somewhere"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("pr %d = %v, want %v", i, got[i], want[i])
		}
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=T", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestGitTreesAndMergedPRs(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := writeTree(t, fromFiles())
	git(t, repo, "init", "-q", "-b", "main")
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-q", "-m", "base")
	git(t, repo, "tag", "-a", "v1", "-m", "v1")
	git(t, repo, "checkout", "-q", "-b", "feat")
	for name, content := range toFiles() {
		p := filepath.Join(repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-q", "-m", "data")
	git(t, repo, "checkout", "-q", "main")
	git(t, repo, "merge", "-q", "--no-ff", "feat", "-m", "Merge pull request #5 from prufyx/feat\n\nOnboard project c")

	a, err := ReadSnapshot(GitTree{Repo: repo, Rev: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ReadSnapshot(GitTree{Repo: repo, Rev: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	want := render(t, fromFiles(), toFiles())
	prs, err := MergedPRs(repo, "v1", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if len(prs) != 1 || prs[0] != (PR{5, "Onboard project c"}) {
		t.Fatalf("prs = %v", prs)
	}
	got := mustRender(t, a, b, Options{FromLabel: "v1", ToLabel: "main", PRs: []PR{{Number: 7, Title: "Add thing"}, {Title: "Merge branch 'x'"}}})
	if got != want {
		t.Errorf("git trees and directory trees disagree:\n%s", got)
	}

	if _, err := (GitTree{Repo: repo, Rev: "nope"}).Read(readmePath); err == nil {
		t.Error("unknown revision accepted")
	}
	if _, err := (GitTree{Repo: repo, Rev: "-x"}).Read(readmePath); err == nil {
		t.Error("option-shaped revision accepted")
	}
	if _, err := (GitTree{Repo: repo, Rev: "v1"}).Read("missing"); err == nil || !isNotExist(err) {
		t.Errorf("missing path error = %v", err)
	}
	if names, err := (GitTree{Repo: repo, Rev: "v1"}).List(onboardingDir); err != nil || len(names) != 0 {
		t.Errorf("v1 onboarding = %v, %v", names, err)
	}
	if names, err := (GitTree{Repo: repo, Rev: "HEAD"}).List(onboardingDir); err != nil || len(names) != 3 {
		t.Errorf("HEAD onboarding = %v, %v", names, err)
	}
	if _, err := MergedPRs(repo, "-x", "HEAD"); err == nil {
		t.Error("option-shaped revision accepted by MergedPRs")
	}
}

func isNotExist(err error) bool { return strings.Contains(err.Error(), fs.ErrNotExist.Error()) }

func TestReplaceBlock(t *testing.T) {
	doc := "# Changelog\n\n## [Unreleased]\n\n" + MarkerBegin + "\nold\nlines\n" + MarkerEnd + "\n\n### Added\n"
	got, err := ReplaceBlock(doc, "new block\n")
	if err != nil {
		t.Fatal(err)
	}
	want := "# Changelog\n\n## [Unreleased]\n\n" + MarkerBegin + "\n\nnew block\n\n" + MarkerEnd + "\n\n### Added\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	again, err := ReplaceBlock(got, "new block\n")
	if err != nil || again != got {
		t.Errorf("update is not idempotent: %q, %v", again, err)
	}
	for name, bad := range map[string]string{
		"no markers":    "# Changelog\n",
		"end first":     MarkerEnd + "\n" + MarkerBegin + "\n",
		"only begin":    MarkerBegin + "\n",
		"two begins":    MarkerBegin + "\n" + MarkerBegin + "\n" + MarkerEnd + "\n",
		"two ends":      MarkerBegin + "\n" + MarkerEnd + "\n" + MarkerEnd + "\n",
		"inline marker": "text " + MarkerBegin + "\n" + MarkerEnd + "\n",
	} {
		if _, err := ReplaceBlock(bad, "x"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestRenderLevelAndCommits(t *testing.T) {
	a, _ := ReadSnapshot(DirTree{writeTree(t, fromFiles())})
	b, _ := ReadSnapshot(DirTree{writeTree(t, toFiles())})
	out := mustRender(t, a, b, Options{FromLabel: "v1", ToLabel: "main", FromCommit: "aaa", ToCommit: "bbb", Level: 4, PRNote: "No git."})
	for _, want := range []string{"Changes from `v1` (aaa) to `main` (bbb)", "\n#### Summary\n", "\n#### Merged pull requests\n\nNo git."} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "\n### ") {
		t.Error("a level 3 heading remains")
	}
}

func crdTable(entries ...string) string {
	return `{"schema":"s","projects":[` + strings.Join(entries, ",") + `],"reserved":[]}`
}

func crdFix(slug, catalog string, groups int) string {
	g := make([]string, groups)
	for i := range g {
		g[i] = `{"name":"g` + string(rune('a'+i)) + `.io","source":"https://example.invalid/x"}`
	}
	return `{"slug":"` + slug + `","catalog":"` + catalog + `","groups":[` + strings.Join(g, ",") + `]}`
}

func TestRenderCustomResourceTable(t *testing.T) {
	toTable := crdTable(crdFix("zeta", "cncf", 2), crdFix("alpha", "community", 1), crdFix("kept", "cncf", 1))
	tests := []struct {
		name    string
		from    map[string]string
		to      map[string]string
		want    []string
		notWant []string
	}{
		{
			name: "from has table",
			from: map[string]string{crdTablePath: crdTable(crdFix("kept", "cncf", 1), crdFix("gone", "cncf", 3), crdFix("early", "community", 1))},
			to:   map[string]string{crdTablePath: toTable},
			want: []string{
				"### Projects with custom-resource version checks (3)\n\n- added: `alpha` (community): 1 CRD group\n- added: `zeta` (cncf): 2 CRD groups\n- removed: `early` (community): 1 CRD group\n- removed: `gone` (cncf): 3 CRD groups\n",
			},
			notWant: []string{"has no table file", "`kept`", crdTablePath + "` does not exist"},
		},
		{
			name: "from lacks table",
			from: map[string]string{"unrelated": "x"},
			to:   map[string]string{crdTablePath: toTable},
			want: []string{
				"### Projects with custom-resource version checks (3)\n\nThe from-release has no table file; all 3 projects are listed.\n\n- `alpha` (community): 1 CRD group\n- `kept` (cncf): 1 CRD group\n- `zeta` (cncf): 2 CRD groups\n",
			},
			notWant: []string{crdTablePath + "` does not exist"},
		},
		{
			name: "no change",
			from: map[string]string{crdTablePath: toTable},
			to:   map[string]string{crdTablePath: toTable},
			want: []string{"(3)\n\nNo project was added or removed."},
		},
		{
			name:    "to lacks table",
			from:    map[string]string{crdTablePath: toTable},
			to:      map[string]string{"unrelated": "x"},
			notWant: []string{"version checks (0)"},
			want:    []string{"version checks\n\n`" + crdTablePath + "` is not present in `main`; no project is listed."},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := render(t, tc.from, tc.to)
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q\n%s", w, out)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(out, w) {
					t.Errorf("output has %q\n%s", w, out)
				}
			}
		})
	}
}

func TestReadSnapshotRejectsBadCRDTable(t *testing.T) {
	tests := []struct{ name, content string }{
		{"invalid json", `{"projects":[`},
		{"empty file", ``},
		{"duplicate slug", crdTable(crdFix("a", "cncf", 1), crdFix("a", "cncf", 1))},
		{"empty slug", crdTable(crdFix("", "cncf", 1))},
		{"slug breaks markdown", crdTable(crdFix("a`\n- x", "cncf", 1))},
		{"bad catalog", crdTable(crdFix("a", "CNCF*", 1))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadSnapshot(DirTree{writeTree(t, map[string]string{crdTablePath: tc.content})})
			if err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestRenderOmitMergedPRs(t *testing.T) {
	a, _ := ReadSnapshot(DirTree{writeTree(t, fromFiles())})
	b, _ := ReadSnapshot(DirTree{writeTree(t, toFiles())})
	opts := Options{FromLabel: "v1", ToLabel: "v2", FromCommit: "aaa", ToCommit: "bbb", PRs: []PR{{Number: 12, Title: "milestone planning"}}}
	full := mustRender(t, a, b, opts)
	if !strings.Contains(full, "#12 milestone planning") {
		t.Fatal("default list missing")
	}
	opts.OmitMergedPRs = true
	omitted := mustRender(t, a, b, opts)
	if strings.Contains(omitted, "Merged pull requests") || strings.Contains(omitted, "milestone planning") {
		t.Fatal("PR list not omitted")
	}
	section := "### Merged pull requests (1)\n\n- #12 milestone planning\n\n"
	if strings.Replace(full, section, "", 1) != omitted {
		t.Fatal("omission changed other generated content")
	}
	if mustRender(t, a, b, opts) != omitted {
		t.Fatal("output is not deterministic")
	}
}
