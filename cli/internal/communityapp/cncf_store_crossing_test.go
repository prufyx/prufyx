// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgeauto"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// A store target never carries a removal-crossing rule of the embedded pack,
// and the project whose newest review sits on such a rule must still be able
// to have its store chosen. These tests run the real comparison (nothing is
// forced) over a real signed store built from the embedded pack.

type crossingRuleDoc struct {
	project, id, component, from, to, fact, member string
	validUntil                                     time.Time
}

// storeCrossingRule is a crossing rule of the project whose newest review is
// on a crossing rule, newer than every rule a store can carry.
func storeCrossingRule(t *testing.T) crossingRuleDoc {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "cncfcheck", "data", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		Entries []struct {
			Project string `json:"project"`
			Rule    struct {
				ID       string          `json:"id"`
				Crossing json.RawMessage `json:"crossing"`
				Subject  struct{ Component, From, To string }
				Set      struct {
					FactID  string   `json:"factId"`
					Members []string `json:"members"`
				} `json:"setCondition"`
				Evidence struct {
					ReviewedAt string `json:"reviewedAt"`
					ValidUntil string `json:"validUntil"`
				} `json:"evidence"`
			} `json:"rule"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	newestOther, newestCrossing := map[string]string{}, map[string]string{}
	for _, entry := range pack.Entries {
		target := newestOther
		if len(entry.Rule.Crossing) > 0 {
			target = newestCrossing
		}
		if entry.Rule.Evidence.ReviewedAt > target[entry.Project] {
			target[entry.Project] = entry.Rule.Evidence.ReviewedAt
		}
	}
	var projects []string
	for project, at := range newestCrossing {
		if at > newestOther[project] && newestOther[project] != "" {
			projects = append(projects, project)
		}
	}
	sort.Strings(projects)
	if len(projects) == 0 {
		t.Skip("no project has its newest review on a crossing rule")
	}
	for _, entry := range pack.Entries {
		if entry.Project != projects[0] || len(entry.Rule.Crossing) == 0 || len(entry.Rule.Set.Members) == 0 {
			continue
		}
		until, err := time.Parse(time.RFC3339, entry.Rule.Evidence.ValidUntil)
		if err != nil {
			t.Fatal(err)
		}
		if !time.Now().Before(until) {
			t.Skip("the crossing rule's review window has ended; the real clock decides a store check")
		}
		return crossingRuleDoc{project: entry.Project, id: entry.Rule.ID, component: entry.Rule.Subject.Component, from: entry.Rule.Subject.From, to: entry.Rule.Subject.To, fact: entry.Rule.Set.FactID, member: entry.Rule.Set.Members[0], validUntil: until}
	}
	t.Fatal("the project has no crossing rule over a member set")
	return crossingRuleDoc{}
}

func (r crossingRuleDoc) input() []byte {
	return []byte(fmt.Sprintf(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED","current":{"components":[{"component":%q,"version":%q,"facts":[{"id":%q,"state":"declared","setValue":{"members":[%q],"complete":true}}]}]},"proposed":{"components":[{"component":%q,"version":%q,"facts":[]}]}}`,
		r.component, r.from, r.fact, r.member, r.component, r.to))
}

// shiftedEmbeddedPack is the embedded pack with every rule a store can carry
// reviewed d later.
func shiftedEmbeddedPack(t *testing.T, d time.Duration) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "cncfcheck", "data", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pack map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&pack); err != nil {
		t.Fatal(err)
	}
	for _, item := range pack["entries"].([]any) {
		rule := item.(map[string]any)["rule"].(map[string]any)
		if _, crossing := rule["crossing"]; crossing {
			continue
		}
		evidence := rule["evidence"].(map[string]any)
		for _, key := range []string{"reviewedAt", "validUntil"} {
			at, err := time.Parse(time.RFC3339, evidence[key].(string))
			if err != nil {
				t.Fatal(err)
			}
			evidence[key] = at.Add(d).UTC().Format(time.RFC3339)
		}
	}
	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// installShiftedStore installs a verified per-project database (revision 5)
// made from the embedded pack with the reviews of the storable rules moved by d.
func installShiftedStore(t *testing.T, d time.Duration) autoStoreFixture {
	t.Helper()
	repo, err := knowledgefixture.NewProjectsRepository(time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	root, err := knowledgeauto.EnsureRoot()
	if err != nil {
		t.Fatal(err)
	}
	index, projects, err := cncfcheck.BuildExternalTargetsFromPack(shiftedEmbeddedPack(t, d), "5")
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string][]byte{index.Path: index.Bytes}
	for _, project := range projects {
		targets[project.Path] = project.Bytes
	}
	pkgRaw, err := repo.Package(knowledgefixture.ProjectsPackage{Version: 1, Targets: targets})
	if err != nil {
		t.Fatal(err)
	}
	rootFile := writeCNCFFile(t, "root.json", repo.Root, 0o600)
	pkg := writeCNCFFile(t, "package.tar", pkgRaw, 0o600)
	if _, err := knowledge.ImportConstraintsProjects(knowledge.ImportRequest{PackagePath: pkg, StoreRoot: root, BootstrapRootPath: rootFile, BootstrapRootDigest: repo.RootDigest}); err != nil {
		t.Fatal(err)
	}
	pinProjects(t, repo.RootDigest)
	return autoStoreFixture{root: root, rootDigest: repo.RootDigest, repo: repo}
}

// With the store newer in the rules it can carry, `check cncf` chooses the
// store, never advises `prufyx db update`, and the embedded crossing rule
// still blocks.
func TestAutoStoreChosenForCrossingProjectKeepsTheBlock(t *testing.T) {
	rule := storeCrossingRule(t)
	useDefaultStoreHome(t)
	installShiftedStore(t, time.Minute)
	input := writeCNCFFile(t, "input.json", rule.input(), 0o600)
	code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", rule.project, "--input", input, "--format", "json")
	if decodeAutoJSON(t, stdout).Knowledge.Revision != "5" || strings.Contains(stderr, "db update") || !strings.Contains(stderr, "knowledge source: local-db") {
		t.Fatalf("%s: store not chosen: exit %d\n%s\n%s", rule.project, code, stderr, stdout)
	}
	if code != 10 || !strings.Contains(stdout, rule.id) {
		t.Fatalf("%s: the embedded crossing rule %s did not block with the store chosen: exit %d\n%s", rule.project, rule.id, code, stdout)
	}
}

// With the same content as embedded, the embedded knowledge is used and no
// advice to update is printed.
func TestAutoIdenticalStoreOfCrossingProjectGivesNoUpdateAdvice(t *testing.T) {
	rule := storeCrossingRule(t)
	useDefaultStoreHome(t)
	installDefaultStore(t)
	input := writeCNCFFile(t, "input.json", rule.input(), 0o600)
	code, _, stderr := runCNCFCLI(t, "check", "cncf", "--project", rule.project, "--input", input, "--format", "json")
	if strings.Contains(stderr, "db update") || strings.Contains(stderr, "is older") || !strings.Contains(stderr, "knowledge source: embedded, local database identical to embedded") {
		t.Fatalf("%s: exit %d\n%s", rule.project, code, stderr)
	}
}

// `check batch` over the same store blocks on the embedded crossing rule too.
func TestBatchStoreOfCrossingProjectKeepsTheBlock(t *testing.T) {
	rule := storeCrossingRule(t)
	useDefaultStoreHome(t)
	installShiftedStore(t, time.Minute)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "in.json"), rule.input(), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := `{"schema":"prufyx.io/batch-check-plan/v1alpha1","authority":"OPERATOR_DECLARED_LOCAL_CANONICAL_INPUTS","knowledge":{"mode":"external_cncf_embedded_community","cncf":"external_signed_local","communityProject":"embedded"},"items":[{"id":"one","kind":"cncf","project":"` + rule.project + `","from":"` + rule.from + `","to":"` + rule.to + `","inputPath":"in.json"}]}`
	planPath := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planPath, []byte(plan), 0o600); err != nil {
		t.Fatal(err)
	}
	store := os.Getenv("XDG_DATA_HOME") + "/prufyx/knowledge/cncf-projects"
	code, stdout, stderr := runCNCFCLI(t, "check", "batch", "--plan", planPath, "--root", dir, "--knowledge-db", store, "--format", "json")
	if code == 0 || strings.Contains(strings.ToLower(stderr), "integrity") || !strings.Contains(stdout, "BLOCKED") {
		t.Fatalf("%s: batch did not block on %s: exit %d\n%s\n%s", rule.project, rule.id, code, stderr, stdout)
	}
}
