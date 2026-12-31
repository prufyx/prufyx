// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/targetguard"
)

// Hostile bot-tier batches. Every case is a signed v2 batch that goes through
// the whole gate. The binding is built here, not by the signing command: the
// signer's own checks are not a control against a signer that does not run
// them. TestHostileHonestBatchAdmitted holds the builder to the signer's bytes.

// The reasons the gate is expected to give. A change that words a refusal
// differently changes the constant, not the assertion.
const (
	wantWholeGroups = "only whole groups are admitted"
	wantNameMatch   = "does not name the owner of its repository"
	wantBatchCap    = "at most 5 bot-tier projects"
	wantDailyCap    = "at most 1 bot-tier batches in 24 hours"
	wantRemoved     = "was removed before (guard.json)"
)

type hostileProject struct {
	slug, owner, repo, component string
}

// hostilePicks returns n CNCF landscape projects, by slug, that neither the
// table nor the targets hold, each of another GitHub owner.
func hostilePicks(t *testing.T, n int) []hostileProject {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "cli/internal/cncfcheck/data/landscape-projects.json"))
	if err != nil {
		t.Fatal(err)
	}
	var landscape struct {
		Projects []struct {
			Slug          string `json:"slug"`
			RepositoryURL string `json:"repositoryURL"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &landscape); err != nil {
		t.Fatal(err)
	}
	urlRE := regexp.MustCompile(`^https://github\.com/([a-z0-9-]+)/([a-z0-9-]+)$`)
	owners := map[string]bool{"kubernetes": true, "kubernetes-sigs": true, "k8s": true, "x-k8s": true}
	var out []hostileProject
	for _, p := range landscape.Projects {
		m := urlRE.FindStringSubmatch(p.RepositoryURL)
		if m == nil || owners[m[1]] || !onboardingSlugRE.MatchString(p.Slug) {
			continue
		}
		if _, held := customresources.ProjectFor(p.Slug); held {
			continue
		}
		if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(targetPath(DefaultLayout().Onboarding, p.Slug)))); err == nil {
			continue
		}
		owners[m[1]] = true
		out = append(out, hostileProject{slug: p.Slug, owner: m[1], repo: "github.com/" + m[1] + "/" + m[2], component: "pkg:github/" + m[1] + "/" + m[2]})
		if len(out) == n {
			return out
		}
	}
	t.Fatalf("only %d landscape projects are left to onboard in the fixture", len(out))
	return nil
}

// ownGroup is a group whose label before the last is the project's owner.
func ownGroup(p hostileProject) string { return p.slug + "." + p.owner + ".io" }

func (p hostileProject) source() string {
	return "https://" + p.repo + "/blob/" + obTo + "/" + obCRD
}

// hostileUpstream publishes the project's two releases, defining group.
func (f *onboardingFixture) hostileUpstream(t *testing.T, p hostileProject, group string) {
	t.Helper()
	root := filepath.Join(f.upstream, filepath.FromSlash(p.repo))
	writeFile(t, filepath.Join(root, "tags.json"), []byte(`{"v1.0.0": "`+obFrom+`", "v1.1.0": "`+obTo+`"}`))
	writeFile(t, filepath.Join(root, "commits", obFrom, filepath.FromSlash(obCRD)), []byte(obCRDDoc(group, "v1alpha1", "v1")))
	writeFile(t, filepath.Join(root, "commits", obTo, filepath.FromSlash(obCRD)), []byte(obCRDDoc(group, "v1")))
}

// hostileAdd adds the project's upstream, target and table row to the head.
func (f *onboardingFixture) hostileAdd(t *testing.T, p hostileProject, group string) {
	t.Helper()
	f.hostileUpstream(t, p, group)
	fact := strings.ReplaceAll(p.slug, "-", "_")
	target := fmt.Sprintf(`{
  "schema": "prufyx.io/crd-version-target/v1",
  "target": {
    "project": %q,
    "name": "Synthetic",
    "repo": %q,
    "component": %q,
    "factProject": %q,
    "tagPrefixes": ["v"],
    "minFrom": "1.0",
    "paths": [
      {"path": "deploy/crds", "directory": true, "match": "^[^.][^/]*\\.ya?ml$", "guard": "(?i)crd"}
    ],
    "exclude": []
  }
}
`, p.slug, p.repo, p.component, fact)
	writeFile(t, filepath.Join(f.head.Root, filepath.FromSlash(targetPath(DefaultLayout().Onboarding, p.slug))), []byte(target))
	f.editTable(t, func(rows []customresources.Project) []customresources.Project {
		return append(rows, customresources.Project{Slug: p.slug, Catalog: customresources.CatalogCNCF, FactProject: fact,
			Component: p.component, Groups: []customresources.Group{{Name: group, Source: p.source()}}})
	})
}

// newHostileBatch is the onboarding fixture with n new projects, each listing
// the whole group that group gives it.
func newHostileBatch(t *testing.T, n int, group func(hostileProject) string) (*onboardingFixture, []hostileProject) {
	t.Helper()
	base, head := trees(t)
	onboardingRepoFiles(t, base)
	onboardingRepoFiles(t, head)
	key := newApprovalKey(t)
	key.pinBoth(t, base, head, obOwner)
	up := t.TempDir()
	f := &onboardingFixture{base: base, head: head, key: key, upstream: up, src: &obSource{FixtureReader: extract.FixtureReader{Root: up}, perList: 1}, signedAt: gateNow.Add(-time.Hour)}
	f.draft = onboardingDraft{BatchID: "ob-20261003-1", CandidateID: "pr-1"}
	picks := hostilePicks(t, n)
	for _, p := range picks {
		f.hostileAdd(t, p, group(p))
		f.draft.Projects = append(f.draft.Projects, f.project(p.slug, OnboardingKindNew, group(p)))
	}
	sort.Slice(f.draft.Projects, func(i, j int) bool { return f.draft.Projects[i].Slug < f.draft.Projects[j].Slug })
	return f, picks
}

// mainBatch is a batch file main already holds, added by a commit made at at.
type mainBatch struct {
	name string
	raw  []byte
	at   time.Time
}

func commitAt(t *testing.T, repo string, tr Tree, parent string, at time.Time) string {
	t.Helper()
	gitIn(t, repo, "--work-tree="+tr.Root, "read-tree", "--empty")
	gitIn(t, repo, "--work-tree="+tr.Root, "add", "--all")
	tree := gitIn(t, repo, "write-tree")
	cmd := exec.Command("git", "--git-dir="+repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit-tree", tree, "-m", "test snapshot", "-p", parent)
	date := at.UTC().Format(time.RFC3339)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("commit fixture: %v %s", err, raw)
	}
	return strings.TrimSpace(string(raw))
}

// hostileAdmission binds the fixture's batch as a v2 bot batch, without the
// signer's checks. history is committed to main first, oldest first; the
// commits of the last 24 h are the day's observations, as the workflow reads
// them.
func hostileAdmission(t *testing.T, f *onboardingFixture, history ...mainBatch) admissionFixture {
	t.Helper()
	bot := f.pinBot(t, "2027-01-01T00:00:00Z")
	repo := t.TempDir()
	gitIn(t, repo, "init", "--bare", "-q")
	base := admissionCommit(t, repo, f.base, "")
	daily := []DailyCommit{}
	for _, h := range history {
		f.writeBatch(t, f.base, h.name, h.raw)
		f.writeBatch(t, f.head, h.name, h.raw)
		parent := base
		base = commitAt(t, repo, f.base, parent, h.at)
		if h.at.After(gateNow.Add(-24 * time.Hour)) {
			author := obOwner
			daily = append(daily, DailyCommit{SHA: base, Parent: &parent, Author: &author})
		}
	}
	sort.Slice(daily, func(i, j int) bool { return daily[i].SHA < daily[j].SHA })
	head := admissionCommit(t, repo, f.head, base)
	gitIn(t, repo, "update-ref", admissionBaseRef, base)
	gitIn(t, repo, "update-ref", admissionHeadRef, head)

	keyRaw, err := f.base.Read(DefaultLayout().ApprovalKeysPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseApprovalKeys(keyRaw)
	if err != nil {
		t.Fatal(err)
	}
	paused, zero := false, 0
	g := &OnboardingGitContext{GitDir: repo, BaseCommit: base, HeadCommit: head, DailyCommits: daily, Paused: &paused, ObservedAt: gateNow}
	opts := Options{Layout: DefaultLayout(), Base: f.base, Head: f.head, Source: f.src, Now: gateNow, OnboardingGit: g, ApprovalKeysDigest: pinnedDigest(keyRaw), BotLogin: DefaultBotLogin, MaxLoosening: 200, MaxWithdrawPercent: 5, MaxWithdrawProject: 20, MaxDailyLoosening: 50, DailyLoosening: &zero, AdmissionRESTBudget: 900, Author: botLogin, Sender: botLogin, BotBaseIsTip: true}

	ctx := context.Background()
	cls, err := Classify(opts.Layout, f.base, f.head)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := ChangedPaths(f.base, f.head)
	if err != nil {
		t.Fatal(err)
	}
	st, err := newOnboardingState(opts.Layout, f.base, f.head, cls, paths)
	if err != nil {
		t.Fatal(err)
	}
	rec := OnboardingRecord{Base: st.base.state, Head: st.head.state, BatchID: f.draft.BatchID, CandidateID: f.draft.CandidateID, ChangeSetDigest: st.changeSetDigest, Nonce: obNonce, Projects: f.draft.Projects,
		Identity: botLogin, Decision: ApprovalDecisionApprove, DecidedAt: rfc(gateNow), NotAfter: rfc(gateNow.Add(MaxOnboardingValidity))}
	baseTree, err := admissionObject(ctx, g, base+"^{tree}")
	if err != nil {
		t.Fatal(err)
	}
	headTree, err := admissionObject(ctx, g, head+"^{tree}")
	if err != nil {
		t.Fatal(err)
	}
	kid := ApprovalKeyID(bot.public)
	profile, err := publishedProfile(keys, opts.ApprovalKeysDigest, botLogin, kid, base, baseTree, gateNow)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := admissionChanges(ctx, g, head)
	if err != nil {
		t.Fatal(err)
	}
	_, files, err := onboardingFiles(opts)
	if err != nil {
		t.Fatal(err)
	}
	historyDigest, err := domainDigest(OnboardingSchemaV2+"/history\x00", files)
	if err != nil {
		t.Fatal(err)
	}
	patch, err := admissionGit(ctx, g, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", base, head, "--")
	if err != nil {
		t.Fatal(err)
	}
	export := OnboardingExportBinding{PlanDigest: CandidateDigest([]byte("plan fixture")), ManifestDigest: CandidateDigest([]byte("manifest fixture")), DraftDigest: CandidateDigest([]byte("draft fixture")), FactsDigest: CandidateDigest([]byte("facts fixture")), BundleDigest: CandidateDigest([]byte("bundle fixture")), ExportLineHash: onboardingLineHash(patch), PublicLineHash: onboardingLineHash(patch)}
	b := &OnboardingAdmissionBinding{Profile: profile, Export: export, UnsignedCommit: head, UnsignedTree: headTree, Changes: changes, ObservedAt: rec.DecidedAt, DailyCommits: daily, DailyCount: zero, HistoryDigest: historyDigest}
	if rec.Sample, err = admissionSample(rec, *b); err != nil {
		t.Fatal(err)
	}
	e := OnboardingEnvelope{Schema: OnboardingSchemaV2, Record: rec, KeyID: kid, binding: b}
	e.Record.SummaryDigest = CandidateDigest([]byte(st.envelopeSummary(e)))
	return admissionFixture{f: f, bot: bot, keys: keys, opts: opts, env: e}
}

// requireBotRefused signs, commits and gates the batch, and requires the
// onboarding check to fail for one of the named reasons.
func requireBotRefused(t *testing.T, a admissionFixture, want ...string) Check {
	t.Helper()
	a.commitApproval(t)
	r := runGate(t, a.opts)
	c, ok := check(r, CheckOnboarding)
	if !ok || c.OK || r.Passed() {
		t.Fatalf("the gate did not refuse the batch: check %+v, passed %v", c, r.Passed())
	}
	for _, w := range want {
		if strings.Contains(c.Detail, w) {
			return c
		}
	}
	t.Fatalf("refused for another reason than %q: %s", want, c.Detail)
	return c
}

func requireBotAdmitted(t *testing.T, a admissionFixture, projects int) {
	t.Helper()
	a.commitApproval(t)
	r := runGate(t, a.opts)
	requirePass(t, r)
	c, ok := check(r, CheckOnboarding)
	if !ok || !c.OK || !strings.Contains(c.Detail, fmt.Sprintf("admits %d projects (bot tier", projects)) {
		t.Fatalf("onboarding check %+v", c)
	}
}

// The control of every refusal below: five projects with whole new groups,
// each named after its GitHub owner, are admitted.
func TestHostileHonestBatchAdmitted(t *testing.T) {
	t.Parallel()
	f, _ := newHostileBatch(t, 5, ownGroup)
	a := hostileAdmission(t, f)
	signer, err := prepareBotAdmission(context.Background(), a.opts, a.keys, a.env.Record, a.env.binding.Export, a.env.KeyID)
	if err != nil {
		t.Fatalf("the signer refuses the honest batch: %v", err)
	}
	want, err := marshalOnboardingEnvelope(signer)
	if err != nil {
		t.Fatal(err)
	}
	have, err := marshalOnboardingEnvelope(a.env)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(have) {
		t.Fatalf("the test builder differs from the signer:\n%s\n%s", have, want)
	}
	requireBotAdmitted(t, a, 5)
}

// (A) Kind capture: the new row lists a kind of a group an existing project
// lists whole, and narrows that project's row. The group carries the new
// project's owner name, so only the whole-new-groups rule can refuse it. The
// owner tier may still share a group this way.
func TestHostileKindCapture(t *testing.T) {
	t.Parallel()
	build := func(t *testing.T) *onboardingFixture {
		t.Helper()
		f, picks := newHostileBatch(t, 1, ownGroup)
		p := picks[0]
		shared := "shared." + p.owner + ".io"
		victim := func(kinds []string) func([]customresources.Project) []customresources.Project {
			return func(rows []customresources.Project) []customresources.Project {
				for i := range rows {
					if rows[i].Slug != "antrea" {
						continue
					}
					groups := append([]customresources.Group(nil), rows[i].Groups...)
					groups = append(groups, customresources.Group{Name: shared, Source: groups[0].Source, Kinds: kinds})
					sort.Slice(groups, func(a, b int) bool { return groups[a].Name < groups[b].Name })
					rows[i].Groups = groups
				}
				return rows
			}
		}
		f.editBaseTable(t, victim(nil))
		f.hostileUpstream(t, p, shared)
		f.editTable(t, func(rows []customresources.Project) []customresources.Project {
			rows = victim([]string{"Alpha"})(rows)
			for i := range rows {
				if rows[i].Slug == p.slug {
					rows[i].Groups = []customresources.Group{{Name: shared, Source: p.source(), Kinds: []string{"Widget"}}}
				}
			}
			return rows
		})
		f.draft.Projects[0].Groups = []string{shared}
		f.refresh()
		return f
	}
	t.Run("owner tier admits it", func(t *testing.T) {
		f := build(t)
		f.sign(t, f.record(t))
		requirePass(t, f.gate(t))
	})
	t.Run("bot tier refuses it", func(t *testing.T) {
		requireBotRefused(t, hostileAdmission(t, build(t)), wantWholeGroups)
	})
}

// (A2) A batch that also changes a row main already holds.
func TestHostileExistingRowChange(t *testing.T) {
	t.Parallel()
	f, _ := newHostileBatch(t, 1, ownGroup)
	f.editTable(t, func(rows []customresources.Project) []customresources.Project {
		for i := range rows {
			if rows[i].Slug == "antrea" {
				groups := append([]customresources.Group(nil), rows[i].Groups...)
				extra := customresources.Group{Name: "zz-extra.antrea.io", Source: groups[0].Source}
				groups = append(groups, extra)
				sort.Slice(groups, func(a, b int) bool { return groups[a].Name < groups[b].Name })
				rows[i].Groups = groups
			}
		}
		return rows
	})
	f.refresh()
	requireBotRefused(t, hostileAdmission(t, f), "changes or removes the row of antrea")
}

// (A3) A new project that brings its own ownership record for a group of a
// reserved Kubernetes namespace, one batch for each namespace.
func TestHostileReservedNamespace(t *testing.T) {
	t.Parallel()
	for _, namespace := range []string{"k8s.io", "x-k8s.io", "kubernetes.io"} {
		t.Run(namespace, func(t *testing.T) {
			t.Parallel()
			f, picks := newHostileBatch(t, 1, ownGroup)
			p := picks[0]
			group := p.slug + "." + p.owner + "." + namespace
			f.hostileUpstream(t, p, group)
			ol := DefaultLayout().Onboarding
			raw, err := f.head.Read(ol.TablePath, MaxFileBytes)
			if err != nil {
				t.Fatal(err)
			}
			rows, records, err := customresources.LoadTable(raw)
			if err != nil {
				t.Fatal(err)
			}
			for i := range rows {
				if rows[i].Slug == p.slug {
					rows[i].Groups = []customresources.Group{{Name: group, Source: p.source()}}
				}
			}
			records = append(records, customresources.ReservedGroup{Name: group, Owner: p.slug, Repository: "https://" + p.repo, Reason: "synthetic group defined by this repository alone"})
			out, err := customresources.CanonicalTable(rows, sortReserved(records))
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, obHeadPath(f, ol.TablePath), out)
			f.follow(t)
			f.draft.Projects[0].Groups = []string{group}
			f.refresh()
			requireBotRefused(t, hostileAdmission(t, f), "the reserved group list changes", "lies in a reserved namespace")
		})
	}
}

// (B) Group squat: the row claims a whole, unlisted group whose label before
// the last is not the GitHub owner of the project's repository, citing a copy
// of a definition in that repository.
func TestHostileGroupSquat(t *testing.T) {
	t.Parallel()
	other := hostilePicks(t, 2)[1].owner
	for name, group := range map[string]func(hostileProject) string{
		"another owner's name":         func(hostileProject) string { return "widgets." + other + ".io" },
		"own name one label too early": func(p hostileProject) string { return p.owner + ".widgets.io" },
		"own name with a suffix":       func(p hostileProject) string { return "widgets." + p.owner + "-crds.io" },
	} {
		t.Run(name, func(t *testing.T) {
			f, picks := newHostileBatch(t, 1, group)
			c := requireBotRefused(t, hostileAdmission(t, f), wantNameMatch)
			if !strings.Contains(c.Detail, group(picks[0])) {
				t.Fatalf("the refusal does not name the group: %s", c.Detail)
			}
		})
	}
}

// (C) Six projects in one batch, each honest.
func TestHostileSixProjects(t *testing.T) {
	t.Parallel()
	f, _ := newHostileBatch(t, 6, ownGroup)
	requireBotRefused(t, hostileAdmission(t, f), wantBatchCap)
}

// (D) A second batch inside 24 h of main's commit time, whatever its signer
// wrote as its own times.
func TestHostileSecondBatchInADay(t *testing.T) {
	t.Parallel()
	build := func(t *testing.T, decided, committed time.Time) admissionFixture {
		t.Helper()
		f, _ := newHostileBatch(t, 1, ownGroup)
		signer := newApprovalKey(t)
		name, raw := botBaseBatch(t, f, signer, "ob-20260901-1", 1, decided)
		return hostileAdmission(t, f, mainBatch{name: name, raw: raw, at: committed})
	}
	t.Run("committed 2 h ago, signer times 71 h ago", func(t *testing.T) {
		requireBotRefused(t, build(t, gateNow.Add(-71*time.Hour), gateNow.Add(-2*time.Hour)), wantDailyCap)
	})
	t.Run("committed 30 h ago is admitted", func(t *testing.T) {
		requireBotAdmitted(t, build(t, gateNow.Add(-31*time.Hour), gateNow.Add(-30*time.Hour)), 1)
	})
	t.Run("an unreadable batch on main", func(t *testing.T) {
		f, _ := newHostileBatch(t, 1, ownGroup)
		a := hostileAdmission(t, f, mainBatch{name: "ob-20260901-1.json", raw: []byte("{"), at: gateNow.Add(-2 * time.Hour)})
		requireBotRefused(t, a, "unreadable historical batch ob-20260901-1.json", "the batch ob-20260901-1.json of the last 24 hours cannot be read")
	})
}

// (E) A new target that attests, one with a scan exclusion and one with a
// remote source. Each is the batch's only fault.
func TestHostileNewTargetSettings(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		edit func(p hostileProject, target map[string]any)
		want string
	}{
		"attest true": {func(_ hostileProject, target map[string]any) { target["attest"] = true }, "a new target may not attest"},
		"exclusion": {func(p hostileProject, target map[string]any) {
			target["exclude"] = []any{map[string]any{"path": "test/crds/", "repo": p.repo, "reason": "end-to-end test manifests", "evidence": "the directory holds only the manifests of the end-to-end tests"}}
		}, "a new target may not exclude files"},
		"remote source": {func(p hostileProject, target map[string]any) {
			target["remote"] = map[string]any{"fromLine": "1.1", "kustomization": "config/crd/kustomization.yaml", "repo": "github.com/" + p.owner + "/synthetic-crds", "directory": "config/crd",
				"pins": []any{map[string]any{"tag": "v1.0.0", "commit": obFrom}}}
		}, "a remote source or install channels"},
	} {
		t.Run(name, func(t *testing.T) {
			f, picks := newHostileBatch(t, 1, ownGroup)
			path := filepath.Join(f.head.Root, filepath.FromSlash(targetPath(DefaultLayout().Onboarding, picks[0].slug)))
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			tc.edit(picks[0], doc["target"].(map[string]any))
			out, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, path, append(out, '\n'))
			f.follow(t)
			f.refresh()
			c := requireBotRefused(t, hostileAdmission(t, f), tc.want)
			if !strings.HasPrefix(c.Detail, "1 problems") {
				t.Fatalf("more than the one fault: %s", c.Detail)
			}
		})
	}
}

// (G) A project main's guard.json records as removed, offered again: once with
// the entry left in place, once with the batch taking the entry out itself,
// which is also a gate change. The control records another project's removal.
func TestHostileRemovedProjectAgain(t *testing.T) {
	t.Parallel()
	removal := func(slug string) targetguard.Removal {
		return targetguard.Removal{Kind: targetguard.KindProject, Project: slug, Reason: "Removed by hand after a wrong row."}
	}
	build := func(t *testing.T, removed func(hostileProject) string, keep bool) admissionFixture {
		t.Helper()
		f, picks := newHostileBatch(t, 1, ownGroup)
		entry := removal(removed(picks[0]))
		writeGuard(t, f.base, entry)
		if keep {
			writeGuard(t, f.head, entry)
		} else {
			writeGuard(t, f.head)
		}
		return hostileAdmission(t, f)
	}
	itself := func(p hostileProject) string { return p.slug }
	t.Run("another project's removal is admitted", func(t *testing.T) {
		requireBotAdmitted(t, build(t, func(hostileProject) string { return "another-project" }, true), 1)
	})
	t.Run("the entry stays", func(t *testing.T) {
		requireBotRefused(t, build(t, itself, true), wantRemoved)
	})
	t.Run("the batch takes the entry out", func(t *testing.T) {
		a := build(t, itself, false)
		requireBotRefused(t, a, wantRemoved)
		c, ok := check(runGate(t, a.opts), checkGatePaths)
		if !ok || c.OK || !strings.Contains(c.Detail, DefaultLayout().Onboarding.GuardPath) {
			t.Fatalf("the gate-paths check does not hold the guard entry: %+v", c)
		}
	})
}

// The settings the v2 admission depends on are the gate's own: repository
// settings that differ from them do not refuse an honest batch.
func TestHostileRepositorySettingsDoNotRefuseHonestBatch(t *testing.T) {
	t.Parallel()
	f, _ := newHostileBatch(t, 1, ownGroup)
	a := hostileAdmission(t, f)
	a.opts.MaxDailyLoosening, a.opts.BotLogin = 500, "prufyx-bot"
	requireBotAdmitted(t, a, 1)
}
