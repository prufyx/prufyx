// scratch timing only; never committed

package knowledgegate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

func zzLoad() string {
	b, _ := os.ReadFile("/proc/loadavg")
	return strings.TrimSpace(string(b))
}

func zzPick(n int) (slugs, repos []string) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "cli/internal/cncfcheck/data/landscape-projects.json"))
	if err != nil {
		panic(err)
	}
	var landscape struct {
		Projects []struct {
			Slug          string `json:"slug"`
			RepositoryURL string `json:"repositoryURL"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &landscape); err != nil {
		panic(err)
	}
	urlRE := regexp.MustCompile(`^https://github\.com/([a-z0-9-]+/[a-z0-9-]+)$`)
	seen := map[string]bool{}
	for _, p := range landscape.Projects {
		m := urlRE.FindStringSubmatch(p.RepositoryURL)
		if m == nil || !onboardingSlugRE.MatchString(p.Slug) || seen[m[1]] {
			continue
		}
		if _, held := customresources.ProjectFor(p.Slug); held {
			continue
		}
		if _, held := crdversions.TargetFor(p.Slug); held {
			continue
		}
		seen[m[1]] = true
		slugs = append(slugs, p.Slug)
		repos = append(repos, "github.com/"+m[1])
		if len(slugs) == n {
			return
		}
	}
	panic("not enough landscape projects")
}

func TestZZTimingAdmission15(t *testing.T) {
	const n = 15
	slugs, repos := zzPick(n)
	base, head := trees(t)
	onboardingRepoFiles(t, base)
	onboardingRepoFiles(t, head)
	key := newApprovalKey(t)
	key.pinBoth(t, base, head, obOwner)
	up := t.TempDir()
	f := &onboardingFixture{base: base, head: head, key: key, upstream: up, src: &obSource{FixtureReader: extract.FixtureReader{Root: up}, perList: 1}, signedAt: gateNow.Add(-time.Hour)}
	var projects []OnboardingProject
	for i := 0; i < n; i++ {
		slug, repo := slugs[i], repos[i]
		owner := strings.TrimPrefix(repo, "github.com/")
		comp := "pkg:github/" + owner
		group := fmt.Sprintf("g%d.synthetic.example.io", i)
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
`, slug, repo, comp, strings.ReplaceAll(slug, "-", "_"))
		writeFile(t, filepath.Join(up, filepath.FromSlash(repo), "tags.json"), []byte(`{"v1.0.0": "`+obFrom+`", "v1.1.0": "`+obTo+`"}`))
		for _, c := range []struct{ commit, doc string }{{obFrom, obCRDDoc(group, "v1alpha1", "v1")}, {obTo, obCRDDoc(group, "v1")}} {
			writeFile(t, filepath.Join(up, filepath.FromSlash(repo), "commits", c.commit, filepath.FromSlash(obCRD)), []byte(c.doc))
		}
		ol := DefaultLayout().Onboarding
		writeFile(t, filepath.Join(head.Root, filepath.FromSlash(targetPath(ol, slug))), []byte(target))
		f.editTable(t, func(ps []customresources.Project) []customresources.Project {
			return append(ps, customresources.Project{Slug: slug, Catalog: customresources.CatalogCNCF, FactProject: strings.ReplaceAll(slug, "-", "_"),
				Component: comp, Groups: []customresources.Group{{Name: group, Source: "https://github.com/" + owner + "/blob/" + obTo + "/" + obCRD}}})
		})
		projects = append(projects, f.project(slug, OnboardingKindNew, group))
	}
	f.draft = onboardingDraft{BatchID: "ob-20261003-1", CandidateID: "pr-1", Projects: projects}

	bot := f.pinBot(t, "2027-01-01T00:00:00Z")
	repo := t.TempDir()
	gitIn(t, repo, "init", "--bare", "-q")
	bc := admissionCommit(t, repo, f.base, "")
	hc := admissionCommit(t, repo, f.head, bc)
	gitIn(t, repo, "update-ref", admissionBaseRef, bc)
	gitIn(t, repo, "update-ref", admissionHeadRef, hc)
	paused := false
	zero := 0
	keyRaw, err := f.base.Read(DefaultLayout().ApprovalKeysPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseApprovalKeys(keyRaw)
	if err != nil {
		t.Fatal(err)
	}
	g := &OnboardingGitContext{GitDir: repo, BaseCommit: bc, HeadCommit: hc, DailyCommits: []DailyCommit{}, Paused: &paused, ObservedAt: gateNow}
	opts := Options{Layout: DefaultLayout(), Base: f.base, Head: f.head, Source: f.src, Now: gateNow, OnboardingGit: g, ApprovalKeysDigest: pinnedDigest(keyRaw), BotLogin: DefaultBotLogin, MaxLoosening: 200, MaxWithdrawPercent: 5, MaxWithdrawProject: 20, MaxDailyLoosening: 50, DailyLoosening: &zero, AdmissionRESTBudget: 900, Author: botLogin, Sender: botLogin}
	rec, st0, err := prepareOnboarding(opts.Layout, f.base, f.head, f.draft, obNonce, opts.Layout.Onboarding.Dir+"/"+f.draft.BatchID+".json")
	if err != nil {
		t.Fatal(err)
	}
	_ = st0
	rec.Identity, rec.Decision = botLogin, ApprovalDecisionApprove
	rec.DecidedAt, rec.NotAfter = rfc(gateNow), rfc(gateNow.Add(MaxOnboardingValidity))
	patch, err := admissionGit(context.Background(), g, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", bc, hc, "--")
	if err != nil {
		t.Fatal(err)
	}
	export := OnboardingExportBinding{PlanDigest: CandidateDigest([]byte("plan fixture")), ManifestDigest: CandidateDigest([]byte("manifest fixture")), DraftDigest: CandidateDigest([]byte("draft fixture")), FactsDigest: CandidateDigest([]byte("facts fixture")), BundleDigest: CandidateDigest([]byte("bundle fixture")), ExportLineHash: onboardingLineHash(patch), PublicLineHash: onboardingLineHash(patch)}

	ctx := context.Background()
	pf, _ := os.Create(filepath.Join(os.TempDir(), "zz.prof"))
	pprof.StartCPUProfile(pf)
	for run := 1; run <= 3; run++ {
		l0 := zzLoad()
		t0 := time.Now()
		if _, err := prepareBotAdmission(ctx, opts, keys, rec, export, ApprovalKeyID(bot.public)); err != nil {
			t.Fatal(err)
		}
		whole := time.Since(t0)
		l1 := zzLoad()

		// the dry-run loop alone, same inputs as prepareBotAdmission
		_, st, err := prepareOnboarding(opts.Layout, f.base, f.head, onboardingDraft{BatchID: rec.BatchID, CandidateID: rec.CandidateID, Projects: rec.Projects}, rec.Nonce, opts.Layout.Onboarding.Dir+"/"+rec.BatchID+".json")
		if err != nil {
			t.Fatal(err)
		}
		rows := projectsBySlug(st.head.projects)
		index := customresources.NewIndex(st.head.projects)
		t1 := time.Now()
		var worst time.Duration
		for _, p := range rec.Projects {
			ts := time.Now()
			name := crdversions.TargetFileName(p.Slug)
			target, err := crdversions.LoadTarget(name, st.head.targets[name])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := onboardingDryRun(ctx, opts.Source, opts.Concurrency, target, index, rows[p.Slug], p, opts.Now); err != nil {
				t.Fatal(err)
			}
			if d := time.Since(ts); d > worst {
				worst = d
			}
		}
		loop := time.Since(t1)

		te := time.Now()
		_, _, cl, err := exportAdmissionTrees(ctx, g)
		if err != nil {
			t.Fatal(err)
		}
		cl()
		exp := time.Since(te)
		t.Logf("RUN %d: whole=%v dryrun-loop=%v (per project avg %v, worst %v) export-trees(git)=%v load before=%q after=%q", run, whole, loop, loop/n, worst, exp, l0, l1)
	}
	pprof.StopCPUProfile()
	pf.Close()
}
