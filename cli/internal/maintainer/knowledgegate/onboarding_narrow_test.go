// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/targetguard"
)

func narrowRow(slug string, groups ...customresources.Group) customresources.Project {
	return customresources.Project{Slug: slug, Catalog: customresources.CatalogCNCF, Groups: groups}
}

// The bot tier admits whole new groups named after the repository owner only.
func TestBotRowProblems(t *testing.T) {
	t.Parallel()
	group := func(name string, kinds ...string) customresources.Group {
		return customresources.Group{Name: name, Kinds: kinds}
	}
	old := narrowRow("loki", group("loki.grafana.com"))
	side := func(reserved []customresources.ReservedGroup, rows ...customresources.Project) onboardingSide {
		return onboardingSide{projects: rows, reserved: reserved, guard: &undoGuard{}, loaded: []crdversions.Target{
			{Project: "tempo", Repo: "github.com/grafana/tempo"},
			{Project: "loki", Repo: "github.com/grafana/loki"},
		}}
	}
	base := side(nil, old)
	// A community row's repository is only the batch's own claim: an owner
	// match proves nothing.
	community := narrowRow("tempo", group("tempo.grafana.com"))
	community.Catalog = customresources.CatalogCommunity
	uncatalogued := narrowRow("tempo", group("tempo.grafana.com"))
	uncatalogued.Catalog = ""
	for name, tc := range map[string]struct {
		head onboardingSide
		want string
	}{
		"whole new group of the owner":    {side(nil, old, narrowRow("tempo", group("tempo.grafana.com"))), ""},
		"two-label group of the owner":    {side(nil, old, narrowRow("tempo", group("grafana.com"))), ""},
		"group squat":                     {side(nil, old, narrowRow("tempo", group("tempo.othervendor.io"))), "does not name the owner"},
		"owner only as a deeper label":    {side(nil, old, narrowRow("tempo", group("grafana.example.io"))), "does not name the owner"},
		"owner under a two-part suffix":   {side(nil, old, narrowRow("tempo", group("tempo.grafana.co.uk"))), "does not name the owner"},
		"one good and one squatted group": {side(nil, old, narrowRow("tempo", group("tempo.grafana.com"), group("x.othervendor.io"))), "does not name the owner"},
		"new row lists kinds":             {side(nil, old, narrowRow("tempo", group("tempo.grafana.com", "Stack"))), "names kinds"},
		"kind capture": {side(nil, narrowRow("loki", group("loki.grafana.com", "Kept")),
			narrowRow("tempo", group("loki.grafana.com", "Taken"))), "changes or removes the row of loki"},
		"amended row only":   {side(nil, narrowRow("loki", group("loki.grafana.com", "Kept"))), "changes or removes the row of loki"},
		"removed row":        {side(nil), "changes or removes the row of loki"},
		"group already held": {side(nil, old, narrowRow("tempo", group("loki.grafana.com"))), "already listed"},
		"reserved record added": {side([]customresources.ReservedGroup{{Name: "tempo.x-k8s.io", Owner: "tempo"}}, old,
			narrowRow("tempo", group("tempo.grafana.com"))), "reserved group list changes"},
		"reserved namespace":     {side(nil, old, narrowRow("tempo", group("tempo.grafana.k8s.io"))), "reserved namespace"},
		"row without its target": {side(nil, old, narrowRow("mimir", group("mimir.grafana.com"))), "does not name the owner"},
		"community row":          {side(nil, old, community), "only CNCF landscape projects"},
		"row without a catalog":  {side(nil, old, uncatalogued), "only CNCF landscape projects"},
	} {
		got := strings.Join(botRowProblems(base, tc.head, gateNow), "; ")
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Fatalf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

// The group squat planted end to end: a batch the admission did not stop is
// signed by the bot, and the gate refuses it for the group's name.
func TestBotGateRefusesGroupSquat(t *testing.T) {
	t.Parallel()
	a, err := newAdmissionFixtureWith(t, admissionSetup{group: obGroup, noRowRule: true})
	if err != nil {
		t.Fatal(err)
	}
	a.commitApproval(t)
	requireFail(t, runGate(t, a.opts), "does not name the owner")
}

// A new target of a bot batch may not widen what the scan accepts or choose its
// releases: generation, maxBefore and literalKustomization need the owner.
func TestBotRowProblemsRefusesWideningTargets(t *testing.T) {
	t.Parallel()
	row := narrowRow("tempo", customresources.Group{Name: "tempo.grafana.com"})
	for name, tc := range map[string]struct {
		edit func(*crdversions.Target)
		want string
	}{
		"generation": {func(tg *crdversions.Target) { tg.Generation = []crdversions.Generation{{}} }, "generation"},
		"maxBefore":  {func(tg *crdversions.Target) { tg.MaxBefore = [2]int{2, 0} }, "maxBefore"},
		"literalKustomization": {func(tg *crdversions.Target) {
			tg.LiteralKustomization = &crdversions.LiteralKustomization{}
		}, "literalKustomization"},
	} {
		target := crdversions.Target{Project: "tempo", Repo: "github.com/grafana/tempo"}
		tc.edit(&target)
		head := onboardingSide{projects: []customresources.Project{row}, loaded: []crdversions.Target{target}}
		got := strings.Join(botRowProblems(onboardingSide{guard: &undoGuard{}}, head, gateNow), "; ")
		if !strings.Contains(got, "bot tier: the new target of tempo sets "+tc.want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// The release ceiling through the gate: the bot batch is refused, the owner's
// batch is not.
func TestBotGateRefusesReleaseCeiling(t *testing.T) {
	t.Parallel()
	ceiling := func(tg map[string]any) { tg["maxBefore"] = "2.0.0" }
	t.Run("bot", func(t *testing.T) {
		a, err := newAdmissionFixtureWith(t, admissionSetup{noRowRule: true, history: func(f *onboardingFixture, _ testApprovalKey) {
			editTarget(t, f, ceiling)
			f.refresh()
		}})
		if err != nil {
			t.Fatal(err)
		}
		a.commitApproval(t)
		requireFail(t, runGate(t, a.opts), "sets maxBefore")
	})
	t.Run("owner", func(t *testing.T) {
		f := newOnboardingFixture(t)
		editTarget(t, f, ceiling)
		f.refresh()
		f.sign(t, f.record(t))
		requirePass(t, f.gate(t))
	})
}

// A project the base removals list shows as removed comes back only with the
// owner, whoever removed it; a list that cannot be read refuses the bot.
func TestBotGateRefusesRemovedProject(t *testing.T) {
	t.Parallel()
	guardPath := func(tr Tree) string {
		return filepath.Join(tr.Root, filepath.FromSlash(DefaultLayout().Onboarding.GuardPath))
	}
	raw := func(content string) func(*testing.T, Tree) {
		return func(t *testing.T, tr Tree) { writeFile(t, guardPath(tr), []byte(content)) }
	}
	removal := func(kind, project string) func(*testing.T, Tree) {
		return func(t *testing.T, tr Tree) {
			writeGuard(t, tr, targetguard.Removal{Kind: kind, Project: project, Reason: "Removed by hand after a wrong row."})
		}
	}
	const unread = "the removals list of the base cannot be read"
	for name, tc := range map[string]struct {
		guard func(*testing.T, Tree)
		want  string
	}{
		"removed project": {removal(targetguard.KindProject, obSlug), "was removed before"},
		"other project":   {removal(targetguard.KindProject, "another-project"), ""},
		"removed target":  {removal(targetguard.KindTarget, obSlug), ""},
		"not JSON":        {raw("{"), unread},
		"wrong schema":    {raw(`{"schema":"x","removals":[],"noTarget":[]}`), unread},
		"no removals":     {raw(`{"schema":"prufyx.io/custom-resource-guard/v1","noTarget":[]}`), unread},
		"duplicate list":  {raw(`{"schema":"prufyx.io/custom-resource-guard/v1","removals":[{"kind":"project","project":"` + obSlug + `","detail":"","seq":0,"reason":"Removed by hand after a wrong row."}],"removals":[],"noTarget":[]}`), unread},
		"missing": {func(t *testing.T, tr Tree) {
			if err := os.Remove(guardPath(tr)); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}, unread},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := newAdmissionFixtureWith(t, admissionSetup{noRowRule: tc.want != "", history: func(f *onboardingFixture, _ testApprovalKey) {
				tc.guard(t, f.base)
				tc.guard(t, f.head)
			}})
			if err != nil {
				t.Fatal(err)
			}
			a.commitApproval(t)
			if tc.want == "" {
				requirePass(t, runGate(t, a.opts))
				return
			}
			requireFail(t, runGate(t, a.opts), tc.want)
		})
	}
	t.Run("owner adds a removed project again", func(t *testing.T) {
		f := newOnboardingFixture(t)
		removal(targetguard.KindProject, obSlug)(t, f.base)
		removal(targetguard.KindProject, obSlug)(t, f.head)
		f.sign(t, f.record(t))
		requirePass(t, f.gate(t))
	})
}

// Attestation, exclusions and install channels stay closed to a bot batch.
func TestBotTierKeepsTargetRestrictions(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"attest": {func(tg map[string]any) { tg["attest"] = true }, "may not attest"},
		"exclusion": {func(tg map[string]any) {
			tg["exclude"] = []any{map[string]any{"path": "hack/crds/", "repo": obRepo, "reason": "helper manifests only", "evidence": "the directory holds helper manifests that are never installed by anyone"}}
		}, "may not exclude files"},
		"channels": {func(tg map[string]any) {
			tg["declaredChannel"] = "standard"
			tg["channels"] = []any{map[string]any{"name": "experimental", "paths": []any{map[string]any{"path": "deploy/experimental", "directory": true, "match": "^[^.][^/]*\\.ya?ml$", "guard": "(?i)crd"}}}}
		}, "O4"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOnboardingFixtureGroup(t, obBotGroup)
			f.pinBot(t, "2027-01-01T00:00:00Z")
			editTarget(t, f, tc.edit)
			f.refresh()
			_, _, err := prepareOnboarding(DefaultLayout(), f.base, f.head, f.draft, obNonce, DefaultLayout().Onboarding.Dir+"/"+f.draft.BatchID+".json")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestBotDailyCaps(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	bot := newApprovalKey(t)
	keys := tieredKeys(f.key, bot, "2027-01-01T00:00:00Z")
	now := gateNow
	botHead := func(n int) OnboardingEnvelope {
		return envelopeOf(t, bot, spread(t, f.botRecord(t), n, OnboardingKindNew))
	}
	botName, botRaw := botBaseBatch(t, f, bot, "ob-20260901-1", 1, now.Add(-72*time.Hour))
	ownerName, ownerRaw := "ob-20260901-2.json", []byte(nil)
	{
		rec := f.record(t)
		rec.BatchID = "ob-20260901-2"
		ownerRaw = f.key.signOnboarding(t, rec)
	}
	recent, old := now.Add(-time.Hour), now.Add(-25*time.Hour)
	const second, size = "bot-tier batches in 24 hours", "bot-tier projects in 24 hours"
	for label, tc := range map[string]struct {
		env   OnboardingEnvelope
		files map[string][]byte
		added map[string]time.Time
		want  string
	}{
		"first batch of five":           {botHead(MaxBotProjectsDay), nil, nil, ""},
		"six projects":                  {botHead(MaxBotProjectsDay + 1), nil, nil, size},
		"second batch in a day":         {botHead(1), map[string][]byte{botName: botRaw}, map[string]time.Time{botName: recent}, second},
		"exactly 24 hours back":         {botHead(1), map[string][]byte{botName: botRaw}, map[string]time.Time{botName: now.Add(-BotOnboardingDay)}, second},
		"25 hours back":                 {botHead(1), map[string][]byte{botName: botRaw}, map[string]time.Time{botName: old}, ""},
		"commit time after now":         {botHead(1), map[string][]byte{botName: botRaw}, map[string]time.Time{botName: now.Add(time.Hour)}, second},
		"no commit time":                {botHead(1), map[string][]byte{botName: botRaw}, nil, second},
		"unreadable counts as full":     {botHead(1), map[string][]byte{"ob-20261002-1.json": []byte("{")}, map[string]time.Time{"ob-20261002-1.json": recent}, size},
		"unreadable and old":            {botHead(1), map[string][]byte{"ob-20261002-1.json": []byte("{")}, map[string]time.Time{"ob-20261002-1.json": old}, ""},
		"added and gone counts as full": {botHead(1), nil, map[string]time.Time{botName: recent}, size},
		"owner batch is not counted":    {botHead(MaxBotProjectsDay), map[string][]byte{ownerName: ownerRaw}, map[string]time.Time{ownerName: recent}, ""},
		"owner batch is not capped":     {envelopeOf(t, f.key, spread(t, f.record(t), MaxBotProjectsDay+1, OnboardingKindNew)), map[string][]byte{botName: botRaw}, map[string]time.Time{botName: recent}, ""},
	} {
		got := botDailyCaps(tc.env, keys, tc.files, tc.added, now)
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Fatalf("%s: got %q, want %q", label, got, tc.want)
		}
	}
}

// A bot batch is admitted only while the run states that its base is the tip,
// so that a check counted from an older base cannot admit a second batch.
func TestBotGateNeedsBaseIsTip(t *testing.T) {
	t.Parallel()
	a := newAdmissionFixture(t, nil)
	a.commitApproval(t)
	requirePass(t, runGate(t, a.opts))
	stale := a.opts
	stale.BotBaseIsTip = false
	requireFail(t, runGate(t, stale), "tip of the base branch")
}

// Six projects reach the cap through the admission the gate runs.
func TestBotAdmissionRefusesSixProjects(t *testing.T) {
	t.Parallel()
	a := newAdmissionFixture(t, nil)
	e := cloneAdmission(t, a.env)
	e.Record = spread(t, e.Record, MaxBotProjectsDay+1, OnboardingKindNew)
	err := checkBotAdmission(context.Background(), e, a.keys, a.opts, true)
	if err == nil || !strings.Contains(err.Error(), "bot-tier projects in 24 hours") {
		t.Fatalf("got %v", err)
	}
}

// The observations of a v2 admission cover four days, so they may hold the
// commits of four days; the count of one day keeps its own bound.
func TestAdmissionObservationsCoverTheirWindow(t *testing.T) {
	t.Parallel()
	list := func(n int) []byte {
		entry := fmt.Sprintf(`{"sha":%q}`, strings.Repeat("a", 40))
		return []byte("[" + strings.Repeat(entry+",", n-1) + entry + "]")
	}
	read := func(n int) error {
		flags := admissionFlags{gitDir: "objects.git", base: "base", head: "head", observed: rfc(gateNow), paused: "false", dailyRaw: list(n)}
		_, err := flags.context()
		return err
	}
	for _, n := range []int{MaxDailyCommits + 1, 4 * MaxDailyCommits} {
		if err := read(n); err != nil {
			t.Errorf("%d observations refused: %v", n, err)
		}
	}
	if err := read(4*MaxDailyCommits + 1); err == nil {
		t.Error("more than four days of observations accepted")
	}
	if _, err := ParseDailyCommits(list(MaxDailyCommits + 1)); err == nil {
		t.Error("the list of one day took more than its bound")
	}
}

// A second batch is refused by main's commit time, whatever dates the signer
// wrote, and admitted once that commit is a day old.
func TestBotAdmissionSecondBatchInADay(t *testing.T) {
	t.Parallel()
	history := func(f *onboardingFixture, bot testApprovalKey) {
		// The signer's dates say six days ago.
		name, raw := botBaseBatch(t, f, bot, "ob-20260927-1", 1, gateNow.Add(-6*24*time.Hour))
		f.writeBatch(t, f.base, name, raw)
		f.writeBatch(t, f.head, name, raw)
	}
	_, err := newAdmissionFixtureWith(t, admissionSetup{history: history, baseAt: gateNow.Add(-2 * time.Hour)})
	if err == nil || !strings.Contains(err.Error(), "bot-tier batches in 24 hours") {
		t.Fatalf("got %v", err)
	}
	if _, err := newAdmissionFixtureWith(t, admissionSetup{history: history, baseAt: gateNow.Add(-25 * time.Hour)}); err != nil {
		t.Fatalf("a day later: %v", err)
	}
}

func TestOnboardingAddTimesUsesFirstParent(t *testing.T) {
	t.Parallel()
	dir := DefaultLayout().Onboarding.Dir
	tr := Tree{Root: t.TempDir()}
	writeFile(t, filepath.Join(tr.Root, "README.md"), []byte("x\n"))
	repo := t.TempDir()
	gitIn(t, repo, "init", "--bare", "-q")
	root := admissionCommitAt(t, repo, tr, gateNow.Add(-30*24*time.Hour))
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(dir), "ob-20260901-1.json"), []byte("{}\n"))
	// The branch commit carries the date its writer chose; main's is the merge.
	side := admissionCommitAt(t, repo, tr, gateNow.Add(-10*24*time.Hour), root)
	merged := gateNow.Add(-time.Hour)
	merge := admissionCommitAt(t, repo, tr, merged, root, side)
	g := &OnboardingGitContext{GitDir: repo, BaseCommit: merge}
	got, err := onboardingAddTimes(context.Background(), g, dir)
	if err != nil {
		t.Fatal(err)
	}
	if at := got["ob-20260901-1.json"]; len(got) != 1 || !at.Equal(merged) {
		t.Fatalf("add times %v, want %s", got, merged)
	}
	// A shallow store would hide commits: refused.
	if err := os.WriteFile(filepath.Join(repo, "shallow"), []byte(fmt.Sprintln(merge)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := onboardingAddTimes(context.Background(), g, dir); err == nil {
		t.Fatal("shallow history accepted")
	}
}

// The v2 daily cap and login are the gate's own, so the live workflow
// variables do not refuse a batch; a lower cap and an unknown count still do.
func TestBotV2SettingsFixedInTheGate(t *testing.T) {
	t.Parallel()
	a := newAdmissionFixture(t, nil)
	a.commitApproval(t)
	live := func(edit func(*Options)) *Report {
		opts := a.opts
		n := 7
		opts.BotLogin, opts.MaxDailyLoosening, opts.DailyLoosening = "prufyx-bot", 500, &n
		if edit != nil {
			edit(&opts)
		}
		return runGate(t, opts)
	}
	requirePass(t, live(nil))
	requireFail(t, live(func(o *Options) { o.MaxDailyLoosening = 10 }), "admission guard options")
	requireFail(t, live(func(o *Options) { o.DailyLoosening = nil }), "admission guard options")
}
