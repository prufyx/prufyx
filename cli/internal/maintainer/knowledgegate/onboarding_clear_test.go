// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// shippedClearList is the list as the gate is built: package variables are set
// before init runs.
var shippedClearList = botClearList

// The other tests of the package admit bot batches of the fixture repositories,
// so the test binary lists them. A test that sets its own list must not be
// parallel.
func init() {
	botClearList = []botClearEntry{
		clearEntry(obOwnerRepo, gateNow),
		clearEntry("grafana/tempo", gateNow),
		clearEntry("grafana/loki", gateNow),
	}
}

func clearEntry(repository string, read time.Time) botClearEntry {
	return botClearEntry{Repository: repository, Tag: "v1.1.0", Class: botClearApplies, ReadOn: read.Format(time.DateOnly)}
}

func setClearList(t *testing.T, entries ...botClearEntry) {
	t.Helper()
	old := botClearList
	botClearList = entries
	t.Cleanup(func() { botClearList = old })
}

const clearRefused = "is not on the clear list"

// requireClearRefused runs its four paths side by side: they share the list the
// caller set, and it is restored only after all of them ended.
func requireClearRefused(t *testing.T, want string) {
	t.Helper()
	t.Run("pre-key admission", func(t *testing.T) {
		t.Parallel()
		_, err := newAdmissionFixtureWith(t, admissionSetup{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	})
	t.Run("admission job without a key", func(t *testing.T) {
		t.Parallel()
		a, err := newAdmissionFixtureWith(t, admissionSetup{noRowRule: true})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := AdmitOnboarding(context.Background(), admitRequest(t, a))
		if raw != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %q, %v", raw, err)
		}
	})
	t.Run("gate, bot key", func(t *testing.T) {
		t.Parallel()
		a, err := newAdmissionFixtureWith(t, admissionSetup{noRowRule: true})
		if err != nil {
			t.Fatal(err)
		}
		a.commitApproval(t)
		requireFail(t, runGate(t, a.opts), want)
	})
	t.Run("gate, owner key", func(t *testing.T) {
		t.Parallel()
		f := newOnboardingFixture(t)
		f.sign(t, f.record(t))
		requirePass(t, f.gate(t))
	})
}

func requireClearAdmitted(t *testing.T) {
	t.Helper()
	a := newAdmissionFixture(t, nil)
	if _, err := AdmitOnboarding(context.Background(), admitRequest(t, a)); err != nil {
		t.Fatal(err)
	}
	a.commitApproval(t)
	requirePass(t, runGate(t, a.opts))
}

// A bot key adds no row for a repository that is not on the clear list: the
// admission, the job without a key and the gate each refuse it. The same
// repository in an owner-signed batch is admitted.
func TestBotClearListRefusesUnlistedRepository(t *testing.T) {
	setClearList(t)
	requireClearRefused(t, clearRefused)
}

// A listed repository is admitted by all three, whatever the letter case of the
// entry, up to the 180th day after it was read.
func TestBotClearListAdmitsListedRepository(t *testing.T) {
	setClearList(t, clearEntry(strings.ToUpper(obOwnerRepo), gateNow.AddDate(0, 0, -180)))
	requireClearAdmitted(t)
}

// On day 181, with a read date in the future and with a list that names the
// repository twice, the bot is refused and the owner is not.
func TestBotClearListRefusesStaleAndBrokenEntries(t *testing.T) {
	for name, tc := range map[string]struct {
		list []botClearEntry
		want string
	}{
		"day 181": {[]botClearEntry{clearEntry(obOwnerRepo, gateNow.AddDate(0, 0, -181))}, "entry ended"},
		"future":  {[]botClearEntry{clearEntry(obOwnerRepo, gateNow.AddDate(0, 0, 1))}, "read date in the future"},
		"twice":   {[]botClearEntry{clearEntry(obOwnerRepo, gateNow), clearEntry(strings.ToUpper(obOwnerRepo), gateNow)}, "twice"},
	} {
		t.Run(name, func(t *testing.T) {
			setClearList(t, tc.list...)
			requireClearRefused(t, tc.want)
		})
	}
}

func TestBotClearProblem(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	entry := func(edit func(*botClearEntry)) []botClearEntry {
		e := clearEntry("Some-Org/Repo.name_1", now.AddDate(0, 0, -10))
		if edit != nil {
			edit(&e)
		}
		return []botClearEntry{e}
	}
	class := func(class, file string) []botClearEntry {
		return entry(func(e *botClearEntry) { e.Class, e.File = class, file })
	}
	read := func(day string) []botClearEntry { return entry(func(e *botClearEntry) { e.ReadOn = day }) }
	const repo, malformed = "some-org/repo.name_1", "is malformed"
	for name, tc := range map[string]struct {
		list []botClearEntry
		repo string
		want string
	}{
		"class A":                  {entry(nil), repo, ""},
		"class B":                  {class("B", ""), repo, ""},
		"class C with file":        {class("C", "pkg/apis/crds.go"), repo, ""},
		"other letter case":        {entry(nil), "SOME-ORG/REPO.NAME_1", ""},
		"read today":               {read("2026-10-03"), repo, ""},
		"day 180":                  {read("2026-04-06"), repo, ""},
		"day 181":                  {read("2026-04-05"), repo, "entry ended"},
		"read tomorrow":            {read("2026-10-04"), repo, "in the future"},
		"empty list":               {nil, repo, "not on the clear list"},
		"another repository":       {entry(nil), "some-org/repo", "not on the clear list"},
		"another owner":            {entry(nil), "other/repo.name_1", "not on the clear list"},
		"no repository":            {entry(nil), "", "not on the clear list"},
		"folding beyond ASCII":     {entry(nil), "\u017fome-org/repo.name_1", "not on the clear list"},
		"class C without file":     {class("C", ""), repo, malformed},
		"class C blank file":       {class("C", " "), repo, malformed},
		"class C outside file":     {class("C", "../crds.go"), repo, malformed},
		"class C absolute file":    {class("C", "/crds.go"), repo, malformed},
		"class C dot file":         {class("C", "."), repo, malformed},
		"class A with file":        {class("A", "crds.go"), repo, malformed},
		"class B with file":        {class("B", "crds.go"), repo, malformed},
		"unknown class":            {class("D", ""), repo, malformed},
		"no class":                 {class("", ""), repo, malformed},
		"lower case class":         {class("a", ""), repo, malformed},
		"no tag":                   {entry(func(e *botClearEntry) { e.Tag = "" }), repo, malformed},
		"tag with space":           {entry(func(e *botClearEntry) { e.Tag = "v1 x" }), repo, malformed},
		"no read date":             {read(""), repo, malformed},
		"short read date":          {read("2026-9-1"), repo, malformed},
		"impossible read date":     {read("2026-02-30"), repo, malformed},
		"read date with time":      {read("2026-09-01T00:00:00Z"), repo, malformed},
		"repository with host":     {entry(func(e *botClearEntry) { e.Repository = "github.com/some-org/repo.name_1" }), repo, malformed},
		"repository without owner": {entry(func(e *botClearEntry) { e.Repository = "repo.name_1" }), repo, malformed},
		"repeated repository":      {append(entry(nil), entry(nil)...), repo, "twice"},
		"repeated, other case":     {append(entry(nil), entry(func(e *botClearEntry) { e.Repository = repo })...), repo, "twice"},
		"bad entry elsewhere":      {append(entry(nil), botClearEntry{}), repo, malformed},
		"repeated elsewhere":       {append(entry(nil), clearEntry("a/b", now), clearEntry("A/B", now)), repo, "twice"},
	} {
		got := botClearProblem(tc.list, tc.repo, now)
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
	// The day is the UTC day of the decision time.
	east := time.FixedZone("east", 14*3600)
	if got := botClearProblem(read("2026-10-04"), repo, time.Date(2026, 10, 4, 1, 0, 0, 0, east)); !strings.Contains(got, "in the future") {
		t.Errorf("zone: got %q", got)
	}
	if got := botClearProblem(entry(nil), repo, time.Time{}); !strings.Contains(got, "in the future") {
		t.Errorf("no decision time: got %q", got)
	}
}

// The repository asked about is the target's, not the project slug, and every
// target of the project must be listed.
func TestBotRowProblemsAsksTheTargetRepository(t *testing.T) {
	setClearList(t, clearEntry("grafana/tempo-server", gateNow))
	row := narrowRow("tempo", customresources.Group{Name: "tempo.grafana.com"})
	target := func(project, repo string) crdversions.Target {
		return crdversions.Target{Project: project, Repo: repo}
	}
	for name, tc := range map[string]struct {
		targets []crdversions.Target
		admit   bool
	}{
		"listed repository, other slug": {[]crdversions.Target{target("tempo", "github.com/Grafana/Tempo-Server")}, true},
		"slug is no repository":         {[]crdversions.Target{target("tempo", "github.com/grafana/tempo")}, false},
		"no target":                     {nil, false},
		"target of another project":     {[]crdversions.Target{target("mimir", "github.com/grafana/tempo-server")}, false},
		"unreadable repository":         {[]crdversions.Target{target("tempo", "grafana/tempo-server")}, false},
		"one target unlisted, first": {[]crdversions.Target{target("tempo", "github.com/grafana/tempo"),
			target("tempo", "github.com/grafana/tempo-server")}, false},
		"one target unlisted, last": {[]crdversions.Target{target("tempo", "github.com/grafana/tempo-server"),
			target("tempo", "github.com/grafana/tempo")}, false},
	} {
		head := onboardingSide{projects: []customresources.Project{row}, loaded: tc.targets}
		got := strings.Join(botRowProblems(onboardingSide{guard: &undoGuard{}}, head, gateNow), "; ")
		if refused := strings.Contains(got, "is not cleared for a bot key"); refused == tc.admit {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// The gate ships an empty list, and the file holding it is a gate file.
func TestBotClearListIsShippedEmptyInAGateFile(t *testing.T) {
	t.Parallel()
	if len(shippedClearList) != 0 {
		t.Fatalf("shipped entries: %v", shippedClearList)
	}
	const file = "cli/internal/maintainer/knowledgegate/onboarding_clear.go"
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "var botClearList = []botClearEntry{}\n") {
		t.Fatal("the list is not in this file, or not empty")
	}
	if !DefaultLayout().gatePath(file) {
		t.Fatal("the list is not in a gate file")
	}
}
