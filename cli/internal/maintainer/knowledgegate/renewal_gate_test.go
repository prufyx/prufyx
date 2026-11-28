// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every admission and refusal below is decided by a full gate run (runGate).
// The only exceptions are the tests of the pins computation, the pins command,
// the daily count and the renewal class predicate, which have no gate verdict.

const (
	testRenewLogin       = "knowledge-renewal[bot]"
	testFactoryLogin     = DefaultBotLogin
	testPerson           = "someone"
	switchWithoutEnabled = `{"schema":"prufyx.io/renewal-switch/v1","factoryIdentity":"prufyx-factory[bot]","renewalIdentity":"knowledge-renewal[bot]"}`
)

// pinnedCode is one small file set with every pin class: what the gate's pins
// are computed from in these tests.
var pinnedCode = map[string]string{
	"cli/cmd/prufyx-maintainer/main.go":  "package main\n\nimport _ \"github.com/prufyx/prufyx/cli/internal/pinfix\"\n\nfunc main() {}\n",
	"cli/internal/pinfix/pinfix.go":      "package pinfix\n\nimport (\n\t_ \"embed\"\n\n\t_ \"github.com/prufyx/prufyx/cli/internal/pinfix/deeper\"\n)\n\n//go:embed table.txt\nvar Table string\n",
	"cli/internal/pinfix/table.txt":      "table\n",
	"cli/internal/pinfix/deeper/d.go":    "package deeper\n",
	"cli/internal/pinfix/pinfix_test.go": "package pinfix\n",
	"cli/go.mod":                         "module github.com/prufyx/prufyx/cli\n",
	"cli/go.sum":                         "sum\n",
	"cli/vendor/modules.txt":             "# vendored\n",
	"scripts/generate.sh":                "#!/bin/sh\n",
	".github/workflows/pinned.yml":       "name: pinned\n",
}

func setFile(t *testing.T, tr Tree, rel, content string) {
	t.Helper()
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(rel)), []byte(content))
}

func removeFile(t *testing.T, tr Tree, rel string) {
	t.Helper()
	if err := os.Remove(filepath.Join(tr.Root, filepath.FromSlash(rel))); err != nil {
		t.Fatal(err)
	}
}

type renewalFixture struct {
	base, head Tree
	key        testApprovalKey
}

// newRenewalFixture adds the pinned code, its pins file and an owner key to
// both trees. The switch and the approval are the test's to write.
func newRenewalFixture(t *testing.T, base, head Tree) renewalFixture {
	t.Helper()
	for _, tr := range []Tree{base, head} {
		for rel, content := range pinnedCode {
			setFile(t, tr, rel, content)
		}
		writePins(t, tr)
	}
	key := newApprovalKey(t)
	key.pinBoth(t, base, head, "airstand")
	return renewalFixture{base: base, head: head, key: key}
}

func writePins(t *testing.T, tr Tree) {
	t.Helper()
	raw, err := RenderRenewalPins(tr)
	if err != nil {
		t.Fatal(err)
	}
	setFile(t, tr, RenewalPinsPath, string(raw))
}

func (f renewalFixture) clone(t *testing.T) renewalFixture {
	t.Helper()
	return renewalFixture{base: cloneTree(t, f.base), head: cloneTree(t, f.head), key: f.key}
}

func (f renewalFixture) record(t *testing.T) RenewalApprovalRecord {
	t.Helper()
	raw, err := f.base.Read(RenewalPinsPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	return RenewalApprovalRecord{
		Classes: RenewalClasses(), DecidedAt: gateNow.Add(-24 * time.Hour).Format(time.RFC3339), Decision: ApprovalDecisionApprove,
		FactoryIdentity: testFactoryLogin, Identity: "airstand", NotAfter: gateNow.Add(60 * 24 * time.Hour).Format(time.RFC3339),
		PinsDigest: RenewalPinsDigest(raw), RenewalIdentity: testRenewLogin, Statement: RenewalStatement,
	}
}

// signRenewal signs a record without validating it, so a test can present a
// well-signed record of any shape.
func signRenewal(t *testing.T, key testApprovalKey, r RenewalApprovalRecord) string {
	t.Helper()
	msg, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key.private, append([]byte(RenewalApprovalDomain), msg...))
	raw, err := json.Marshal(RenewalApproval{Schema: RenewalApprovalSchema, Record: r, KeyID: ApprovalKeyID(key.public), Signature: base64.StdEncoding.EncodeToString(sig)})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n"
}

func (f renewalFixture) approve(t *testing.T, tr Tree, edit func(r *RenewalApprovalRecord)) {
	t.Helper()
	r := f.record(t)
	if edit != nil {
		edit(&r)
	}
	setFile(t, tr, RenewalApprovalPath, signRenewal(t, f.key, r))
}

// both writes one approval to the base and the head.
func (f renewalFixture) both(t *testing.T, edit func(r *RenewalApprovalRecord)) {
	t.Helper()
	r := f.record(t)
	if edit != nil {
		edit(&r)
	}
	raw := signRenewal(t, f.key, r)
	setFile(t, f.base, RenewalApprovalPath, raw)
	setFile(t, f.head, RenewalApprovalPath, raw)
}

func (f renewalFixture) bothFile(t *testing.T, rel, content string) {
	t.Helper()
	setFile(t, f.base, rel, content)
	setFile(t, f.head, rel, content)
}

func switchFile(enabled bool, factory, renewal string) string {
	raw, err := json.Marshal(RenewalSwitch{Schema: RenewalSwitchSchema, Enabled: enabled, FactoryIdentity: factory, RenewalIdentity: renewal})
	if err != nil {
		panic(err)
	}
	return string(raw) + "\n"
}

var onSwitch = switchFile(true, testFactoryLogin, testRenewLogin)

var offSwitch = switchFile(false, testFactoryLogin, testRenewLogin)

// on turns the switch on in both trees under a valid approval in both.
func (f renewalFixture) on(t *testing.T) {
	t.Helper()
	f.bothFile(t, RenewalSwitchPath, onSwitch)
	f.both(t, nil)
}

// commitsBy is a complete list of one verified commit ending at testHeadSHA.
func commitsBy(author, committer string) *CommitList {
	list := loginCommits(author, committer)
	list.Commits[0].Commit.Verification.Verified = true
	return list
}

func as(o *Options, login string) {
	o.Author, o.Sender, o.HeadSHA, o.Commits = login, login, testHeadSHA, commitsBy(login, login)
}

// timeOnlyTrees returns a base whose stored mechanical Argo CD rules the
// gate's own build derived three days ago, and a head that re-derives them.
func timeOnlyTrees(t *testing.T) (Tree, Tree) {
	t.Helper()
	return storedRuleTimes(t, gateNow.Add(-72*time.Hour))
}

// storedRuleTimes is timeOnlyTrees with the base rules derived at "at".
func storedRuleTimes(t *testing.T, at time.Time) (Tree, Tree) {
	t.Helper()
	base, head := crdAttestedTrees(t, func(b map[string]any, _ []map[string]any) []map[string]any {
		return []map[string]any{b}
	})
	editPack(t, base, cncfRulesPath, func(p *packDoc) {
		for _, e := range p.entries {
			if ev := evidenceOf(e); ev["extractor"] != nil && strings.HasPrefix(ruleID(e), "argo-cd.") {
				ev["derivedAt"] = at.Format(time.RFC3339)
				ev["reviewedAt"] = at.Format(time.RFC3339)
				ev["validUntil"] = at.Add(30 * 24 * time.Hour).Format(time.RFC3339)
			}
		}
	})
	return base, head
}

// renewalRun is a full gate run of the fixture as login (none: no author, as in
// a scheduled run).
func renewalRun(t *testing.T, f renewalFixture, login string, edit func(o *Options)) *Report {
	t.Helper()
	o := Options{Base: f.base, Head: f.head, Source: argoFixture}
	if login != "" {
		as(&o, login)
	}
	if edit != nil {
		edit(&o)
	}
	return runGate(t, o)
}

func mustCheck(t *testing.T, r *Report, name string) Check {
	t.Helper()
	c, ok := check(r, name)
	if !ok {
		t.Fatalf("no check %s", name)
	}
	return c
}

// requireRenewalRefused requires the run to fail through the renewal check,
// every loosening change to be left unadmitted, and want to be named.
func requireRenewalRefused(t *testing.T, r *Report, want string) {
	t.Helper()
	c := mustCheck(t, r, checkRenewal)
	if c.OK || r.Passed() {
		t.Fatalf("not refused by the renewal check: %s\n%v", c.Detail, failedChecks(r))
	}
	named := strings.Contains(c.Detail, want)
	for _, ch := range r.Changes {
		if ch.Class != ClassLoosening {
			continue
		}
		if ch.OK || ch.Proof != "" {
			t.Fatalf("a refused loosening change is still admitted: %+v", ch)
		}
		named = named || strings.Contains(ch.Detail, want)
	}
	if !named {
		t.Fatalf("nothing names %q: %s\n%v", want, c.Detail, failedChecks(r))
	}
}

// requireRenewed requires the whole gate to pass with at least one loosening
// change admitted.
func requireRenewed(t *testing.T, r *Report) {
	t.Helper()
	requireAdmittedButUnsplit(t, r)
	if !r.Passed() {
		t.Fatalf("not passed: %v", failedChecks(r))
	}
	admitted := 0
	for _, c := range r.Changes {
		if c.Class == ClassLoosening && c.OK {
			admitted++
		}
	}
	if admitted == 0 {
		t.Fatal("no admitted loosening change in the run")
	}
}

// requireClean requires the whole gate to pass.
func requireClean(t *testing.T, r *Report) {
	t.Helper()
	requirePass(t, r)
	for _, name := range []string{checkRenewal, checkRenewalControl} {
		if c := mustCheck(t, r, name); !c.OK {
			t.Fatalf("%s: %s", name, c.Detail)
		}
	}
}

func requireControlRefused(t *testing.T, r *Report, want string) {
	t.Helper()
	c := mustCheck(t, r, checkRenewalControl)
	if c.OK || r.Passed() || !strings.Contains(c.Detail, want) {
		t.Fatalf("want a control refusal naming %q: ok=%v %s", want, c.OK, c.Detail)
	}
}

func renewalAlarms(r *Report) []string {
	var out []string
	for i, kind := range r.alarmKinds {
		if kind == AlarmRenewalApproval {
			out = append(out, r.Alarms[i])
		}
	}
	return out
}

// Off by default: without a switch that is on in the base, the factory
// automation's renewals are admitted as before.
func TestRenewalOffByDefault(t *testing.T) {
	t.Parallel()
	if s := loadRenewalState(Tree{Root: t.TempDir()}, nil); s.on || s.err != nil || len(s.renewal) != 0 || len(s.factory) != 0 {
		t.Fatalf("state %+v", s)
	}
	base, head := timeOnlyTrees(t)
	shared := newRenewalFixture(t, base, head)
	for name, prepare := range map[string]func(t *testing.T, f renewalFixture){
		"no switch":                   func(*testing.T, renewalFixture) {},
		"switch says off":             func(t *testing.T, f renewalFixture) { f.bothFile(t, RenewalSwitchPath, offSwitch) },
		"approval in base, no switch": func(t *testing.T, f renewalFixture) { f.both(t, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			f := shared.clone(t)
			prepare(t, f)
			r := renewalRun(t, f, testFactoryLogin, nil)
			requireRenewed(t, r)
			if len(renewalAlarms(r)) != 0 {
				t.Fatalf("alarm while off: %v", r.Alarms)
			}
		})
	}
	// A switch only the head holds turns nothing on in this run; adding it is
	// itself refused for the automation.
	t.Run("switch only in head", func(t *testing.T) {
		f := shared.clone(t)
		f.approve(t, f.head, nil)
		setFile(t, f.head, RenewalSwitchPath, onSwitch)
		r := renewalRun(t, f, testFactoryLogin, nil)
		if c := mustCheck(t, r, checkRenewal); !c.OK {
			t.Fatalf("judged by the head's switch: %s", c.Detail)
		}
		requireControlRefused(t, r, "only a person")
	})
}

func TestRenewalIdentityNeedsSwitchAndApproval(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	shared := newRenewalFixture(t, base, head)
	const off = "loosens nothing while the renewal switch is off"
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, f renewalFixture)
		want    string
	}{
		"approval but no switch": {func(t *testing.T, f renewalFixture) { f.both(t, nil) }, off},
		"approval, switch off": {func(t *testing.T, f renewalFixture) {
			f.both(t, nil)
			f.bothFile(t, RenewalSwitchPath, offSwitch)
		}, off},
		"switch file says off": {func(t *testing.T, f renewalFixture) { f.bothFile(t, RenewalSwitchPath, offSwitch) }, off},
		"switch on, no approval": {func(t *testing.T, f renewalFixture) {
			f.bothFile(t, RenewalSwitchPath, onSwitch)
		}, "no renewal approval"},
		"switch on, approval only in head": {func(t *testing.T, f renewalFixture) {
			f.bothFile(t, RenewalSwitchPath, onSwitch)
			f.approve(t, f.head, nil)
		}, "no renewal approval"},
	} {
		t.Run(name, func(t *testing.T) {
			f := shared.clone(t)
			tc.prepare(t, f)
			requireRenewalRefused(t, renewalRun(t, f, testRenewLogin, nil), tc.want)
		})
	}
}

func TestRenewalApprovedRenewals(t *testing.T) {
	t.Parallel()
	for name, trees := range map[string]func(t *testing.T) (Tree, Tree){
		"time only rules":       timeOnlyTrees,
		"new build attestation": func(t *testing.T) (Tree, Tree) { return renewalTrees(t, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			base, head := trees(t)
			f := newRenewalFixture(t, base, head)
			f.on(t)
			r := renewalRun(t, f, testRenewLogin, nil)
			requireRenewed(t, r)
			if r.AutoMerge.Eligible {
				t.Fatal("the renewal automation is eligible for automatic merging")
			}
		})
	}
}

// A re-derived change that is in no approved class is refused by name.
func TestRenewalOutsideTheClassesIsRefused(t *testing.T) {
	t.Parallel()
	// The base already carries a later derivation than the one offered.
	base, head := storedRuleTimes(t, gateNow)
	f := newRenewalFixture(t, base, head)
	f.on(t)
	requireRenewalRefused(t, renewalRun(t, f, testRenewLogin, nil), "derivedAt is not later")

	// Rules are never renewed under a new build, although the same change
	// passes for a person.
	base, head = ruleRenewalTrees(t, nil)
	f = newRenewalFixture(t, base, head)
	f.on(t)
	requireRenewalRefused(t, renewalRun(t, f.clone(t), testRenewLogin, nil), "only a line attestation is renewed under a new extractor build")
	requireRenewed(t, renewalRun(t, f, testPerson, nil))
}

func TestRenewalProducers(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	shared := newRenewalFixture(t, base, head)
	shared.on(t)
	other := strings.Repeat("9", 40)
	const (
		factory = "comes from the factory automation"
		unknown = "comes from an unidentified producer"
		mixed   = "mixed with others"
	)
	for name, tc := range map[string]struct {
		login string
		edit  func(o *Options)
		want  string
	}{
		"factory":               {testFactoryLogin, nil, factory},
		"factory in other case": {strings.ToUpper(testFactoryLogin), nil, factory},
		"factory commit":        {testPerson, func(o *Options) { o.Commits = commitsBy(testFactoryLogin, testPerson) }, factory},
		"factory sender":        {testPerson, func(o *Options) { o.Sender = testFactoryLogin }, factory},
		"another bot":           {"helper[bot]", nil, "comes from another automation account"},
		"bot committer":         {testPerson, func(o *Options) { o.Commits = commitsBy(testPerson, "helper[bot]") }, "comes from another automation account"},
		"no commit list":        {testPerson, func(o *Options) { o.Commits = nil }, unknown},
		"truncated commit list": {testPerson, func(o *Options) { o.Commits.TotalCommits = 2 }, unknown},
		"unidentified commit":   {testPerson, func(o *Options) { o.Commits.Commits[0].Author = nil }, unknown},
		"unknown author":        {testPerson, func(o *Options) { o.Author = "" }, unknown},
		"unknown sender":        {testPerson, func(o *Options) { o.Sender = "" }, unknown},
		"list ends elsewhere":   {testPerson, func(o *Options) { o.HeadSHA = other }, unknown},
		"renewal, factory sender": {testRenewLogin, func(o *Options) {
			o.Sender = testFactoryLogin
		}, mixed},
		"renewal, factory committer": {testRenewLogin, func(o *Options) { o.Commits = commitsBy(testRenewLogin, testFactoryLogin) }, mixed},
		"renewal, person commit":     {testRenewLogin, func(o *Options) { o.Commits = commitsBy(testPerson, testRenewLogin) }, mixed},
		"renewal, person sender":     {testRenewLogin, func(o *Options) { o.Sender = testPerson }, mixed},
		"renewal, other bot sender":  {testRenewLogin, func(o *Options) { o.Sender = "helper[bot]" }, mixed},
		"person author, renewal commit": {testPerson, func(o *Options) {
			o.Commits = commitsBy(testRenewLogin, testRenewLogin)
		}, mixed},
		"renewal, unverified commit": {testRenewLogin, func(o *Options) { o.Commits.Commits[0].Commit.Verification.Verified = false }, mixed},
		"renewal, head not last":     {testRenewLogin, func(o *Options) { o.HeadSHA = other }, mixed},
		"renewal, queue commit": {testRenewLogin, func(o *Options) {
			o.Sender, o.HeadSHA = mergeQueueLogin, other
		}, mixed},
		"renewal, queue sender": {testRenewLogin, func(o *Options) { o.Sender = mergeQueueLogin }, mixed},
		"renewal, no commits":   {testRenewLogin, func(o *Options) { o.Commits = nil }, mixed},
		"renewal, behind": {testRenewLogin, func(o *Options) {
			o.Commits.Status, o.Commits.BehindBy = "diverged", 1
		}, mixed},
	} {
		t.Run(name, func(t *testing.T) {
			requireRenewalRefused(t, renewalRun(t, shared.clone(t), tc.login, tc.edit), tc.want)
		})
	}
	// Positive controls: a person's change is judged as before, in a pull
	// request run and in a queue run.
	t.Run("person", func(t *testing.T) {
		requireRenewed(t, renewalRun(t, shared.clone(t), testPerson, nil))
	})
	t.Run("person in the queue", func(t *testing.T) {
		requireRenewed(t, renewalRun(t, shared.clone(t), testPerson, func(o *Options) {
			o.Sender, o.HeadSHA = mergeQueueLogin, other
		}))
	})
}

// requireRemovalThenReAdd runs the two pull requests that would renew a record
// by removing it and adding it again, as new, from a base without it.
func requireRemovalThenReAdd(t *testing.T, with, without Tree, source Source) {
	t.Helper()
	run := func(t *testing.T, base, head Tree, switchRaw, login string) *Report {
		t.Helper()
		f := newRenewalFixture(t, cloneTree(t, base), cloneTree(t, head))
		f.both(t, nil)
		f.bothFile(t, RenewalSwitchPath, switchRaw)
		return renewalRun(t, f, login, func(o *Options) { o.Source = source })
	}
	// Step one: the removal is tightening and stays open to the factory.
	r := run(t, with, without, onSwitch, testFactoryLogin)
	requireClean(t, r)
	removed := 0
	for _, c := range r.Changes {
		if c.Section != "" && c.rhead == nil && c.Class == ClassTightening && c.OK {
			removed++
		}
	}
	if removed != 1 {
		t.Fatalf("%d records removed: %+v", removed, r.Changes)
	}
	// Step two: no automation brings it back. The factory is refused by the
	// base's history, which holds the record before its removal.
	t.Run("re-add by the factory with the history", func(t *testing.T) {
		f := newRenewalFixture(t, cloneTree(t, without), cloneTree(t, with))
		f.on(t)
		history := historyRepo(t, with, without)
		r := renewalRun(t, f, testFactoryLogin, func(o *Options) { o.Source, o.History = source, history })
		requireRenewalRefused(t, r, "appeared in the base history")
	})
	for login, want := range map[string]string{
		testFactoryLogin: "the base history is unavailable",
		"helper[bot]":    "comes from another automation account",
		testRenewLogin:   "in no approved renewal class",
	} {
		t.Run("re-add by "+login, func(t *testing.T) {
			requireRenewalRefused(t, run(t, without, with, onSwitch, login), want)
		})
	}
	t.Run("re-add by an unidentified producer", func(t *testing.T) {
		f := newRenewalFixture(t, cloneTree(t, without), cloneTree(t, with))
		f.on(t)
		requireRenewalRefused(t, renewalRun(t, f, testPerson, func(o *Options) { o.Source, o.Commits = source, nil }), "comes from an unidentified producer")
	})
	// Positive controls: a person may, and so may the factory before the
	// switch is on.
	t.Run("re-add by a person", func(t *testing.T) {
		requireRenewed(t, run(t, without, with, onSwitch, testPerson))
	})
	t.Run("re-add by the factory while off", func(t *testing.T) {
		requireRenewed(t, run(t, without, with, offSwitch, testFactoryLogin))
	})
}

func TestRenewalRemoveThenReAddAttestation(t *testing.T) {
	t.Parallel()
	without, with := crdAttestedTrees(t, func(b map[string]any, derived []map[string]any) []map[string]any {
		return []map[string]any{b, attestationOfLine(derived, "90.2")}
	})
	requireRemovalThenReAdd(t, with, without, argoFixture)
}

func TestRenewalRemoveThenReAddServedList(t *testing.T) {
	t.Parallel()
	src := newServedFake(t)
	with, without := trees(t)
	servedHeadTree(t, with, src, "1.29", "1.30", "1.31")
	servedHeadTree(t, without, src, "1.29", "1.30")
	regenerate(t, with)
	regenerate(t, without)
	requireRemovalThenReAdd(t, with, without, src)
}

// A switch that is off, or an approval, naming the owner or another person
// locks nobody out, and the gate admits no such switch.
func TestRenewalNamedPeopleAreNotLockedOut(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	shared := newRenewalFixture(t, base, head)
	for name, tc := range map[string]struct {
		login, raw, refusal string
	}{
		"owner as renewal":            {"airstand", switchFile(false, testFactoryLogin, "airstand"), "ending in [bot]"},
		"owner as factory":            {"airstand", switchFile(false, "airstand", testRenewLogin), "not the owner"},
		"owner in other case":         {"airstand", switchFile(false, "AirStand", "AIRSTAND"), "ending in [bot]"},
		"person as renewal":           {testPerson, switchFile(false, testFactoryLogin, testPerson), "ending in [bot]"},
		"person as factory":           {testPerson, switchFile(false, testPerson, testRenewLogin), "not the automation account"},
		"shared workflow account":     {testPerson, switchFile(false, testFactoryLogin, "github-actions[bot]"), "ending in [bot]"},
		"enabled omitted":             {testPerson, switchWithoutEnabled, "enabled is missing"},
		"same identities, switch off": {testPerson, switchFile(false, testRenewLogin, testRenewLogin), "separate renewal identity"},
	} {
		// The gate refuses to admit it.
		t.Run(name+", added", func(t *testing.T) {
			f := shared.clone(t)
			f.head = cloneTree(t, f.base)
			setFile(t, f.head, RenewalSwitchPath, tc.raw)
			requireControlRefused(t, renewalRun(t, f, testPerson, nil), tc.refusal)
		})
		if name == "enabled omitted" {
			continue
		}
		// Were it in the base all the same, the named person keeps acting as
		// a person: their renewal passes and they may remove the file.
		t.Run(name+", in base", func(t *testing.T) {
			f := shared.clone(t)
			f.bothFile(t, RenewalSwitchPath, tc.raw)
			requireRenewed(t, renewalRun(t, f.clone(t), tc.login, nil))
			removeFile(t, f.head, RenewalSwitchPath)
			r := renewalRun(t, f, tc.login, nil)
			requireClean(t, r)
		})
	}
	t.Run("another key owner as factory", func(t *testing.T) {
		f := shared.clone(t)
		f.key.pinBoth(t, f.base, f.head, "airstand", "second-owner")
		f.head = cloneTree(t, f.base)
		setFile(t, f.head, RenewalSwitchPath, switchFile(false, "second-owner", testRenewLogin))
		requireControlRefused(t, renewalRun(t, f, testPerson, func(o *Options) { o.BotLogin = "second-owner" }), "an owner is not")
	})
	// An enabled switch naming the owner is broken: automation is refused, the
	// owner is not, and the owner can put it right.
	t.Run("enabled switch naming the owner", func(t *testing.T) {
		f := shared.clone(t)
		f.both(t, nil)
		f.bothFile(t, RenewalSwitchPath, switchFile(true, "airstand", testRenewLogin))
		requireRenewalRefused(t, renewalRun(t, f.clone(t), testRenewLogin, nil), "apart from the owner")
		requireRenewalRefused(t, renewalRun(t, f.clone(t), testFactoryLogin, nil), "comes from the factory automation")
		requireRenewed(t, renewalRun(t, f.clone(t), "airstand", nil))
		repair := f.clone(t)
		repair.head = cloneTree(t, repair.base)
		setFile(t, repair.head, RenewalSwitchPath, onSwitch)
		requireClean(t, renewalRun(t, repair, "airstand", nil))
	})
	t.Run("approval naming a person as factory", func(t *testing.T) {
		f := shared.clone(t)
		f.both(t, func(r *RenewalApprovalRecord) { r.FactoryIdentity = testPerson })
		requireRenewed(t, renewalRun(t, f, testPerson, nil))
	})
}

// The switch's factory identity is refused even when the gate is configured
// with another automation login, and the renewal automation is then not
// admitted either.
func TestRenewalFactoryIdentityMismatch(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	f := newRenewalFixture(t, base, head)
	f.both(t, func(r *RenewalApprovalRecord) { r.FactoryIdentity = "other-factory" })
	f.bothFile(t, RenewalSwitchPath, switchFile(true, "other-factory", testRenewLogin))
	requireRenewalRefused(t, renewalRun(t, f.clone(t), "other-factory", nil), "comes from the factory automation")
	requireRenewalRefused(t, renewalRun(t, f.clone(t), testFactoryLogin, nil), "comes from the factory automation")
	requireRenewalRefused(t, renewalRun(t, f, testRenewLogin, nil), "not the automation account this gate is configured with")
}

// An approval never admits anything: the same unproven renewal fails with it,
// for a person and for the renewal automation.
func TestRenewalApprovalAdmitsNothing(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	f := newRenewalFixture(t, base, head)
	f.on(t)
	noSource := func(o *Options) { o.Source = nil }
	r := renewalRun(t, f.clone(t), testPerson, noSource)
	if r.Passed() {
		t.Fatal("an unproven renewal passed")
	}
	for _, c := range r.Changes {
		if c.Class == ClassLoosening && c.OK {
			t.Fatalf("admitted without proof: %+v", c)
		}
	}
	requireRenewalRefused(t, renewalRun(t, f, testRenewLogin, noSource), "admitted only when re-derived")
}

func TestRenewalApprovalRefusals(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	shared := newRenewalFixture(t, base, head)
	shared.on(t)
	stamp := func(d time.Duration) string { return gateNow.Add(d).Format(time.RFC3339) }
	day := 24 * time.Hour
	refused := func(t *testing.T, f renewalFixture, opts func(o *Options), want string) {
		t.Helper()
		r := renewalRun(t, f, testRenewLogin, opts)
		requireRenewalRefused(t, r, want)
		if len(renewalAlarms(r)) != 1 {
			t.Fatalf("alarms %v", r.Alarms)
		}
	}
	for name, tc := range map[string]struct {
		edit func(r *RenewalApprovalRecord)
		want string
	}{
		"expired":           {func(r *RenewalApprovalRecord) { r.DecidedAt, r.NotAfter = stamp(-30*day), stamp(0) }, "has expired"},
		"future":            {func(r *RenewalApprovalRecord) { r.DecidedAt = stamp(time.Hour) }, "decided in the future"},
		"revoked":           {func(r *RenewalApprovalRecord) { r.Decision = RenewalDecisionRevoke }, "is revoked"},
		"other decision":    {func(r *RenewalApprovalRecord) { r.Decision = "approved" }, "approve or revoke"},
		"too long":          {func(r *RenewalApprovalRecord) { r.NotAfter = stamp(-day + MaxRenewalApprovalLife + time.Second) }, "at most 90 days"},
		"ends before start": {func(r *RenewalApprovalRecord) { r.NotAfter = r.DecidedAt }, "at most 90 days"},
		"not an owner":      {func(r *RenewalApprovalRecord) { r.Identity = testPerson }, "is not an owner"},
		"owner as renewal":  {func(r *RenewalApprovalRecord) { r.RenewalIdentity = "airstand" }, "ending in [bot]"},
		"owner as factory":  {func(r *RenewalApprovalRecord) { r.FactoryIdentity = "airstand" }, "not the owner"},
		"class dropped":     {func(r *RenewalApprovalRecord) { r.Classes = []string{RenewalClassTimeOnly} }, "classes"},
		"class added":       {func(r *RenewalApprovalRecord) { r.Classes = append(RenewalClasses(), "reviewed") }, "classes"},
		"statement":         {func(r *RenewalApprovalRecord) { r.Statement = "approved" }, "statement"},
		"other renewal":     {func(r *RenewalApprovalRecord) { r.RenewalIdentity = "second[bot]" }, "names other identities"},
		"same identities":   {func(r *RenewalApprovalRecord) { r.FactoryIdentity = r.RenewalIdentity }, "separate renewal identity"},
		"other pins":        {func(r *RenewalApprovalRecord) { r.PinsDigest = "sha256:" + strings.Repeat("0", 64) }, "binds other pins"},
	} {
		t.Run(name, func(t *testing.T) {
			f := shared.clone(t)
			f.both(t, tc.edit)
			refused(t, f, nil, tc.want)
		})
	}
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, f renewalFixture)
		opts    func(o *Options)
		want    string
	}{
		"another key": {func(t *testing.T, f renewalFixture) {
			f.bothFile(t, RenewalApprovalPath, signRenewal(t, newApprovalKey(t), f.record(t)))
		}, nil, "not pinned"},
		"signature of another record": {func(t *testing.T, f renewalFixture) {
			raw, err := f.base.Read(RenewalApprovalPath, maxApprovalBytes)
			if err != nil {
				t.Fatal(err)
			}
			f.bothFile(t, RenewalApprovalPath, strings.Replace(string(raw), stamp(60*day), stamp(61*day), 1))
		}, nil, "does not verify"},
		"unreadable approval": {func(t *testing.T, f renewalFixture) { f.bothFile(t, RenewalApprovalPath, "{}") }, nil, "wrong schema"},
		"key removed": {func(t *testing.T, f renewalFixture) {
			newApprovalKey(t).pinBoth(t, f.base, f.head, "airstand")
		}, nil, "not pinned"},
		"key expired": {func(t *testing.T, f renewalFixture) {
			f.key.pinUntil(t, f.base, stamp(-time.Hour), "airstand")
			f.key.pinUntil(t, f.head, stamp(-time.Hour), "airstand")
		}, nil, "key has expired"},
		"no key digest":    {nil, func(o *Options) { o.ApprovalKeysDigest = "none" }, "no owner approval key digest"},
		"wrong key digest": {nil, func(o *Options) { o.ApprovalKeysDigest = "sha256:" + strings.Repeat("0", 64) }, "does not match the pinned digest"},
		"paused": {func(t *testing.T, f renewalFixture) {
			f.bothFile(t, "factory/PAUSE", "pause\n")
		}, nil, "kill switch"},
		"no pins file": {func(t *testing.T, f renewalFixture) {
			removeFile(t, f.base, RenewalPinsPath)
			removeFile(t, f.head, RenewalPinsPath)
		}, nil, "pins file cannot be read"},
		"pins file drops a class": {func(t *testing.T, f renewalFixture) {
			pins, err := ComputeRenewalPins(f.base)
			if err != nil {
				t.Fatal(err)
			}
			pins.Classes = slices.DeleteFunc(pins.Classes, func(c PinClass) bool { return c.Name == PinClassWorkflows })
			raw, err := json.Marshal(pins)
			if err != nil {
				t.Fatal(err)
			}
			f.bothFile(t, RenewalPinsPath, string(raw))
			// Even signed over exactly that file.
			f.both(t, nil)
		}, nil, "does not list exactly"},
	} {
		t.Run(name, func(t *testing.T) {
			f := shared.clone(t)
			if tc.prepare != nil {
				tc.prepare(t, f)
			}
			refused(t, f, tc.opts, tc.want)
		})
	}
	for name, raw := range map[string]string{
		"switch unreadable":      "{",
		"switch without enabled": switchWithoutEnabled,
	} {
		t.Run(name, func(t *testing.T) {
			f := shared.clone(t)
			f.bothFile(t, RenewalSwitchPath, raw)
			// Never read as off.
			requireRenewalRefused(t, renewalRun(t, f.clone(t), testFactoryLogin, nil), "comes from the factory automation")
			refused(t, f, nil, "mixed with others")
		})
	}
}

// A change of any pinned file, of any class, ends the approval until the pins
// are written and signed again, and a new file in a pinned place does too.
func TestRenewalPinnedFileChangesEndTheApproval(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	shared := newRenewalFixture(t, base, head)
	shared.on(t)
	changes := map[string]string{
		"cli/cmd/prufyx-maintainer/extra.go": "package main\n",
		"cli/internal/pinfix/new.s":          "\n",
		"cli/internal/pinfix/new.m":          "\n",
		".github/workflows/new.yml":          "name: new\n",
		"cli/vendor/x/x.go":                  "package x\n",
		"cli/scripts/new.sh":                 "#!/bin/sh\n",
		"go.work":                            "go 1.26\n",
	}
	for rel, content := range pinnedCode {
		if !strings.HasSuffix(rel, "_test.go") {
			changes[rel] = content + "\n"
		}
	}
	for rel, content := range changes {
		t.Run(rel, func(t *testing.T) {
			f := shared.clone(t)
			// The same change on both sides: it has merged into the base.
			f.bothFile(t, rel, content)
			r := renewalRun(t, f.clone(t), testRenewLogin, nil)
			requireRenewalRefused(t, r, "does not list exactly")
			if len(renewalAlarms(r)) != 1 {
				t.Fatalf("alarms %v", r.Alarms)
			}
			// Positive control: new pins signed again make it usable.
			writePins(t, f.base)
			writePins(t, f.head)
			f.both(t, nil)
			requireRenewed(t, renewalRun(t, f, testRenewLogin, nil))
		})
	}
	t.Run("executable bit", func(t *testing.T) {
		f := shared.clone(t)
		for _, tr := range []Tree{f.base, f.head} {
			if err := os.Chmod(filepath.Join(tr.Root, "scripts", "generate.sh"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		requireRenewalRefused(t, renewalRun(t, f, testRenewLogin, nil), "does not list exactly")
	})
}

func TestRenewalIdentityOnlyRenews(t *testing.T) {
	t.Parallel()
	// A new attestation next to the base's renews nothing.
	base, head := crdAttestedTrees(t, func(b map[string]any, derived []map[string]any) []map[string]any {
		return []map[string]any{b, attestationOfLine(derived, "90.2")}
	})
	f := newRenewalFixture(t, base, head)
	f.on(t)
	requireRenewalRefused(t, renewalRun(t, f, testRenewLogin, nil), "only renews")
}

func TestRenewalIdentityForeignFilesAndTrust(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	f := newRenewalFixture(t, base, head)
	f.on(t)
	setFile(t, f.head, "docs/note.md", "note\n")
	r := renewalRun(t, f.clone(t), testRenewLogin, nil)
	if c := mustCheck(t, r, checkRenewal); c.OK || r.Passed() || !strings.Contains(c.Detail, "docs/note.md") {
		t.Fatalf("foreign file: %+v", c)
	}
	// The renewal automation counts as automation for trust material.
	newApprovalKey(t).pin(t, f.head, "airstand")
	r = renewalRun(t, f, testRenewLogin, nil)
	if c := mustCheck(t, r, "trust-material"); c.OK || !strings.Contains(c.Detail, "automation account may not change") {
		t.Fatalf("trust material: %s", c.Detail)
	}
}

// The class predicate on entries a pack would not even admit.
func TestRenewalClasses(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	cls, err := Classify(DefaultLayout(), base, head)
	if err != nil {
		t.Fatal(err)
	}
	var found *Change
	for _, c := range cls.Changes {
		if c.Section == "" && c.base != nil && c.head != nil {
			found = c
			if class, why := renewalClassOf(c, gateNow); class != RenewalClassTimeOnly {
				t.Fatalf("%s: %q %s", c.RuleID, class, why)
			}
		}
	}
	if found == nil {
		t.Fatal("no renewed rule in the fixture")
	}
	stamp := func(d time.Duration) string { return gateNow.Add(d).Format(time.RFC3339) }
	otherBuild := func(ev map[string]any) {
		ev["extractor"].(map[string]any)["codeDigest"] = "sha256:" + strings.Repeat("2", 64)
	}
	set := func(field string, value any) func(ev map[string]any) {
		return func(ev map[string]any) { ev[field] = value }
	}
	// run edits the head entry (rule, then its evidence) in memory and requires
	// the class, or the reason there is none.
	run := func(name string, rule func(rule map[string]any), evidence func(ev map[string]any), wantClass, wantWhy string) {
		t.Run(name, func(t *testing.T) {
			generic := deepCopy(found.head.generic).(map[string]any)
			if rule != nil {
				rule(ruleOf(generic))
			}
			if evidence != nil {
				evidence(evidenceOf(generic))
			}
			raw, err := json.Marshal(evidenceOf(generic))
			if err != nil {
				t.Fatal(err)
			}
			edited := *found.head
			edited.generic, edited.Evidence = generic, evidenceView{}
			if err := json.Unmarshal(raw, &edited.Evidence); err != nil {
				t.Fatal(err)
			}
			c := *found
			c.head = &edited
			class, why := renewalClassOf(&c, gateNow)
			if class != wantClass || !strings.Contains(why, wantWhy) {
				t.Fatalf("class %q why %q", class, why)
			}
		})
	}
	advice := func(rule map[string]any) { rule["nextAction"] = "other" }
	run("advice", advice, nil, "", "more than the times differ")
	run("advice, new build", advice, otherBuild, "", "only a line attestation")
	run("new build of a rule", nil, otherBuild, "", "only a line attestation")
	run("sources, same build", nil, set("sources", []any{}), "", "more than the times differ")
	run("derivedAt ahead", nil, func(ev map[string]any) {
		ev["derivedAt"], ev["reviewedAt"] = stamp(time.Hour), stamp(time.Hour)
		ev["validUntil"] = stamp(40 * 24 * time.Hour)
	}, "", "ahead of the gate's clock")
	run("lease", nil, set("lease", "pinned"), "", "more than the times")
	run("other extractor", nil, func(ev map[string]any) { ev["extractor"].(map[string]any)["id"] = "other" }, "", "the extractor differs")
	run("no extractor", nil, func(ev map[string]any) { delete(ev, "extractor") }, "", "no extractor")
	run("reviewed", nil, set("basis", "reviewed"), "", "not mechanical")
	run("withdrawn", nil, set("state", "withdrawn"), "", "not active")
	run("derivedAt not later", nil, func(ev map[string]any) {
		ev["derivedAt"], ev["reviewedAt"] = stamp(-72*time.Hour), stamp(-72*time.Hour)
	}, "", "derivedAt is not later")
	run("reviewedAt apart", nil, set("reviewedAt", stamp(-2*time.Hour)), "", "reviewedAt is not derivedAt")
	run("validUntil not later", nil, set("validUntil", stamp(-72*time.Hour+30*24*time.Hour)), "", "validUntil is not later")
	run("over 90 days", nil, set("validUntil", stamp(-time.Hour+90*24*time.Hour+time.Second)), "", "within 90 days")
	run("unreadable time", nil, set("validUntil", "later"), "", "unreadable")
}

func TestRenewalControlFiles(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	shared := newRenewalFixture(t, base, head)
	day := 24 * time.Hour
	stamp := func(d time.Duration) string { return gateNow.Add(d).Format(time.RFC3339) }
	later := func(r *RenewalApprovalRecord) { r.DecidedAt = stamp(-time.Hour) }
	expired := func(r *RenewalApprovalRecord) { r.DecidedAt, r.NotAfter = stamp(-30*day), stamp(-day) }
	revoke := func(r *RenewalApprovalRecord) {
		later(r)
		r.Decision = RenewalDecisionRevoke
	}
	type step = func(t *testing.T, f renewalFixture)
	baseApproval := func(t *testing.T, f renewalFixture) { f.both(t, nil) }
	switchedOn := func(t *testing.T, f renewalFixture) { f.on(t) }
	paused := func(t *testing.T, f renewalFixture) {
		f.on(t)
		f.bothFile(t, "factory/PAUSE", "pause\n")
	}
	headApproval := func(edit func(r *RenewalApprovalRecord)) step {
		return func(t *testing.T, f renewalFixture) { f.approve(t, f.head, edit) }
	}
	headFile := func(rel, content string) step {
		return func(t *testing.T, f renewalFixture) { setFile(t, f.head, rel, content) }
	}
	headRemoves := func(rel string) step {
		return func(t *testing.T, f renewalFixture) { removeFile(t, f.head, rel) }
	}
	turnOn := headFile(RenewalSwitchPath, onSwitch)
	otherIdentity := headFile(RenewalSwitchPath, switchFile(true, testFactoryLogin, "second[bot]"))
	// run judges one change; an empty want means the whole gate passes.
	run := func(name string, prepare, change step, login, want string, edit func(o *Options)) {
		t.Run(name, func(t *testing.T) {
			f := shared.clone(t)
			if prepare != nil {
				prepare(t, f)
			}
			change(t, f)
			r := renewalRun(t, f, login, edit)
			if want == "" {
				requireClean(t, r)
				return
			}
			requireControlRefused(t, r, want)
		})
	}

	run("first approval", nil, headApproval(nil), testPerson, "", nil)
	run("add a switch that is off", nil, headFile(RenewalSwitchPath, offSwitch), testPerson, "", nil)
	run("turn on", baseApproval, turnOn, testPerson, "", nil)
	run("later approval", switchedOn, headApproval(later), testPerson, "", nil)
	run("revocation", switchedOn, headApproval(revoke), testPerson, "", nil)
	run("re-sign after expiry", func(t *testing.T, f renewalFixture) {
		f.on(t)
		f.both(t, expired)
	}, headApproval(later), testPerson, "", nil)
	run("approval in a queue run", switchedOn, headApproval(later), testPerson, "", func(o *Options) {
		o.Sender, o.HeadSHA = mergeQueueLogin, strings.Repeat("9", 40)
	})
	run("turn on without approval", nil, turnOn, testPerson, "no renewal approval", nil)
	run("turn on with the head's approval", nil, func(t *testing.T, f renewalFixture) {
		f.approve(t, f.head, nil)
		turnOn(t, f)
	}, testPerson, "no renewal approval", nil)
	run("turn on, expired", func(t *testing.T, f renewalFixture) { f.both(t, expired) }, turnOn, testPerson, "has expired", nil)
	run("turn on, revoked", func(t *testing.T, f renewalFixture) { f.both(t, revoke) }, turnOn, testPerson, "is revoked", nil)
	run("turn on, other identity", baseApproval, otherIdentity, testPerson, "other identities", nil)
	run("change identity while on", switchedOn, otherIdentity, testPerson, "other identities", nil)
	run("turn off", switchedOn, headFile(RenewalSwitchPath, offSwitch), testPerson, "never turned off", nil)
	run("delete switch", switchedOn, headRemoves(RenewalSwitchPath), testPerson, "never turned off", nil)
	run("break switch", switchedOn, headFile(RenewalSwitchPath, "{}"), testPerson, "wrong schema", nil)
	run("delete approval", baseApproval, headRemoves(RenewalApprovalPath), testPerson, "never removed", nil)
	run("older approval", baseApproval, headApproval(func(r *RenewalApprovalRecord) {
		r.DecidedAt = stamp(-2 * day)
	}), testPerson, "strictly later", nil)
	run("same time approval", baseApproval, headApproval(func(r *RenewalApprovalRecord) {
		r.NotAfter = stamp(70 * day)
	}), testPerson, "strictly later", nil)
	run("return after revocation", func(t *testing.T, f renewalFixture) { f.both(t, revoke) }, headApproval(nil), testPerson, "strictly later", nil)
	run("expired new approval", nil, headApproval(expired), testPerson, "has expired", nil)
	run("future new approval", nil, headApproval(func(r *RenewalApprovalRecord) {
		r.DecidedAt = stamp(time.Hour)
	}), testPerson, "in the future", nil)
	run("garbage approval", baseApproval, headFile(RenewalApprovalPath, "{}"), testPerson, "wrong schema", nil)
	run("wrong key, key brought along", nil, func(t *testing.T, f renewalFixture) {
		other := newApprovalKey(t)
		other.pin(t, f.head, "airstand")
		setFile(t, f.head, RenewalApprovalPath, signRenewal(t, other, f.record(t)))
	}, testPerson, "not pinned", nil)
	run("unreadable base approval", func(t *testing.T, f renewalFixture) {
		setFile(t, f.base, RenewalApprovalPath, "{}")
	}, headApproval(later), testPerson, "unreadable", nil)
	run("unexpected file", nil, headFile(RenewalDir+"/other.json", "{}"), testPerson, "unexpected file", nil)
	run("other spelling", nil, headFile("cli/knowledge/Renewal/switch.json", onSwitch), testPerson, "unexpected file", nil)
	run("file where the directory belongs", nil, headFile(RenewalDir, "{}"), testPerson, "unexpected file", nil)
	run("file in another spelling of the directory", nil, headFile("cli/knowledge/RENEWAL", "{}"), testPerson, "unexpected file", nil)
	run("directory replaced by a file", switchedOn, func(t *testing.T, f renewalFixture) {
		if err := os.RemoveAll(filepath.Join(f.head.Root, filepath.FromSlash(RenewalDir))); err != nil {
			t.Fatal(err)
		}
		setFile(t, f.head, RenewalDir, "{}")
	}, testPerson, RenewalDir+" (unexpected file)", nil)
	run("directory where the pins file belongs", nil, func(t *testing.T, f renewalFixture) {
		removeFile(t, f.head, RenewalPinsPath)
		setFile(t, f.head, RenewalPinsPath+"/x", "{}")
	}, testPerson, "unexpected file", nil)
	for name, login := range map[string]string{"factory": testFactoryLogin, "renewal automation": testRenewLogin, "another bot": "helper[bot]"} {
		run("approval by "+name, switchedOn, headApproval(later), login, "only a person", nil)
		run("pins by "+name, switchedOn, headFile(RenewalPinsPath, "{}"), login, "only a person", nil)
		run("switch by "+name, baseApproval, turnOn, login, "only a person", nil)
		run("file at the directory by "+name, nil, headFile(RenewalDir, "{}"), login, "only a person", nil)
	}
	run("unidentified", nil, headFile(RenewalPinsPath, "{}"), testPerson, "only a person", func(o *Options) { o.Commits = nil })

	// The kill switch revokes: while the switch is on only a person lifts it.
	run("factory lifts the kill switch", paused, headRemoves("factory/PAUSE"), testFactoryLogin, "only a person", nil)
	run("renewal automation lifts the kill switch", paused, headRemoves("factory/PAUSE"), testRenewLogin, "only a person", nil)
	run("person lifts the kill switch", paused, headRemoves("factory/PAUSE"), testPerson, "", nil)
}

// Neither a change of pinned code nor a new approval needs a usable approval,
// so neither locks the other out. Every run passes the whole gate.
func TestRenewalPinChangeAndReSignDoNotDeadlock(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	shared := newRenewalFixture(t, base, head)
	shared.on(t)
	newCode := pinnedCode["cli/internal/pinfix/pinfix.go"] + "\n// changed\n"
	t.Run("pinned code with new pins", func(t *testing.T) {
		f := shared.clone(t)
		setFile(t, f.head, "cli/internal/pinfix/pinfix.go", newCode)
		writePins(t, f.head)
		requireClean(t, renewalRun(t, f, testPerson, nil))
	})
	t.Run("pinned gate file under its own approval", func(t *testing.T) {
		f := shared.clone(t)
		setFile(t, f.head, "scripts/generate.sh", "#!/bin/sh\necho\n")
		writePins(t, f.head)
		subject, _, err := GatePathsApprovalSubject(DefaultLayout(), f.base, f.head, "pr-5")
		if err != nil {
			t.Fatal(err)
		}
		signed := f.key.sign(t, ApprovalRecord{
			BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-5",
			DecidedAt: gateNow.Add(-time.Hour).Format(time.RFC3339), Decision: ApprovalDecisionApprove, Identity: "airstand",
			Pack: GatePathsPack, RuleID: "pr-5", Subject: ApprovalSubjectGatePaths, Scope: GatePathsScope,
		})
		setFile(t, f.head, gatePathsApprovalPath(DefaultLayout(), "pr-5"), string(signed))
		requireClean(t, renewalRun(t, f, testPerson, func(o *Options) { o.CandidateID = "pr-5" }))
	})
	t.Run("re-sign while the base pins are stale", func(t *testing.T) {
		f := shared.clone(t)
		f.bothFile(t, "cli/internal/pinfix/pinfix.go", newCode)
		f.approve(t, f.head, func(r *RenewalApprovalRecord) { r.DecidedAt = gateNow.Add(-time.Hour).Format(time.RFC3339) })
		requireClean(t, renewalRun(t, f, testPerson, nil))
	})
}

func TestRenewalAlarmTwentyOneDaysAhead(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	shared := newRenewalFixture(t, base, head)
	shared.on(t)
	day := 24 * time.Hour
	stamp := func(d time.Duration) string { return gateNow.Add(d).Format(time.RFC3339) }
	ends := func(d time.Duration) func(t *testing.T, f renewalFixture) {
		return func(t *testing.T, f renewalFixture) {
			f.both(t, func(r *RenewalApprovalRecord) { r.NotAfter = stamp(d) })
		}
	}
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, f renewalFixture)
		want    string
	}{
		"60 days": {nil, ""},
		"22 days": {ends(22 * day), ""},
		"21 days": {ends(21 * day), "in 21 days"},
		"1 hour":  {ends(time.Hour), "in 0 days"},
		"expired": {ends(-time.Hour), "has expired"},
		"key ends first": {func(t *testing.T, f renewalFixture) {
			f.key.pinUntil(t, f.base, stamp(10*day), "airstand")
			f.key.pinUntil(t, f.head, stamp(10*day), "airstand")
		}, "in 10 days"},
		"switch off": {func(t *testing.T, f renewalFixture) {
			ends(-time.Hour)(t, f)
			f.bothFile(t, RenewalSwitchPath, offSwitch)
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := shared.clone(t)
			if tc.prepare != nil {
				tc.prepare(t, f)
			}
			// The scheduled run: no author and nothing changes. An alarm alone
			// fails nothing.
			f.head = cloneTree(t, f.base)
			r := renewalRun(t, f, "", nil)
			requireClean(t, r)
			alarms := renewalAlarms(r)
			switch {
			case tc.want == "" && len(alarms) != 0:
				t.Fatalf("alarms %v", alarms)
			case tc.want != "" && (len(alarms) != 1 || !strings.Contains(alarms[0], tc.want)):
				t.Fatalf("alarms %v, want %q", alarms, tc.want)
			}
		})
	}
}

// The day's count covers the factory and the renewal automation the history's
// switch and approval name, and never the owner.
func TestRenewalDailyCountCoversBothIdentities(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	work, _ := trees(t)
	gitIn(t, work.Root, "init", "-q")
	root := commitAll(t, work.Root, "base")
	ids := readPack(t, work, cncfRulesPath).activeReviewed()
	loosen := func(from, to int) {
		editPack(t, work, cncfRulesPath, func(p *packDoc) {
			for _, id := range ids[from:to] {
				ruleOf(p.find(t, id))["nextAction"] = "Changed."
			}
		})
	}
	setFile(t, work, RenewalSwitchPath, onSwitch)
	switched := commitAll(t, work.Root, "switch on")
	loosen(0, 2)
	renewalTwo := commitAll(t, work.Root, "renewal loosens two")
	loosen(2, 5)
	factoryThree := commitAll(t, work.Root, "factory loosens three")
	loosen(5, 9)
	personFour := commitAll(t, work.Root, "person loosens four")
	gitDir := filepath.Join(work.Root, ".git")
	str := func(s string) *string { return &s }
	count := func(bot string, list ...DailyCommit) (int, error) {
		return DailyCount(t.Context(), DefaultLayout(), gitDir, list, bot)
	}
	list := []DailyCommit{
		{SHA: switched, Parent: &root, Author: str(testPerson)},
		{SHA: renewalTwo, Parent: &switched, Author: str(testRenewLogin)},
		{SHA: factoryThree, Parent: &renewalTwo, Author: str(testFactoryLogin)},
		{SHA: personFour, Parent: &factoryThree, Author: str("airstand")},
	}
	// Whatever login the caller names, both identities count.
	for _, bot := range []string{testFactoryLogin, "configured-elsewhere"} {
		if n, err := count(bot, list...); err != nil || n != 5 {
			t.Fatalf("%s: count %d err %v, want 5", bot, n, err)
		}
	}
	// An approval names the renewal automation too.
	removeFile(t, work, RenewalSwitchPath)
	record := RenewalApprovalRecord{FactoryIdentity: testFactoryLogin, RenewalIdentity: "second[bot]"}
	setFile(t, work, RenewalApprovalPath, signRenewal(t, newApprovalKey(t), record))
	named := commitAll(t, work.Root, "approval only")
	loosen(9, 10)
	secondOne := commitAll(t, work.Root, "second loosens one")
	if n, err := count(testFactoryLogin, DailyCommit{SHA: secondOne, Parent: &named, Author: str("second[bot]")}); err != nil || n != 1 {
		t.Fatalf("approval identity: count %d err %v, want 1", n, err)
	}
	// A switch that is off and names the owner does not make the owner count.
	setFile(t, work, RenewalSwitchPath, switchFile(false, "airstand", "airstand"))
	offNamed := commitAll(t, work.Root, "off, naming the owner")
	loosen(10, 11)
	ownerOne := commitAll(t, work.Root, "owner loosens one")
	if n, err := count(testFactoryLogin, DailyCommit{SHA: ownerOne, Parent: &offNamed, Author: str("airstand")}); err != nil || n != 0 {
		t.Fatalf("owner: count %d err %v, want 0", n, err)
	}
	// An unreadable switch in the history gives no count, never a smaller one.
	setFile(t, work, RenewalSwitchPath, "{}")
	broken := commitAll(t, work.Root, "broken")
	if n, err := count(testFactoryLogin, DailyCommit{SHA: broken, Parent: &ownerOne, Author: str(testPerson)}); err == nil {
		t.Fatalf("count %d, want an error", n)
	}
}

func TestRenewalPinsOfThisRepository(t *testing.T) {
	t.Parallel()
	pins, err := ComputeRenewalPins(Tree{Root: repoRoot})
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]string{}
	for _, c := range pins.Classes {
		for _, f := range c.Files {
			have[f.Path] = c.Name
		}
	}
	for _, dir := range []string{
		"cli/cmd/prufyx-maintainer", "cli/internal/maintainer/knowledgegate", "cli/internal/extract", "cli/internal/extract/extractcli",
		"cli/internal/extract/extractpack", "cli/internal/constraintengine", "cli/internal/lineattest", "cli/internal/maintainer/rulecheck",
		"cli/internal/cncfcheck", "cli/internal/projectcheck", "cli/internal/servedlists", "cli/internal/maintainer/factorymirror",
	} {
		found := false
		for p, class := range have {
			found = found || class == PinClassClosure && strings.HasPrefix(p, dir+"/")
		}
		if !found {
			t.Errorf("%s is not in the closure", dir)
		}
	}
	for p, class := range map[string]string{
		"cli/go.mod": PinClassModule, "cli/vendor/modules.txt": PinClassVendor, ".github/workflows/knowledge-gate.yml": PinClassWorkflows,
		"scripts/readme-coverage.sh":                          PinClassScripts,
		"cli/internal/cncfcheck/data/landscape-projects.json": PinClassClosure, "cli/internal/maintainer/knowledgegate/renewal_gate.go": PinClassClosure,
	} {
		if have[p] != class {
			t.Errorf("%s is in class %q, want %q", p, have[p], class)
		}
	}
	for p := range renewalOutputs {
		if _, ok := have[p]; ok {
			t.Errorf("%s is pinned although a renewal writes it", p)
		}
	}
	for _, g := range DefaultLayout().Generated {
		if have[g.JSONPath] != "" || have[g.MarkdownPath] != "" {
			t.Errorf("%s is pinned although a renewal writes it", g.JSONPath)
		}
	}
}

func TestRenewalPinsFailClosed(t *testing.T) {
	t.Parallel()
	build := func(t *testing.T) Tree {
		tr := Tree{Root: t.TempDir()}
		for rel, content := range pinnedCode {
			setFile(t, tr, rel, content)
		}
		return tr
	}
	if _, err := ComputeRenewalPins(build(t)); err != nil {
		t.Fatal(err)
	}
	link := func(target string, parts ...string) func(t *testing.T, tr Tree) {
		return func(t *testing.T, tr Tree) {
			if err := os.Symlink(target, filepath.Join(append([]string{tr.Root}, parts...)...)); err != nil {
				t.Fatal(err)
			}
		}
	}
	remove := func(rel string) func(t *testing.T, tr Tree) {
		return func(t *testing.T, tr Tree) { removeFile(t, tr, rel) }
	}
	for name, breakIt := range map[string]func(t *testing.T, tr Tree){
		"no root package": remove("cli/cmd/prufyx-maintainer/main.go"),
		"missing package": remove("cli/internal/pinfix/deeper/d.go"),
		"missing embed":   remove("cli/internal/pinfix/table.txt"),
		"no workflows":    remove(".github/workflows/pinned.yml"),
		"no scripts":      remove("scripts/generate.sh"),
		"no vendor":       remove("cli/vendor/modules.txt"),
		"no go.sum":       remove("cli/go.sum"),
		"unparsable go": func(t *testing.T, tr Tree) {
			setFile(t, tr, "cli/internal/pinfix/deeper/d.go", "not go")
		},
		"linked script": link("generate.sh", "scripts", "link.sh"),
		"linked source": link("d.go", "cli", "internal", "pinfix", "deeper", "e.go"),
	} {
		t.Run(name, func(t *testing.T) {
			tr := build(t)
			breakIt(t, tr)
			if _, err := ComputeRenewalPins(tr); err == nil {
				t.Fatal("pins computed")
			}
		})
	}
}

// The pins command writes exactly what the gate computes, never over an
// existing file, and fails on a tree it cannot pin.
func TestRenewalPinsCommand(t *testing.T) {
	t.Parallel()
	tr := Tree{Root: t.TempDir()}
	for rel, content := range pinnedCode {
		setFile(t, tr, rel, content)
	}
	out := filepath.Join(t.TempDir(), "pins.json")
	if code, text := runCLI(t, "renewal-pins", "--tree", tr.Root, "--out", out); code != 0 {
		t.Fatalf("exit %d %s", code, text)
	}
	want, err := RenderRenewalPins(tr)
	if err != nil {
		t.Fatal(err)
	}
	have, err := os.ReadFile(out)
	if err != nil || string(have) != string(want) {
		t.Fatalf("pins differ: %v", err)
	}
	for name, args := range map[string][]string{
		"existing file": {"--tree", tr.Root, "--out", out},
		"no tree":       {"--out", out + ".2"},
		"empty tree":    {"--tree", t.TempDir()},
		"extra word":    {"--tree", tr.Root, "more"},
	} {
		if code, _ := runCLI(t, append([]string{"renewal-pins"}, args...)...); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}
