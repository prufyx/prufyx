// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// historyRepo commits the CNCF pack of each tree, oldest first, into a new
// repository and names the last commit as the base.
func historyRepo(t *testing.T, versions ...Tree) *HistoryContext {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := Tree{Root: t.TempDir()}
	gitIn(t, repo.Root, "init", "-q")
	var head string
	for _, v := range versions {
		head = commitPack(t, repo, v)
	}
	return &HistoryContext{GitDir: filepath.Join(repo.Root, ".git"), BaseCommit: head}
}

func commitPack(t *testing.T, repo, version Tree) string {
	t.Helper()
	raw, err := version.Read(cncfRulesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	setFile(t, repo, cncfRulesPath, string(raw))
	return commitAll(t, repo.Root, "pack")
}

// newAttestationTrees returns a base with the line 90.1 attestation and a head
// that adds the one of line 90.2.
func newAttestationTrees(t *testing.T) (Tree, Tree) {
	t.Helper()
	return crdAttestedTrees(t, func(b map[string]any, derived []map[string]any) []map[string]any {
		return []map[string]any{b, attestationOfLine(derived, "90.2")}
	})
}

// newRuleTrees returns a head with the derived rules and both attestations and
// a base that holds neither rule, only the attestation of the quiet line.
func newRuleTrees(t *testing.T) (Tree, Tree) {
	t.Helper()
	base, head := newAttestationTrees(t)
	added := map[string]bool{}
	_, derived := argoDerivation(t, gateNow.Add(-time.Hour))
	for _, id := range attestationOfLine(derived, "90.1")["ruleIds"].([]any) {
		added[id.(string)] = true
	}
	if len(added) == 0 {
		t.Fatal("no derived rule")
	}
	editPack(t, base, cncfRulesPath, func(p *packDoc) {
		kept := p.entries[:0]
		for _, e := range p.entries {
			if !added[ruleID(e)] {
				kept = append(kept, e)
			}
		}
		p.entries = kept
		raw, err := json.Marshal([]map[string]any{attestationOfLine(derived, "90.2")})
		if err != nil {
			t.Fatal(err)
		}
		p.fields["lineAttestations"] = raw
	})
	return base, head
}

// While the switch is on, the factory automation still adds new re-derived
// rules, line attestations and served lists.
func TestRenewalFactoryAddsNewKnowledge(t *testing.T) {
	t.Parallel()
	servedSource := newServedFake(t)
	for name, tc := range map[string]struct {
		trees  func(t *testing.T) (Tree, Tree)
		source Source
	}{
		"attestation":              {newAttestationTrees, argoFixture},
		"rules and an attestation": {newRuleTrees, argoFixture},
		"served list": {func(t *testing.T) (Tree, Tree) {
			with, without := trees(t)
			servedHeadTree(t, with, servedSource, "1.29", "1.30", "1.31")
			servedHeadTree(t, without, servedSource, "1.29", "1.30")
			regenerate(t, with)
			regenerate(t, without)
			return without, with
		}, servedSource},
	} {
		t.Run(name, func(t *testing.T) {
			base, head := tc.trees(t)
			f := newRenewalFixture(t, base, head)
			f.on(t)
			history := historyRepo(t, f.base)
			r := renewalRun(t, f, testFactoryLogin, func(o *Options) { o.Source, o.History = tc.source, history })
			requireRenewed(t, r)
			for _, c := range r.Changes {
				if c.Class == ClassLoosening && (c.base != nil || c.rbase != nil) {
					t.Fatalf("the fixture changes an existing record: %+v", c)
				}
			}
		})
	}
}

func TestRenewalFactoryAdditionRefusals(t *testing.T) {
	t.Parallel()
	base, head := newAttestationTrees(t)
	shared := newRenewalFixture(t, base, head)
	shared.on(t)
	good := historyRepo(t, shared.base)
	other := strings.Repeat("9", 40)
	empty, anotherTree := t.TempDir(), historyRepo(t, shared.head)
	for name, tc := range map[string]struct {
		edit func(o *Options)
		want string
	}{
		"no history":              {func(o *Options) { o.History = nil }, "history is unavailable"},
		"no repository":           {func(o *Options) { o.History = &HistoryContext{GitDir: empty, BaseCommit: good.BaseCommit} }, "history is unavailable"},
		"unknown base commit":     {func(o *Options) { o.History = &HistoryContext{GitDir: good.GitDir, BaseCommit: other} }, "does not hold the base commit"},
		"a ref as the base":       {func(o *Options) { o.History = &HistoryContext{GitDir: good.GitDir, BaseCommit: "HEAD"} }, "history is unavailable"},
		"history of another tree": {func(o *Options) { o.History = anotherTree }, "is not the base tree's"},
		"person sender":           {func(o *Options) { o.Sender = testPerson }, "not both the factory automation"},
		"unknown sender":          {func(o *Options) { o.Sender = "" }, "not both the factory automation"},
		"person commit":           {func(o *Options) { o.Commits = commitsBy(testPerson, testFactoryLogin) }, "is not authored by"},
		"unverified commit":       {func(o *Options) { o.Commits.Commits[0].Commit.Verification.Verified = false }, "no verified signature"},
		"no commit list":          {func(o *Options) { o.Commits = nil }, "commit list was not supplied"},
		"head not last":           {func(o *Options) { o.HeadSHA = other }, "does not end at the head"},
		"behind":                  {func(o *Options) { o.Commits.BehindBy = 1 }, "not strictly ahead"},
		"merge queue":             {func(o *Options) { o.Sender, o.HeadSHA = mergeQueueLogin, other }, "main has no merge queue"},
		"not re-derived":          {func(o *Options) { o.Source = nil }, "only when re-derived"},
		"another bot account":     {func(o *Options) { o.BotLogin = "other-factory[bot]" }, "not the automation account"},
	} {
		t.Run(name, func(t *testing.T) {
			r := renewalRun(t, shared.clone(t), testFactoryLogin, func(o *Options) {
				o.History = good
				tc.edit(o)
			})
			requireRenewalRefused(t, r, tc.want)
		})
	}
}

// movedAttestationTrees returns a base whose line 90.1 attestation is what an
// earlier export stored: derived three days ago under the gate's build, and
// citing the removal where it lay before the upstream moved it. The head holds
// what the extractor derives now. Nothing else differs.
func movedAttestationTrees(t *testing.T) (Tree, Tree) {
	t.Helper()
	base, head := crdAttestedTrees(t, func(b map[string]any, _ []map[string]any) []map[string]any {
		return []map[string]any{b}
	})
	editPack(t, base, cncfRulesPath, func(p *packDoc) {
		var records []map[string]any
		if err := json.Unmarshal(p.fields["lineAttestations"], &records); err != nil || len(records) != 1 {
			t.Fatalf("the base holds %d attestations: %v", len(records), err)
		}
		ev := records[0]["evidence"].(map[string]any)
		at := gateNow.Add(-72 * time.Hour)
		ev["derivedAt"] = at.Format(time.RFC3339)
		ev["reviewedAt"] = at.Format(time.RFC3339)
		ev["validUntil"] = at.Add(30 * 24 * time.Hour).Format(time.RFC3339)
		first := ev["sources"].([]any)[0].(map[string]any)
		end, ok := first["endLine"].(float64)
		if !ok {
			t.Fatalf("the first cited span ends at %v", first["endLine"])
		}
		first["endLine"] = end + 1
		raw, err := json.Marshal(records)
		if err != nil {
			t.Fatal(err)
		}
		p.fields["lineAttestations"] = raw
	})
	return base, head
}

// With the switch on, an ordinary export of the factory automation passes as
// it does with the switch off: a line attestation that says something else
// than the base's, because the upstream moved, is no renewal and keeps its
// re-derivation proof. The same change is refused from the renewal
// automation, which only renews.
func TestRenewalFactoryOrdinaryExportPasses(t *testing.T) {
	t.Parallel()
	base, head := movedAttestationTrees(t)
	shared := newRenewalFixture(t, base, head)
	for name, prepare := range map[string]func(t *testing.T, f renewalFixture){
		"switch off": func(*testing.T, renewalFixture) {},
		"switch on":  func(t *testing.T, f renewalFixture) { f.on(t) },
	} {
		t.Run(name, func(t *testing.T) {
			f := shared.clone(t)
			prepare(t, f)
			r := renewalRun(t, f, testFactoryLogin, nil)
			requireRenewed(t, r)
			if len(r.Changes) != 1 {
				t.Fatalf("changes: %+v", r.Changes)
			}
			c := change(t, r, crdAttestationID("90.1"))
			if !c.OK || c.Proof != ProofRederived || c.rbase == nil || !containsKind(c.Kinds, KindRepin) {
				t.Fatalf("the updated attestation: %+v", c)
			}
		})
	}
	shared.on(t)
	requireRenewalRefused(t, renewalRun(t, shared, testRenewLogin, nil), "in no approved renewal class")
}

// With the switch on, an onboarding batch the factory automation proposes
// passes as it does with the switch off: the batch is signed and checked as
// before, and the pack member it moves is no renewal.
func TestRenewalFactoryOnboardingBatchPasses(t *testing.T) {
	t.Parallel()
	ob := newOnboardingFixture(t)
	ob.sign(t, ob.record(t))
	for _, tr := range []Tree{ob.base, ob.head} {
		for rel, content := range pinnedCode {
			setFile(t, tr, rel, content)
		}
		writePins(t, tr)
	}
	shared := renewalFixture{base: ob.base, head: ob.head, key: ob.key}
	run := func(t *testing.T, f renewalFixture) *Report {
		t.Helper()
		return renewalRun(t, f, testFactoryLogin, func(o *Options) { o.Source = ob.src })
	}
	for name, prepare := range map[string]func(t *testing.T, f renewalFixture){
		"switch off": func(*testing.T, renewalFixture) {},
		"switch on":  func(t *testing.T, f renewalFixture) { f.on(t) },
	} {
		t.Run(name, func(t *testing.T) {
			f := shared.clone(t)
			prepare(t, f)
			r := run(t, f)
			requireRenewed(t, r)
			if c, ok := check(r, CheckOnboarding); !ok || !c.OK {
				t.Fatalf("onboarding check %+v", c)
			}
			if len(r.Changes) != 1 || !r.Changes[0].OK || r.Changes[0].Proof != ProofOnboarding {
				t.Fatalf("changes: %+v", r.Changes)
			}
		})
	}
}

// A history that cannot be read completely admits no record.
func TestRenewalRecordHistoryFailsClosed(t *testing.T) {
	t.Parallel()
	base, head := newAttestationTrees(t)
	shared := newRenewalFixture(t, base, head)
	shared.on(t)
	run := func(t *testing.T, history *HistoryContext, want string) {
		t.Helper()
		r := renewalRun(t, shared.clone(t), testFactoryLogin, func(o *Options) { o.History = history })
		requireRenewalRefused(t, r, want)
	}
	repoOf := func(h *HistoryContext) Tree { return Tree{Root: filepath.Dir(h.GitDir)} }
	baseRaw, err := shared.base.Read(cncfRulesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("shallow", func(t *testing.T) {
		full := historyRepo(t, shared.head, shared.base)
		clone := filepath.Join(t.TempDir(), "shallow")
		gitIn(t, t.TempDir(), "clone", "-q", "--depth", "1", "file://"+repoOf(full).Root, clone)
		run(t, &HistoryContext{GitDir: filepath.Join(clone, ".git"), BaseCommit: full.BaseCommit}, "shallow")
	})
	for name, old := range map[string]string{
		"unreadable version":       "{",
		"duplicate member":         `{"lineAttestations":[],"LineAttestations":[]}`,
		"record without a scope":   `{"lineAttestations":[{"component":"pkg:github/argoproj/argo-cd","line":"90.2"}]}`,
		"section of another shape": `{"servedAPIs":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			broken := Tree{Root: t.TempDir()}
			setFile(t, broken, cncfRulesPath, old)
			h := historyRepo(t, broken, shared.base)
			run(t, h, "history is unavailable")
		})
	}
	// A record only a merged branch held, which the merge dropped, was still
	// in the history.
	t.Run("dropped by a merge", func(t *testing.T) {
		h := historyRepo(t, shared.base)
		repo := repoOf(h)
		main := strings.TrimSpace(gitIn(t, repo.Root, "rev-parse", "--abbrev-ref", "HEAD"))
		gitIn(t, repo.Root, "checkout", "-q", "-b", "side")
		commitPack(t, repo, shared.head)
		gitIn(t, repo.Root, "checkout", "-q", main)
		gitIn(t, repo.Root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "merge", "-q", "--no-ff", "-s", "ours", "-m", "merge", "side")
		merged := strings.TrimSpace(gitIn(t, repo.Root, "rev-parse", "HEAD"))
		if raw, err := os.ReadFile(filepath.Join(repo.Root, filepath.FromSlash(cncfRulesPath))); err != nil || string(raw) != string(baseRaw) {
			t.Fatalf("the merge changed the pack: %v", err)
		}
		run(t, &HistoryContext{GitDir: h.GitDir, BaseCommit: merged}, "appeared in the base history")
	})
}

// While the switch is on the factory automation renews nothing: a renewal of
// a record in force or of a lapsed one, under the same build or a new one, is
// refused. Each is still the renewal automation's (a person's, where it is in
// no class) and, before the switch, the factory automation's own.
func TestRenewalFactoryRenewsNothing(t *testing.T) {
	t.Parallel()
	const renews = "renews nothing while the renewal switch is on"
	for name, tc := range map[string]struct {
		trees func(t *testing.T) (Tree, Tree)
		who   string
	}{
		"later validUntil":      {timeOnlyTrees, testRenewLogin},
		"lapsed record":         {func(t *testing.T) (Tree, Tree) { return storedRuleTimes(t, gateNow.Add(-40*24*time.Hour)) }, testRenewLogin},
		"new build attestation": {func(t *testing.T) (Tree, Tree) { return renewalTrees(t, nil) }, testRenewLogin},
		"new build rules":       {func(t *testing.T) (Tree, Tree) { return ruleRenewalTrees(t, nil) }, testPerson},
	} {
		t.Run(name, func(t *testing.T) {
			base, head := tc.trees(t)
			f := newRenewalFixture(t, base, head)
			off := f.clone(t)
			off.bothFile(t, RenewalSwitchPath, offSwitch)
			f.on(t)
			requireRenewalRefused(t, renewalRun(t, f.clone(t), testFactoryLogin, nil), renews)
			requireRenewed(t, renewalRun(t, f.clone(t), tc.who, nil))
			requireRenewed(t, renewalRun(t, off, testFactoryLogin, nil))
		})
	}
	// What is neither an addition nor an ordinary change is refused as before.
	const only = "may only add a new rule"
	for name, tc := range map[string]struct {
		trees func(t *testing.T) (Tree, Tree)
		want  string
	}{
		"reactivation": {func(t *testing.T) (Tree, Tree) {
			base, head := timeOnlyTrees(t)
			editPack(t, base, cncfRulesPath, func(p *packDoc) {
				for _, e := range p.entries {
					if strings.HasPrefix(ruleID(e), "argo-cd.") && evidenceOf(e)["extractor"] != nil {
						evidenceOf(e)["state"] = "withdrawn"
					}
				}
			})
			return base, head
		}, "not active on both sides"},
		"removal of a rule": {func(t *testing.T) (Tree, Tree) {
			base, head := trees(t)
			id := readPack(t, head, cncfRulesPath).activeReviewed()[0]
			editPack(t, head, cncfRulesPath, func(p *packDoc) {
				kept := p.entries[:0]
				for _, e := range p.entries {
					if ruleID(e) != id {
						kept = append(kept, e)
					}
				}
				p.entries = kept
			})
			return base, head
		}, only},
	} {
		t.Run(name, func(t *testing.T) {
			base, head := tc.trees(t)
			f := newRenewalFixture(t, base, head)
			f.on(t)
			requireRenewalRefused(t, renewalRun(t, f, testFactoryLogin, nil), tc.want)
		})
	}
}

// A renewal passes its pull request run and is refused in a merge queue run,
// naming the switch-on precondition, which the documentation states.
func TestRenewalNeedsDirectMerge(t *testing.T) {
	t.Parallel()
	base, head := timeOnlyTrees(t)
	f := newRenewalFixture(t, base, head)
	f.on(t)
	requireRenewed(t, renewalRun(t, f.clone(t), testRenewLogin, nil))
	queued := renewalRun(t, f, testRenewLogin, func(o *Options) {
		o.Sender, o.HeadSHA = mergeQueueLogin, strings.Repeat("9", 40)
	})
	requireRenewalRefused(t, queued, renewalNoQueue)
	doc, err := os.ReadFile(filepath.Join(repoRoot, "cli", "docs", "renewal-approval.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "Main must have no merge queue, and automated changes are merged directly.") {
		t.Fatal("the switch-on precondition is not documented")
	}
}

// The new-build class on one attestation: each condition broken alone.
func TestRenewalNewBuildPredicate(t *testing.T) {
	t.Parallel()
	base, head := renewalTrees(t, nil)
	cls, err := Classify(DefaultLayout(), base, head)
	if err != nil {
		t.Fatal(err)
	}
	var found *Change
	for _, c := range cls.Changes {
		if c.Section == sectionAttestations && c.rbase != nil && c.rhead != nil {
			found = c
		}
	}
	if found == nil {
		t.Fatal("no renewed attestation in the fixture")
	}
	type edit func(r *record)
	generic := func(change func(g map[string]any)) edit {
		return func(r *record) { change(r.generic) }
	}
	evidence := func(r *record) map[string]any { return r.generic["evidence"].(map[string]any) }
	extractor := func(member, value string) edit {
		return func(r *record) {
			evidence(r)["extractor"].(map[string]any)[member] = value
			x := *r.Extractor
			switch member {
			case "version":
				x.Version = value
			case "codeDigest":
				x.CodeDigest = value
			case "id":
				x.ID = value
			}
			r.Extractor = &x
		}
	}
	component := func(name string) edit {
		return func(r *record) {
			a := *r.attestation
			a.Component, r.generic["component"] = name, name
			r.attestation = &a
		}
	}
	family := func(name string) edit {
		return func(r *record) {
			a := *r.attestation
			a.FactFamily, r.generic["factFamily"] = name, name
			r.attestation = &a
		}
	}
	version := found.rbase.Extractor.Version
	parsed, ok := parseExtractorVersion(version)
	if !ok || parsed[0] < 1 {
		t.Fatalf("fixture version %q", version)
	}
	// run applies the edits to copies of both sides.
	run := func(name string, onBase, onHead []edit, wantClass, wantWhy string) {
		t.Run(name, func(t *testing.T) {
			c := *found
			for _, side := range []struct {
				at    **record
				edits []edit
			}{{&c.rbase, onBase}, {&c.rhead, onHead}} {
				r := **side.at
				r.generic = deepCopy(r.generic).(map[string]any)
				for _, e := range side.edits {
					e(&r)
				}
				*side.at = &r
			}
			class, why := renewalClassOf(&c, gateNow)
			if class != wantClass || !strings.Contains(why, wantWhy) {
				t.Fatalf("class %q why %q", class, why)
			}
		})
	}
	both := func(name string, e []edit, wantClass, wantWhy string) { run(name, e, e, wantClass, wantWhy) }
	h := func(name string, e edit, wantWhy string) { run(name, nil, []edit{e}, "", wantWhy) }

	run("as derived", nil, nil, RenewalClassNewBuild, "")
	run("higher version", nil, []edit{extractor("version", "999.0.0")}, RenewalClassNewBuild, "")
	changelog := []edit{extractor("id", "changelog.listed.prometheus"), family("changelog.listed_entries")}
	both("changelog", changelog, RenewalClassNewBuild, "")
	h("lower version", extractor("version", "0.0.1"), "lower")
	for _, bad := range []string{"", "1.2", "v1.2.3", "1.2.3-rc1", "01.2.3", "1.2.3.4", "9999999999.0.0"} {
		h("unreadable version "+bad, extractor("version", bad), "numeric x.y.z")
		run("unreadable base version "+bad, []edit{extractor("version", bad)}, nil, "", "numeric x.y.z")
	}
	run("other version, same digest", nil, []edit{extractor("version", "999.0.0"), extractor("codeDigest", found.rbase.Extractor.CodeDigest)}, "", "same code digest")
	h("unreadable digest", extractor("codeDigest", "sha256:1"), "code digest is unreadable")
	h("sources", generic(func(g map[string]any) { g["evidence"].(map[string]any)["sources"] = []any{} }), "more than the extractor version")
	h("releases", generic(func(g map[string]any) { delete(g, "releases") }), "more than the extractor version")
	h("rules", generic(func(g map[string]any) { g["ruleIds"] = []any{"other"} }), "more than the extractor version")
	h("extra extractor member", generic(func(g map[string]any) {
		g["evidence"].(map[string]any)["extractor"].(map[string]any)["other"] = "x"
	}), "more than the extractor version")
	both("Kubernetes", []edit{component(kubernetesComponent)}, "", "Kubernetes")
	both("Kubernetes, other case", []edit{component("pkg:github/Kubernetes/Kubernetes")}, "", "Kubernetes")
	both("other family", []edit{family("kubernetes.removed_served_gvk")}, "", "fact family")
	both("changelog of the other family", changelog[:1], "", "fact family")
	both("attested changelog", []edit{extractor("id", "changelog.attested.prometheus")}, "", "this extractor's records")
	both("bare prefix", []edit{extractor("id", "crd.version-removal.")}, "", "this extractor's records")
	both("other extractor", []edit{extractor("id", "k8s.served-api-removal")}, "", "this extractor's records")
	both("served list", []edit{func(r *record) { r.Section, r.attestation = sectionServed, nil }}, "", "only a line attestation")
}

// Every stored extractor version of both new-build families is readable.
func TestRenewalStoredExtractorVersions(t *testing.T) {
	t.Parallel()
	raw, err := Tree{Root: repoRoot}.Read(cncfRulesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	records, _, err := loadRecords(raw)
	if err != nil {
		t.Fatal(err)
	}
	checked := map[string]int{}
	for _, r := range records {
		if r.attestation == nil || r.Extractor == nil {
			continue
		}
		for _, e := range newBuildExtractors {
			if !strings.HasPrefix(r.Extractor.ID, e.prefix) {
				continue
			}
			checked[e.prefix]++
			if _, ok := parseExtractorVersion(r.Extractor.Version); !ok || !approvalDigestRE.MatchString(r.Extractor.CodeDigest) {
				t.Errorf("%s: extractor %+v", r.Scope, *r.Extractor)
			}
			if r.attestation.FactFamily != e.family {
				t.Errorf("%s: family of %s", r.Scope, r.Extractor.ID)
			}
		}
	}
	for _, e := range newBuildExtractors {
		if checked[e.prefix] == 0 {
			t.Errorf("no stored attestation of %s", e.prefix)
		}
	}
	// The history reader finds every record the engine reads.
	seen := map[string]bool{}
	if err := addRecordIDs(raw, seen); err != nil {
		t.Fatal(err)
	}
	for id, r := range records {
		if (r.Section == sectionAttestations || r.Section == sectionServed) && !seen[id] {
			t.Errorf("%s is not found", r.Scope)
		}
	}
}

// The history flags come together and name a full commit.
func TestRenewalHistoryFlags(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	args := []string{"verify", "--base", base.Root, "--head", head.Root, "--now", gateNow.Format(time.RFC3339)}
	for name, extra := range map[string][]string{
		"directory alone": {"--history-git-dir", t.TempDir()},
		"commit alone":    {"--history-base", testHeadSHA},
		"short commit":    {"--history-git-dir", t.TempDir(), "--history-base", "0123456"},
	} {
		code, out := runCLI(t, append(append([]string{}, args...), extra...)...)
		if code != 2 || !strings.Contains(out, "--history-") {
			t.Errorf("%s: exit %d %s", name, code, out)
		}
	}
}
