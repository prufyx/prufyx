// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

const (
	graceTo2 = "00000000000000000000000000000000000a1200"
	graceTo3 = "00000000000000000000000000000000000a1300"
)

// releaseUpstream sets the fixture upstream's tags: tag names to commits. Every
// commit after obTo gets the fixture's CRD.
func releaseUpstream(t *testing.T, f *onboardingFixture, tags map[string]string) {
	t.Helper()
	raw, err := json.Marshal(tags)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(f.upstream, filepath.FromSlash(obRepo), "tags.json"), raw)
	for _, c := range tags {
		if c != obFrom && c != obTo {
			writeUpstream(t, f.upstream, c, obCRD, obCRDDoc(obGroup, "v1"))
		}
	}
}

func oneNewerLine(t *testing.T, f *onboardingFixture) {
	releaseUpstream(t, f, map[string]string{"v1.0.0": obFrom, "v1.1.0": obTo, "v1.2.0": graceTo2})
}

func withGrace(o *Options) { o.SignedPairGrace = true }

func signedFixture(t *testing.T) *onboardingFixture {
	t.Helper()
	f := newOnboardingFixture(t)
	f.sign(t, f.record(t))
	return f
}

func requireNoGrace(t *testing.T, r *Report) {
	t.Helper()
	if len(r.SignedPairGrace) != 0 {
		t.Fatalf("grace reported: %+v", r.SignedPairGrace)
	}
	for _, a := range r.Alarms {
		if strings.Contains(a, "newer pair not checked") {
			t.Fatalf("grace alarm: %s", a)
		}
	}
}

func requireGraceReported(t *testing.T, r *Report) {
	t.Helper()
	c, ok := check(r, CheckOnboarding)
	if !ok {
		t.Fatal("no onboarding check")
	}
	for _, want := range []string{obSlug, "signed pair v1.0.0 -> v1.1.0", "newer pair v1.1.0 -> v1.2.0", "newer pair not checked"} {
		if !strings.Contains(c.Detail, want) {
			t.Fatalf("check detail lacks %q: %s", want, c.Detail)
		}
	}
	want := SignedPairGraceUse{
		Project: obSlug,
		Signed:  OnboardingPair{FromTag: "v1.0.0", FromCommit: obFrom, ToTag: "v1.1.0", ToCommit: obTo},
		Newer:   OnboardingPair{FromTag: "v1.1.0", FromCommit: obTo, ToTag: "v1.2.0", ToCommit: graceTo2},
		Status:  "newer pair not checked",
	}
	if len(r.SignedPairGrace) != 1 || r.SignedPairGrace[0] != want {
		t.Fatalf("report %+v, want %+v", r.SignedPairGrace, want)
	}
	raw, err := json.Marshal(r)
	if err != nil || !bytes.Contains(raw, []byte(`"signedPairGrace"`)) {
		t.Fatalf("JSON report: %v %s", err, raw)
	}
	doc := NewAlarmsDocument(r)
	for _, a := range doc.Alarms {
		if a.Kind == AlarmSignedPairGrace && strings.Contains(a.Detail, obSlug) && strings.Contains(a.Detail, "v1.1.0 -> v1.2.0") &&
			strings.Contains(a.Detail, "v1.0.0 -> v1.1.0") && strings.Contains(a.Detail, "newer pair not checked") {
			return
		}
	}
	t.Fatalf("no grace alarm: %+v", doc.Alarms)
}

func TestSignedPairNewestPassesWithoutUsingTheGrace(t *testing.T) {
	t.Parallel()
	r := signedFixture(t).gateWith(t, withGrace)
	requirePass(t, r)
	requireNoGrace(t, r)
}

func TestSignedPairOneNewerLineStrictRefuses(t *testing.T) {
	t.Parallel()
	f := signedFixture(t)
	oneNewerLine(t, f)
	r := f.gate(t)
	requireFail(t, r, "not the pair the proposal was made on")
	requireNoGrace(t, r)
}

func TestSignedPairOneNewerLineGracePasses(t *testing.T) {
	t.Parallel()
	f := signedFixture(t)
	oneNewerLine(t, f)
	r := f.gateWith(t, withGrace)
	requirePass(t, r)
	requireGraceReported(t, r)
}

// The signed review summary is byte for byte what it is without the newer
// release: O7 holds and nothing about the grace is in it.
func TestSignedPairGraceIsNotInTheSignedSummary(t *testing.T) {
	t.Parallel()
	f := signedFixture(t)
	before := f.gate(t)
	requirePass(t, before)
	oneNewerLine(t, f)
	r := f.gateWith(t, withGrace)
	requirePass(t, r)
	requireGraceReported(t, r)
	if want, got := before.onboarding.summary, r.onboarding.summary; want == "" || got != want {
		t.Fatalf("summary with the grace:\n%q\nwithout the newer release:\n%q", got, want)
	}
}

func TestSignedPairTwoNewerLinesRefuse(t *testing.T) {
	t.Parallel()
	for name, grace := range map[string]bool{"strict": false, "grace": true} {
		t.Run(name, func(t *testing.T) {
			f := signedFixture(t)
			releaseUpstream(t, f, map[string]string{"v1.0.0": obFrom, "v1.1.0": obTo, "v1.2.0": graceTo2, "v1.3.0": graceTo3})
			r := f.gateWith(t, func(o *Options) { o.SignedPairGrace = grace })
			requireFail(t, r, "not the pair the proposal was made on")
			requireNoGrace(t, r)
		})
	}
}

// Each of the four signed values has to match the extractor's own list.
func TestSignedPairGraceNeedsAllFourSignedValues(t *testing.T) {
	t.Parallel()
	other := "00000000000000000000000000000000000a1999"
	for name, tags := range map[string]map[string]string{
		"the later tag moved":     {"v1.0.0": obFrom, "v1.1.0": other, "v1.2.0": graceTo2},
		"the earlier tag moved":   {"v1.0.0": other, "v1.1.0": obTo, "v1.2.0": graceTo2},
		"the later tag deleted":   {"v1.0.0": obFrom, "v1.2.0": graceTo2},
		"the earlier tag deleted": {"v1.1.0": obTo, "v1.2.0": graceTo2},
		"the later tag renamed":   {"v1.0.0": obFrom, "v1.1.1": obTo, "v1.2.0": graceTo2},
		"the earlier tag renamed": {"v1.0.1": obFrom, "v1.1.0": obTo, "v1.2.0": graceTo2},
	} {
		t.Run(name, func(t *testing.T) {
			f := signedFixture(t)
			releaseUpstream(t, f, tags)
			r := f.gateWith(t, withGrace)
			if r.Passed() {
				t.Fatal("passed")
			}
			requireFail(t, r, "O6:")
			requireNoGrace(t, r)
		})
	}
}

// Every other O6 check stays on the signed pair when the grace is used.
func TestSignedPairGraceKeepsTheOtherChecks(t *testing.T) {
	t.Parallel()
	t.Run("an unlisted scan finding", func(t *testing.T) {
		f := signedFixture(t)
		oneNewerLine(t, f)
		writeUpstream(t, f.upstream, obTo, "hack/stray-crd.yaml", obCRDDoc("stray.synthetic.example.io", "v1"))
		r := f.gateWith(t, withGrace)
		requireFail(t, r, "the scan finds")
	})
	t.Run("a group its cited file does not declare", func(t *testing.T) {
		f := newOnboardingFixture(t)
		f.blindSign(t, func() {
			f.editTable(t, func(ps []customresources.Project) []customresources.Project {
				for i := range ps {
					if ps[i].Slug == obSlug {
						ps[i].Groups[0].Name = "other.synthetic.example.io"
					}
				}
				return ps
			})
			f.draft.Projects[0].Groups = []string{"other.synthetic.example.io"}
		})
		oneNewerLine(t, f)
		r := f.gateWith(t, withGrace)
		requireFail(t, r, "does not declare it")
	})
}

// A project of kind attest keeps the newest pair, with the grace set or not.
func TestSignedPairGraceIsNotForKindAttest(t *testing.T) {
	t.Parallel()
	for name, grace := range map[string]bool{"strict": false, "grace": true} {
		t.Run(name, func(t *testing.T) {
			f := attestFixture(t, nil)
			f.sign(t, f.record(t))
			tg, _ := atPick(t)
			dir := filepath.Join(f.upstream, filepath.FromSlash(tg.Repo))
			from, to := f.draft.Projects[0].Proof.Pair.FromTag, f.draft.Projects[0].Proof.Pair.ToTag
			newerTag := tg.TagPrefixes[0] + "99.0.0"
			raw, err := json.Marshal(map[string]string{from: atFrom, to: atTo, newerTag: graceTo2})
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "tags.json"), raw)
			group := f.draft.Projects[0].Groups[0]
			writeFile(t, filepath.Join(dir, "commits", graceTo2, filepath.FromSlash(tg.Paths[0].Path), group+"_widgets-crd.yaml"), []byte(obCRDDoc(group, "v1beta1")))
			r := f.gateWith(t, func(o *Options) { o.SignedPairGrace = grace })
			requireFail(t, r, "not the pair the proposal was made on")
			requireNoGrace(t, r)
		})
	}
}

// The content-bound path has its own dry-run loop.
func TestSignedPairGraceContentBound(t *testing.T) {
	t.Parallel()
	t.Run("strict refuses", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		oneNewerLine(t, f)
		r := f.gateContent(t, f.base, f.head)
		requireFail(t, r, "not the pair the proposal was made on")
		requireNoGrace(t, r)
	})
	t.Run("grace passes", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		oneNewerLine(t, f)
		r := f.gateContent(t, f.base, f.head, withGrace)
		requirePass(t, r)
		requireGraceReported(t, r)
	})
}

// The pre-key admission is strict whatever the options say.
func TestSignedPairGraceNeverAtAdmission(t *testing.T) {
	t.Parallel()
	a := newAdmissionFixture(t, nil)
	oneNewerLine(t, a.f)
	opts := a.opts
	opts.SignedPairGrace = true
	_, err := prepareBotAdmission(context.Background(), opts, a.keys, a.env.Record, a.env.binding.Export, a.env.KeyID)
	if err == nil || !strings.Contains(err.Error(), "pre-key dry run") || !strings.Contains(err.Error(), "not the pair the proposal was made on") {
		t.Fatalf("admission with one newer line: %v", err)
	}
}

// The draft dry run takes no options: it is strict.
func TestSignedPairGraceNeverInTheDraftDryRun(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	oneNewerLine(t, f)
	got, err := draftDryRun(t, f, f.draft, f.src)
	if err != nil || len(got) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	if got[0].DryRunPassed || !strings.Contains(got[0].Reason, "not the pair the proposal was made on") {
		t.Fatalf("draft dry run with one newer line: %+v", got[0])
	}
}

func TestPairRuleZeroValueIsStrict(t *testing.T) {
	t.Parallel()
	var rule pairRule
	if rule != pairNewestOnly || (Options{}).pairRule() != pairNewestOnly {
		t.Fatal("strict is not the zero value")
	}
	if maxNewerPairs != 1 {
		t.Fatalf("maxNewerPairs %d", maxNewerPairs)
	}
}

// The exact-pair rule, on the extractor's list alone.
func TestChoosePair(t *testing.T) {
	t.Parallel()
	pair := func(from, to string) extract.VersionPair {
		return extract.VersionPair{From: from, FromTag: "v" + from, FromCommit: "c" + from, To: to, ToTag: "v" + to, ToCommit: "c" + to}
	}
	a, b, c, d := pair("1.0.0", "1.1.0"), pair("1.1.0", "1.2.0"), pair("1.2.0", "1.10.0"), pair("1.10.0", "2.0.0")
	signed := func(p extract.VersionPair) OnboardingPair {
		return OnboardingPair{FromTag: p.FromTag, FromCommit: p.FromCommit, ToTag: p.ToTag, ToCommit: p.ToCommit}
	}
	altered := func(edit func(*OnboardingPair)) OnboardingPair {
		s := signed(b)
		edit(&s)
		return s
	}
	for name, tc := range map[string]struct {
		pairs  []extract.VersionPair
		signed OnboardingPair
		rule   pairRule
		chosen extract.VersionPair
		newer  *extract.VersionPair
	}{
		"strict ignores the signed pair":    {[]extract.VersionPair{a, b, c}, signed(b), pairNewestOnly, c, nil},
		"the signed pair is the newest":     {[]extract.VersionPair{a, b}, signed(b), pairSignedOneNewer, b, nil},
		"one newer":                         {[]extract.VersionPair{c, a, b}, signed(b), pairSignedOneNewer, b, &c},
		"two newer":                         {[]extract.VersionPair{a, b, c, d}, signed(b), pairSignedOneNewer, d, nil},
		"the signed pair is not listed":     {[]extract.VersionPair{a, c}, signed(b), pairSignedOneNewer, c, nil},
		"another from tag":                  {[]extract.VersionPair{a, b, c}, altered(func(s *OnboardingPair) { s.FromTag = "x" }), pairSignedOneNewer, c, nil},
		"another from commit":               {[]extract.VersionPair{a, b, c}, altered(func(s *OnboardingPair) { s.FromCommit = "x" }), pairSignedOneNewer, c, nil},
		"another to tag":                    {[]extract.VersionPair{a, b, c}, altered(func(s *OnboardingPair) { s.ToTag = "x" }), pairSignedOneNewer, c, nil},
		"another to commit":                 {[]extract.VersionPair{a, b, c}, altered(func(s *OnboardingPair) { s.ToCommit = "x" }), pairSignedOneNewer, c, nil},
		"an unknown rule is the newest one": {[]extract.VersionPair{a, b, c}, signed(b), pairRule(7), c, nil},
	} {
		chosen, newer, ok := choosePair(tc.pairs, tc.signed, tc.rule)
		if !ok || chosen != tc.chosen || (newer == nil) != (tc.newer == nil) || (newer != nil && *newer != *tc.newer) {
			t.Fatalf("%s: chosen %+v newer %+v", name, chosen, newer)
		}
	}
	if _, _, ok := choosePair(nil, signed(a), pairSignedOneNewer); ok {
		t.Fatal("a pair chosen from none")
	}
}

// Only "gate verify" sets the grace, with its own flag.
func TestSignedPairGraceFlag(t *testing.T) {
	t.Parallel()
	f := signedFixture(t)
	args := []string{"verify", "--base", f.base.Root, "--head", f.head.Root, "--now", rfc(gateNow)}
	if code, out := runCLI(t, append(args, "--signed-pair-grace")...); code == 2 {
		t.Fatalf("the flag is refused: %s", out)
	}
	if code, out := runCLI(t, append(args, "--signed-pair-grace=2")...); code != 2 {
		t.Fatalf("a value that is not a boolean was taken: %d %s", code, out)
	}
}
