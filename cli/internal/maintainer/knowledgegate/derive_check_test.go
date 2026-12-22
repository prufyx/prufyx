// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

// Derives listed projects again from their pinned public sources and compares
// the result with what is published. The list is a file of lines
// "<project> <from> <to>" named by DERIVE_LIST (an absolute path); DERIVE_PART
// picks one part of four lines, counted from 1. One result line is printed per
// project: MATCHES, DIFFERS or NOT DERIVABLE with the reason.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/extract/extractcli"
)

const (
	deriveMatches  = "MATCHES"
	deriveDiffers  = "DIFFERS"
	deriveNot      = "NOT DERIVABLE"
	derivePartSize = 4
	deriveRoot     = "../../../.."
	// Four projects of this length fit in one test run of 14 minutes.
	deriveLimit = 200 * time.Second
)

var deriveLineRE = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*)[ \t]+([0-9A-Za-z][0-9A-Za-z.+-]*)[ \t]+([0-9A-Za-z][0-9A-Za-z.+-]*)$`)

type deriveItem struct{ slug, from, to, bad string }

func parseDeriveList(raw string) []deriveItem {
	var out []deriveItem
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		m := deriveLineRE.FindStringSubmatch(l)
		if m == nil {
			out = append(out, deriveItem{slug: "?", from: "?", to: "?", bad: "the input line is not \"<project> <from> <to>\""})
			continue
		}
		out = append(out, deriveItem{slug: m[1], from: m[2], to: m[3]})
	}
	return out
}

func derivePartOf(items []deriveItem, part string) ([]deriveItem, int, error) {
	parts := (len(items) + derivePartSize - 1) / derivePartSize
	n, err := strconv.Atoi(part)
	if err != nil || n < 1 || n > parts {
		return nil, parts, fmt.Errorf("DERIVE_PART %q: the list has %d projects, parts 1 to %d", part, len(items), parts)
	}
	lo := (n - 1) * derivePartSize
	return items[lo:min(lo+derivePartSize, len(items))], parts, nil
}

// deriveOutcome is everything a verdict is made of.
type deriveOutcome struct {
	compared []string // what was derived and found equal
	differs  []string
	unread   []string // what could not be derived
	hand     []string // published rules of the pair that no extractor derives
}

// verdict gives MATCHES only when something was compared and nothing differs,
// failed or was left without a derivation.
func (o deriveOutcome) verdict() (string, string) {
	switch {
	case len(o.differs) > 0:
		return deriveDiffers, strings.Join(o.differs, "; ")
	case len(o.unread) > 0:
		return deriveNot, strings.Join(o.unread, "; ")
	case len(o.hand) > 0:
		done := "nothing"
		if len(o.compared) > 0 {
			done = strings.Join(o.compared, "; ")
		}
		return deriveNot, fmt.Sprintf("%d hand-written rule(s) of this pair have no derivation (%s); compared equal: %s", len(o.hand), strings.Join(o.hand, ", "), done)
	case len(o.compared) == 0:
		return deriveNot, "nothing was compared"
	}
	return deriveMatches, strings.Join(o.compared, "; ")
}

// recordView is one side of the comparison of a recorded project.
type recordView struct {
	tags   [4]string // from tag, from commit, to tag, to commit
	scan   []string
	groups []string
}

// recordDifferences names what differs between the published side and the
// derived side.
func recordDifferences(published, derived recordView) []string {
	var out []string
	if published.tags != derived.tags {
		out = append(out, fmt.Sprintf("pair published %v derived %v", published.tags, derived.tags))
	}
	if d := onlyIn(derived.scan, published.scan); len(d) > 0 {
		out = append(out, fmt.Sprintf("%d scan finding(s) not listed, first %s", len(d), d[0]))
	}
	if d := onlyIn(published.scan, derived.scan); len(d) > 0 {
		out = append(out, fmt.Sprintf("%d listed scan finding(s) not derived, first %s", len(d), d[0]))
	}
	if d := onlyIn(derived.groups, published.groups); len(d) > 0 {
		out = append(out, "groups derived and not published: "+strings.Join(d, ", "))
	}
	if d := onlyIn(published.groups, derived.groups); len(d) > 0 {
		out = append(out, "groups published and not derived: "+strings.Join(d, ", "))
	}
	return out
}

// onlyIn returns the distinct values of a that b does not hold, sorted.
func onlyIn(a, b []string) []string {
	has := map[string]bool{}
	for _, x := range b {
		has[x] = true
	}
	var out []string
	for _, x := range a {
		if !has[x] {
			has[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func sameVersion(a, b string) bool {
	return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v")
}

// inBounds reports whether v may lie in the bounds; an unknown bound counts
// as covering, so that the rule is never left out.
func inBounds(v string, bounds map[string]string) bool {
	v = strings.TrimPrefix(v, "v")
	for k, b := range bounds {
		c := compareVersions(v, strings.TrimPrefix(b, "v"))
		if (k == "gte" && c < 0) || (k == "gt" && c <= 0) || (k == "lt" && c >= 0) || (k == "lte" && c > 0) {
			return false
		}
	}
	return true
}

type deriveShape struct {
	Subject struct {
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"subject"`
	Range *struct {
		From map[string]string `json:"from"`
		To   map[string]string `json:"to"`
	} `json:"range"`
}

// coversPair reports whether a pack entry speaks about the pair. An entry it
// cannot read counts as speaking about it.
func coversPair(raw []byte, from, to string) bool {
	var doc struct {
		deriveShape
		Rule *deriveShape `json:"rule"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return true
	}
	s := doc.deriveShape
	if doc.Rule != nil {
		s = *doc.Rule
	}
	if s.Subject.From != "" && s.Subject.To != "" && sameVersion(s.Subject.From, from) && sameVersion(s.Subject.To, to) {
		return true
	}
	if s.Range != nil {
		return inBounds(from, s.Range.From) && inBounds(to, s.Range.To)
	}
	return s.Subject.From == "" || s.Subject.To == ""
}

type derivePlan struct {
	record  *OnboardingProject
	target  crdversions.Target
	row     customresources.Project
	changes []*Change
	hand    []string
}

// planDerivation reads what is published for the pair. It reads no upstream.
func planDerivation(it deriveItem) (derivePlan, error) {
	var plan derivePlan
	for _, x := range crdversions.Targets {
		if x.Project == it.slug {
			plan.target = x
		}
	}
	for _, x := range customresources.Projects() {
		if x.Slug == it.slug {
			plan.row = x
		}
	}
	files, err := filepath.Glob(deriveRoot + "/cli/knowledge/onboarding/*.json")
	if err != nil || len(files) == 0 {
		return plan, errors.New("no onboarding record file is readable")
	}
	sort.Strings(files)
	otherPair := ""
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return plan, err
		}
		var doc struct {
			Record struct {
				Projects []OnboardingProject `json:"projects"`
			} `json:"record"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return plan, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		for _, p := range doc.Record.Projects {
			if p.Slug != it.slug {
				continue
			}
			if sameVersion(p.Proof.Pair.FromTag, it.from) && sameVersion(p.Proof.Pair.ToTag, it.to) {
				q := p
				plan.record = &q
			} else {
				otherPair = p.Proof.Pair.FromTag + " -> " + p.Proof.Pair.ToTag
			}
		}
	}
	for _, spec := range DefaultLayout().Packs {
		pack, err := loadPack(Tree{Root: deriveRoot}, spec)
		if err != nil {
			return plan, err
		}
		for _, id := range pack.Order {
			e := pack.Entries[id]
			if e.Project != it.slug || e.Evidence.State != "active" || !coversPair(e.Raw, it.from, it.to) {
				continue
			}
			if string(e.effectiveBasis()) == "mechanical" {
				plan.changes = append(plan.changes, &Change{Pack: spec.Name, RuleID: id, head: e})
			} else {
				plan.hand = append(plan.hand, id)
			}
		}
		for _, id := range pack.RecordOrder {
			rec := pack.Records[id]
			if !rec.mechanical() || rec.attestation == nil || rec.attestation.Releases == nil || plan.target.Component == "" || rec.attestation.Component != plan.target.Component {
				continue
			}
			from, to := false, false
			for _, r := range rec.attestation.Releases.From {
				from = from || sameVersion(r.Version, it.from)
			}
			for _, r := range rec.attestation.Releases.To {
				to = to || sameVersion(r.Version, it.to)
			}
			if from && to {
				plan.changes = append(plan.changes, &Change{Pack: spec.Name, RuleID: id, Section: rec.Section, rhead: rec})
			}
		}
	}
	if plan.record == nil && len(plan.changes) == 0 {
		why := "no onboarding record, mechanical rule or line attestation holds this pair"
		if otherPair != "" {
			why += "; the record holds " + otherPair
		}
		if len(plan.hand) > 0 {
			why += fmt.Sprintf("; %d hand-written rule(s): %s", len(plan.hand), strings.Join(plan.hand, ", "))
		}
		return plan, errors.New(why)
	}
	if plan.record != nil && (plan.target.Project == "" || plan.row.Slug == "") {
		return plan, errors.New("the record has no target or no table row")
	}
	return plan, nil
}

// deriveReader remembers the first read that failed, for the result line.
type deriveReader struct {
	Source
	mu     sync.Mutex
	failed string
}

func (r *deriveReader) Read(repo extract.RepoRef, commit, p string) ([]byte, error) {
	b, err := r.Source.Read(repo, commit, p)
	if err != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.failed == "" {
			r.failed = p + ": " + err.Error()
		}
	}
	return b, err
}

func (r *deriveReader) firstFailure() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failed
}

type derivePair struct {
	*crdversions.Extractor
	from, to string
}

func (n *derivePair) Pairs(i extract.ReleaseIndex) []extract.VersionPair {
	var out []extract.VersionPair
	for _, p := range n.Extractor.Pairs(i) {
		if sameVersion(p.From, n.from) && sameVersion(p.To, n.to) {
			out = append(out, p)
		}
	}
	return out
}

func checkRecord(ctx context.Context, src Source, plan derivePlan, o *deriveOutcome) {
	p, want := plan.record, plan.record.Proof.Pair
	if p.Kind != OnboardingKindNew {
		o.unread = append(o.unread, "record kind "+logSafe(p.Kind)+" is not compared by this check")
		return
	}
	if len(p.Artifacts) == 0 {
		o.unread = append(o.unread, "the record names no file digest")
		return
	}
	for _, a := range p.Artifacts {
		b, err := os.ReadFile(deriveRoot + "/" + a.Path)
		if err != nil {
			o.unread = append(o.unread, "recorded file unreadable: "+a.Path)
		} else if fmt.Sprintf("sha256:%x", sha256.Sum256(b)) != a.Digest {
			o.differs = append(o.differs, "bytes differ from the recorded digest: "+a.Path)
		}
	}
	repo, err := extract.ParseRepo(plan.target.Repo)
	if err != nil {
		o.unread = append(o.unread, logSafe(err.Error()))
		return
	}
	index := customresources.NewIndex(customresources.Projects())
	ex := &derivePair{Extractor: crdversions.NewConcurrent(plan.target, 4).WithIndex(index), from: want.FromTag, to: want.ToTag}
	out, err := extract.Run(ctx, ex, crdversions.ReleaseTags(ex, src), src, extract.Options{Repo: repo, DerivedAt: time.Now().UTC().Truncate(time.Second)})
	if err != nil {
		o.unread = append(o.unread, "the derivation failed: "+logSafe(err.Error()))
		return
	}
	if len(out.Manifest.Pairs) != 1 {
		o.unread = append(o.unread, fmt.Sprintf("the target names %d such pairs", len(out.Manifest.Pairs)))
		return
	}
	pr := out.Manifest.Pairs[0]
	if pr.Status != extract.PairDerived {
		o.unread = append(o.unread, fmt.Sprintf("the pair is %s: %s", pr.Status, logSafe(pr.Reason)))
		return
	}
	var proof crdversions.PairProof
	raw, err := json.Marshal(pr.Proof)
	if err != nil || json.Unmarshal(raw, &proof) != nil || proof.Lines == nil || proof.To == nil {
		o.unread = append(o.unread, "no line scan or no inventory of the later release")
		return
	}
	published := recordView{tags: [4]string{want.FromTag, want.FromCommit, want.ToTag, want.ToCommit}}
	derived := recordView{tags: [4]string{pr.FromTag, pr.FromCommit, pr.ToTag, pr.ToCommit}}
	for _, f := range p.Proof.Scan {
		published.scan = append(published.scan, f.Class+" "+f.Path+" "+f.SHA256)
	}
	for _, line := range []crdversions.LineRecord{proof.Lines.From, proof.Lines.To} {
		for _, tag := range line.Tags {
			for _, f := range tag.ScanFindings {
				derived.scan = append(derived.scan, f.Class+" "+f.Path+" "+f.SHA256)
			}
		}
	}
	for _, g := range plan.row.Groups {
		published.groups = append(published.groups, g.Name)
	}
	for _, c := range proof.To.CRDs {
		derived.groups = append(derived.groups, c.Group)
	}
	d := recordDifferences(published, derived)
	if err := checkRowKinds(proof.To, plan.row); err != nil {
		d = append(d, err.Error())
	}
	if err := checkGroupSources(src, plan.target, plan.row, want.ToCommit); err != nil {
		d = append(d, err.Error())
	}
	o.differs = append(o.differs, d...)
	if len(d) == 0 {
		o.compared = append(o.compared, fmt.Sprintf("pair, %d scan finding(s), %d group(s), row kinds, citations, recorded file digests", len(onlyIn(published.scan, nil)), len(onlyIn(published.groups, nil))))
	}
}

func checkMechanical(ctx context.Context, src Source, plan derivePlan, o *deriveOutcome) {
	rederive(ctx, src, extractcli.Catalog(), 4, DefaultLayout(), plan.changes)
	equal := 0
	for _, c := range plan.changes {
		switch {
		case c.OK:
			equal++
		case strings.HasPrefix(c.Detail, "re-derivation failed"):
			o.unread = append(o.unread, c.RuleID+": "+logSafe(c.Detail))
		default:
			o.differs = append(o.differs, c.RuleID+": "+logSafe(c.Detail))
		}
	}
	if equal > 0 {
		o.compared = append(o.compared, fmt.Sprintf("%d mechanical rule(s) or attestation(s) byte-identical", equal))
	}
}

// deriveOne returns the verdict of one project and its reason.
func deriveOne(it deriveItem) (verdict, reason string) {
	defer func() {
		if r := recover(); r != nil {
			verdict, reason = deriveNot, logSafe(fmt.Sprintf("the check stopped: %v", r))
		}
	}()
	if it.bad != "" {
		return deriveNot, it.bad
	}
	plan, err := planDerivation(it)
	if err != nil {
		return deriveNot, logSafe(err.Error())
	}
	gh := &GitHubSource{}
	defer gh.Close()
	mark := func(repo string) {
		if parts := strings.Split(repo, "/"); len(parts) == 3 {
			gh.git().MarkListed(parts[1]) // read over anonymous git
		}
	}
	mark(plan.target.Repo)
	catalog := extractcli.Catalog()
	for _, c := range plan.changes {
		if c.head != nil && c.head.Evidence.Extractor != nil {
			mark(catalog[c.head.Evidence.Extractor.ID].Repo)
		}
	}
	src := &deriveReader{Source: gh}
	ctx, cancel := context.WithTimeout(context.Background(), deriveLimit)
	defer cancel()
	o := deriveOutcome{hand: plan.hand}
	if plan.record != nil {
		checkRecord(ctx, src, plan, &o)
	}
	if len(plan.changes) > 0 {
		checkMechanical(ctx, src, plan, &o)
	}
	verdict, reason = o.verdict()
	if f := src.firstFailure(); verdict != deriveMatches && f != "" {
		reason += " [first failed upstream read: " + logSafe(f) + "]"
	}
	return verdict, reason
}

func TestDeriveCheck(t *testing.T) {
	list := os.Getenv("DERIVE_LIST")
	if !filepath.IsAbs(list) {
		t.Fatal("DERIVE_LIST must name the list file by an absolute path")
	}
	raw, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	items, parts, err := derivePartOf(parseDeriveList(string(raw)), os.Getenv("DERIVE_PART"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("part %s of %d, %d project(s)\n", os.Getenv("DERIVE_PART"), parts, len(items))
	for _, it := range items {
		start := time.Now()
		type answer struct{ verdict, reason string }
		done := make(chan answer, 1)
		go func() {
			v, r := deriveOne(it)
			done <- answer{v, r}
		}()
		var a answer
		select {
		case a = <-done:
		case <-time.After(deriveLimit):
			a = answer{deriveNot, "over the time limit of " + deriveLimit.String()}
		}
		if len(a.reason) > 900 {
			a.reason = a.reason[:900] + " (cut)"
		}
		fmt.Printf("RESULT %s %s %s %s: %s (%ds)\n", it.slug, it.from, it.to, a.verdict, a.reason, int(time.Since(start).Seconds()))
		if a.verdict != deriveMatches {
			t.Errorf("%s: %s", it.slug, a.verdict)
		}
	}
}

// The cases below read no upstream.
func TestDeriveCheckNeverMatchesWithoutProof(t *testing.T) {
	base := recordView{tags: [4]string{"v1", "a", "v2", "b"}, scan: []string{"s"}, groups: []string{"g"}}
	if d := recordDifferences(base, base); len(d) != 0 {
		t.Fatalf("equal views differ: %v", d)
	}
	for name, change := range map[string]func(v *recordView){
		"tag":           func(v *recordView) { v.tags[3] = "c" },
		"extra finding": func(v *recordView) { v.scan = []string{"s", "t"} },
		"lost finding":  func(v *recordView) { v.scan = nil },
		"extra group":   func(v *recordView) { v.groups = []string{"g", "h"} },
		"lost group":    func(v *recordView) { v.groups = nil },
	} {
		v := base
		change(&v)
		if len(recordDifferences(base, v)) == 0 {
			t.Errorf("%s: no difference", name)
		}
	}
	for name, o := range map[string]deriveOutcome{
		"nothing":   {},
		"differs":   {compared: []string{"x"}, differs: []string{"d"}},
		"unread":    {compared: []string{"x"}, unread: []string{"u"}},
		"hand rule": {compared: []string{"x"}, hand: []string{"h"}},
	} {
		if v, _ := o.verdict(); v == deriveMatches {
			t.Errorf("%s: matches", name)
		}
	}
	for _, line := range []string{"nosuchproject 1.0.0 1.1.0", "kubevirt v0.0.1 v0.0.2", "one-field", "a b c d"} {
		if v, r := deriveOne(parseDeriveList(line)[0]); v != deriveNot {
			t.Errorf("%q: %s %s", line, v, r)
		}
	}
	for _, c := range []struct {
		items []deriveItem
		part  string
	}{{parseDeriveList("a 1 2"), "2"}, {parseDeriveList("a 1 2"), ""}, {parseDeriveList("a 1 2"), "0"}, {nil, "1"}} {
		if _, _, err := derivePartOf(c.items, c.part); err == nil {
			t.Errorf("part %q of %d accepted", c.part, len(c.items))
		}
	}
}
