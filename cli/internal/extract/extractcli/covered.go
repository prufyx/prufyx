// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/chartrun"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/supersedepred"
)

// Reason codes of a candidate the run skipped because a published rule already
// holds its id and its constraint key.
const (
	// CoveredByReviewed: the published rule is reviewed and active. A reviewed
	// rule is authoritative; it is never superseded by a mechanical rule.
	CoveredByReviewed = "ALREADY_COVERED_BY_REVIEWED"
	// AlreadyWithdrawn: the published rule is withdrawn (any basis). A
	// withdrawn rule never comes back by re-derivation.
	AlreadyWithdrawn = "ALREADY_WITHDRAWN"
)

// FileCovered is the run's note file for skipped candidates. It exists only
// when the run skipped at least one, and is listed in the manifest's outputs.
const FileCovered = "covered.json"

// CoveredSchema identifies covered.json.
const CoveredSchema = "prufyx.io/extractor-covered-notes/v1"

// CoveredNote is one skipped candidate.
type CoveredNote struct {
	Code    string `json:"code"`
	RuleID  string `json:"ruleId"`
	From    string `json:"from"`
	To      string `json:"to"`
	Message string `json:"message"`
}

type coveredDoc struct {
	Schema string        `json:"schema"`
	Notes  []CoveredNote `json:"notes"`
}

// publishedTwin is one published rule an already-covered candidate may match.
type publishedTwin struct {
	facts supersedepred.Facts
	code  string
}

// covers reports whether the published rule covers the candidate by the one
// predicate the knowledge gate uses (same project and component, identical
// rest of the rule, published members and region include the candidate's). An
// active reviewed rule covers one way. A withdrawn rule stays withdrawn only
// for an equivalent candidate, so it must cover it both ways: a withdrawn rule
// with a wider region or member set must not silence a narrower candidate.
// Anything else is not covered and keeps the rule-id-collision refusal.
func (t publishedTwin) covers(cand supersedepred.Facts) bool {
	if !t.facts.Supersedes(cand) {
		return false
	}
	if t.code == AlreadyWithdrawn {
		return cand.Supersedes(t.facts)
	}
	return true
}

// twinsIn returns rule id -> (engine constraint key, reason code) for the ids
// that the packs hold exactly once, either as a withdrawn rule of any basis or
// as an active reviewed rule. An id held in any other shape (active
// mechanical, another state, held twice, or whose rule does not decode) is
// left out, so it keeps the plain id-collision refusal.
func twinsIn(paths []string) (map[string]publishedTwin, error) {
	ok := map[string]publishedTwin{}
	bad := map[string]bool{}
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read existing rule pack: %w", err)
		}
		var doc struct {
			Entries []json.RawMessage `json:"entries"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse existing rule pack: %w", err)
		}
		for _, e := range doc.Entries {
			// The id is read on its own, so a rule that fails to decode
			// still marks its id as not skippable.
			var head struct {
				Rule struct {
					ID string `json:"id"`
				} `json:"rule"`
			}
			if err := json.Unmarshal(e, &head); err != nil || head.Rule.ID == "" {
				continue
			}
			id := head.Rule.ID
			var r struct {
				Rule struct {
					Evidence struct {
						Basis string `json:"basis"`
						State string `json:"state"`
					} `json:"evidence"`
				} `json:"rule"`
			}
			derr := json.Unmarshal(e, &r)
			var facts supersedepred.Facts
			var ferr error
			if derr == nil {
				facts, ferr = supersedepred.FactsOf(e, id)
			}
			_, seen := ok[id]
			code := ""
			switch {
			case r.Rule.Evidence.State == "withdrawn":
				code = AlreadyWithdrawn
			case r.Rule.Evidence.State == "active" && constraintengine.EffectiveBasis(r.Rule.Evidence.Basis) == constraintengine.BasisReviewed:
				code = CoveredByReviewed
			}
			if derr != nil || ferr != nil || code == "" || seen || bad[id] {
				bad[id] = true
				delete(ok, id)
				continue
			}
			ok[id] = publishedTwin{facts: facts, code: code}
		}
	}
	return ok, nil
}

// withoutCovered prepares a run's published packs for the already-covered
// guard. original are the packs as given; published is the list after
// withoutRenewable. It returns the twin ids with their constraint keys and
// reason codes, and published with those ids removed (id-only copies in a
// temporary directory, removed by cleanup). Removing an id only lets a
// candidate with that id past the id check; applyCovered then skips it when the
// constraint key is equal and refuses the run when it is not, so no id becomes
// reusable. A chart extractor is left as it is: its collision stays a hard stop.
//
// The guard sits in this package, not in the extract framework, because every
// file of the framework feeds every extractor's code digest.
func withoutCovered(ex extract.Extractor, original, published []string) (map[string]publishedTwin, []string, func(), error) {
	noop := func() {}
	// A chart extractor is refused by capability: its collision stays the
	// plain rule-id-collision stop.
	if _, chart := chartrun.Unwrap(ex); chart || len(original) == 0 {
		return nil, published, noop, nil
	}
	twins, err := twinsIn(original)
	if err != nil {
		return nil, nil, noop, err
	}
	if len(twins) == 0 {
		return nil, published, noop, nil
	}
	dir, err := os.MkdirTemp("", "prufyx-covered-")
	if err != nil {
		return nil, nil, noop, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	var out []string
	for i, p := range published {
		raw, err := os.ReadFile(p)
		if err != nil {
			cleanup()
			return nil, nil, noop, fmt.Errorf("read existing rule pack: %w", err)
		}
		var doc struct {
			Entries []struct {
				Rule struct {
					ID string `json:"id"`
				} `json:"rule"`
			} `json:"entries"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			cleanup()
			return nil, nil, noop, fmt.Errorf("parse existing rule pack: %w", err)
		}
		type idOnly struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
		}
		var keep []idOnly
		for _, e := range doc.Entries {
			if _, covered := twins[e.Rule.ID]; e.Rule.ID != "" && !covered {
				var o idOnly
				o.Rule.ID = e.Rule.ID
				keep = append(keep, o)
			}
		}
		b, err := json.Marshal(map[string]any{"entries": keep})
		if err != nil {
			cleanup()
			return nil, nil, noop, err
		}
		q := filepath.Join(dir, fmt.Sprintf("pack-%d.json", i))
		if err := os.WriteFile(q, b, 0o600); err != nil {
			cleanup()
			return nil, nil, noop, err
		}
		out = append(out, q)
	}
	return twins, out, cleanup, nil
}

// applyCovered applies the already-covered guard to a finished run. A
// candidate whose id is held by a published twin is skipped when its
// constraint key equals the twin's, and refuses the whole run (as the id
// collision does) when it differs. A skipped rule leaves the entries, the
// vectors, its pair's rule list and the totals, so the pair is not reported as
// derived for it, and is returned as a typed note. A run that holds drafts is
// refused when it would skip a rule. A skipped rule is dropped from every
// attestation's ruleIds in the same pass (see dropCoveredFromAttestations).
// Nothing is changed when it returns an error.
// On success the derivation's files include covered.json.
func applyCovered(d *Derivation, twins map[string]publishedTwin) ([]CoveredNote, error) {
	if d == nil || d.Output == nil || len(twins) == 0 {
		return nil, nil
	}
	out := d.Output
	covered := map[string]publishedTwin{}
	var refused []string
	for _, e := range out.Entries {
		want, held := twins[e.Rule.ID]
		if !held {
			continue
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		cand, err := supersedepred.FactsOf(raw, e.Rule.ID)
		if err != nil || !want.covers(cand) {
			refused = append(refused, fmt.Sprintf("%s: rule-id-collision: rule id %q already exists in a published pack whose rule does not cover this candidate (constraint key, transition, members or condition differ); choose a new, unique rule id", e.Rule.ID, e.Rule.ID))
			continue
		}
		covered[e.Rule.ID] = want
	}
	if len(refused) > 0 {
		sort.Strings(refused)
		return nil, fmt.Errorf("rulecheck rejected candidates:\n%s", strings.Join(refused, "\n"))
	}
	if len(covered) == 0 {
		return nil, nil
	}
	if len(out.Drafts) > 0 {
		return nil, fmt.Errorf("rulecheck rejected candidates: rule-id-collision: the run holds drafts that may list rules already covered by a published rule; nothing is skipped for such an extractor")
	}
	// The attestations were built from the full candidate list. A skipped
	// rule must never be attested, so the same pass that skips it drops its id
	// from every attestation's ruleIds. An attestation left with no id by that
	// is not emitted (an empty list would claim a quiet line while a published
	// rule exists), and its pair is recorded as not attested for the family.
	keptA, droppedLines := dropCoveredFromAttestations(out.Attestations, covered)
	if err := refuseAttestedSkips(keptA, covered); err != nil {
		return nil, err
	}
	var notes []CoveredNote
	for _, p := range out.Manifest.Pairs {
		for _, id := range p.Rules {
			if t, ok := covered[id]; ok {
				notes = append(notes, CoveredNote{Code: t.code, RuleID: id, From: p.FromTag, To: p.ToTag, Message: coveredMessage(t.code, id)})
			}
		}
	}
	if len(notes) != len(covered) {
		return nil, fmt.Errorf("covered rules are not each listed by exactly one derived pair")
	}
	sort.Slice(notes, func(i, j int) bool { return notes[i].RuleID < notes[j].RuleID })
	keptE := out.Entries[:0:0]
	for _, e := range out.Entries {
		if _, skip := covered[e.Rule.ID]; !skip {
			keptE = append(keptE, e)
		}
	}
	keptV := out.Vectors[:0:0]
	for _, v := range out.Vectors {
		if _, skip := covered[v.RuleID]; !skip {
			keptV = append(keptV, v)
		}
	}
	pairs := make([]extract.PairRecord, len(out.Manifest.Pairs))
	copy(pairs, out.Manifest.Pairs)
	for i := range pairs {
		rules := []string{}
		for _, id := range pairs[i].Rules {
			if _, skip := covered[id]; !skip {
				rules = append(rules, id)
			}
		}
		pairs[i].Rules = rules
		if at := pairs[i].Attestation; at != nil && at.Status == extract.PairAttested {
			var fams []string
			for _, f := range at.Families {
				if !droppedLines[[2]string{at.Line, f}] {
					fams = append(fams, f)
				}
			}
			if len(fams) != len(at.Families) {
				cp := *at
				cp.Families = append([]string{}, fams...)
				if len(fams) == 0 {
					cp.Status = extract.PairNotAttested
					cp.Reason = "every rule of the line is already published; the line is not attested"
				}
				pairs[i].Attestation = &cp
			}
		}
	}
	out.Entries, out.Vectors = keptE, keptV
	out.Attestations = keptA
	out.Manifest.Pairs = pairs
	out.Manifest.Totals.Rules, out.Manifest.Totals.Vectors = len(keptE), len(keptV)
	out.Manifest.Totals.Attestations = len(keptA)
	d.Manifest = out.Manifest
	for id := range covered {
		delete(d.Entries, id)
	}
	d.files = func() (map[string][]byte, error) {
		files, err := out.Files()
		if err != nil {
			return nil, err
		}
		return addCovered(files, notes)
	}
	return notes, nil
}

// dropCoveredFromAttestations returns the attestations without the covered ids
// in their ruleIds. An attestation that listed ids and has none left is left
// out, and its (line, family) is returned so its pair can be recorded as not
// attested. The input is not changed.
func dropCoveredFromAttestations(in []lineattest.LineAttestation, covered map[string]publishedTwin) ([]lineattest.LineAttestation, map[[2]string]bool) {
	dropped := map[[2]string]bool{}
	var kept []lineattest.LineAttestation
	for _, a := range in {
		ids := []string{}
		for _, id := range a.RuleIDs {
			if _, skip := covered[id]; !skip {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 && len(a.RuleIDs) > 0 {
			dropped[[2]string{a.Line, a.FactFamily}] = true
			continue
		}
		a.RuleIDs = ids
		kept = append(kept, a)
	}
	return kept, dropped
}

// refuseAttestedSkips is the invariant: no attestation names a rule the run
// skips. A violation refuses the run as an id collision.
func refuseAttestedSkips(atts []lineattest.LineAttestation, covered map[string]publishedTwin) error {
	var named []string
	for _, a := range atts {
		for _, id := range a.RuleIDs {
			if _, skip := covered[id]; skip {
				named = append(named, fmt.Sprintf("%s: rule-id-collision: rule id %q is skipped as already published, but the attestation %s lists it; a skipped rule is never attested", id, id, a.Key()))
			}
		}
	}
	if len(named) == 0 {
		return nil
	}
	sort.Strings(named)
	return fmt.Errorf("rulecheck rejected candidates:\n%s", strings.Join(named, "\n"))
}

func coveredMessage(code, id string) string {
	if code == AlreadyWithdrawn {
		return fmt.Sprintf("rule %s is already published as a withdrawn rule whose constraint key and facts match this candidate; it is skipped and stays withdrawn", id)
	}
	return fmt.Sprintf("rule %s is already published as a reviewed rule whose constraint key and facts cover this candidate; it is skipped and the reviewed rule stays authoritative", id)
}

// addCovered adds covered.json to rendered run files and lists its digest in
// the manifest's outputs; files is returned as it is when nothing was skipped.
func addCovered(files map[string][]byte, notes []CoveredNote) (map[string][]byte, error) {
	if len(notes) == 0 {
		return files, nil
	}
	doc, err := extract.Canonical(coveredDoc{Schema: CoveredSchema, Notes: notes})
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(files[extract.FileManifest]))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	outputs, ok := m["outputs"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("manifest: outputs missing")
	}
	sum := sha256.Sum256(doc)
	outputs[FileCovered] = "sha256:" + hex.EncodeToString(sum[:])
	mraw, err := extract.Canonical(m)
	if err != nil {
		return nil, err
	}
	res := map[string][]byte{}
	for k, v := range files {
		res[k] = v
	}
	res[FileCovered] = doc
	res[extract.FileManifest] = mraw
	return res, nil
}

// verifyCovered re-derives a run that skipped covered rules (its directory
// holds covered.json) with the same guard and reports every file that is not
// byte-identical, missing or extra.
func verifyCovered(ctx context.Context, ex extract.Extractor, src extract.TagSource, reader extract.PinnedReader, dir string, original, published []string) ([]string, error) {
	m, err := extract.ReadManifest(dir)
	if err != nil {
		return nil, err
	}
	derived, err := time.Parse(time.RFC3339, m.DerivedAt)
	if err != nil {
		return nil, fmt.Errorf("manifest derivedAt: %w", err)
	}
	until, err := time.Parse(time.RFC3339, m.ValidUntil)
	if err != nil {
		return nil, fmt.Errorf("manifest validUntil: %w", err)
	}
	repo, err := extract.ParseRepo(m.Repo)
	if err != nil {
		return nil, err
	}
	twins, stripped, done, err := withoutCovered(ex, original, published)
	if err != nil {
		return nil, err
	}
	defer done()
	d, err := Derive(ctx, ex, src, reader, extract.Options{Repo: repo, DerivedAt: derived, Lease: until.Sub(derived), ExistingRules: stripped})
	if err != nil {
		return nil, fmt.Errorf("re-derivation failed: %w", err)
	}
	if _, err := applyCovered(d, twins); err != nil {
		return nil, fmt.Errorf("re-derivation failed: %w", err)
	}
	var problems []string
	for _, p := range m.Pairs {
		if err := extract.CheckPairLedger(p); err != nil {
			problems = append(problems, "manifest.json: "+err.Error())
		}
		if err := extract.CheckPairDrafts(p); err != nil {
			problems = append(problems, "manifest.json: "+err.Error())
		}
	}
	if d.Manifest.Extractor != m.Extractor {
		problems = append(problems, fmt.Sprintf("extractor identity differs: recorded %s %s %s, this binary %s %s %s", m.Extractor.ID, m.Extractor.Version, m.Extractor.CodeDigest, d.Manifest.Extractor.ID, d.Manifest.Extractor.Version, d.Manifest.Extractor.CodeDigest))
	}
	want, err := d.Files()
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	err = filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		have[filepath.ToSlash(rel)] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(want))
	for name := range want {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			problems = append(problems, name+": missing")
			continue
		}
		if !bytes.Equal(got, want[name]) {
			problems = append(problems, name+": differs from the re-derivation")
		}
	}
	var extra []string
	for name := range have {
		if _, ok := want[name]; !ok {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		problems = append(problems, name+": not produced by the re-derivation")
	}
	return problems, nil
}
