// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Expected is an independent account of CRD version removals to compare a
// run with: removals found another way (a hand check of the manifests at
// both tags), reviewed rules whose versions the run must forbid, the
// storage-version changes the proof must record, and pair outcomes (for a
// quiet pair: derived with no removal).
type Expected struct {
	Removals       []ExpectedRemoval `json:"removals"`
	Rules          []ExpectedRule    `json:"rules"`
	StorageChanges []ExpectedStorage `json:"storageChanges"`
	Pairs          []ExpectedPair    `json:"pairs"`
}

// ExpectedPair is the outcome of one pair. Status is "derived" or
// "withheld"; Removals, LineWide and Attestable are checked when given.
type ExpectedPair struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Status     string `json:"status"`
	Removals   *int   `json:"removals,omitempty"`
	LineWide   *bool  `json:"lineWide,omitempty"`
	Attestable *bool  `json:"attestable,omitempty"`
}

// ExpectedRemoval is one group/version/Kind the release To no longer
// serves; Reason is "absent" or "unserved".
type ExpectedRemoval struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Member string `json:"member"`
	Reason string `json:"reason"`
}

// ExpectedRule is a rule (for example a reviewed one) whose members must be
// forbidden on the From -> To transition.
type ExpectedRule struct {
	Name    string   `json:"name"`
	From    string   `json:"from"`
	To      string   `json:"to"`
	Members []string `json:"members"`
}

// ExpectedStorage is one storage-version change the proof must record.
type ExpectedStorage struct {
	From        string `json:"from"`
	To          string `json:"to"`
	CRD         string `json:"crd"`
	FromStorage string `json:"fromStorage"`
	ToStorage   string `json:"toStorage"`
}

// Oracle compares the run recorded in outDir with expected and returns one
// line per disagreement, sorted. When expected lists removals (or storage
// changes), every removal (storage change) of the run's derived pairs that
// it does not list is reported as EXTRA.
func Oracle(outDir string, expectedRaw []byte) ([]string, error) {
	var exp Expected
	dec := json.NewDecoder(bytes.NewReader(expectedRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&exp); err != nil {
		return nil, fmt.Errorf("expected file: %w", err)
	}
	m, err := extract.ReadManifest(outDir)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(outDir, extract.FileCandidates))
	if err != nil {
		return nil, err
	}
	var entries []extract.Entry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("candidates: %w", err)
	}
	type pairInfo struct {
		rec   extract.PairRecord
		proof PairProof
	}
	pairs2inventories := func(pairs map[string]*pairInfo) []*Inventory {
		var out []*Inventory
		for _, info := range pairs {
			if info.rec.Status == extract.PairDerived {
				out = append(out, info.proof.From, info.proof.To)
			}
		}
		return out
	}
	pairs := map[string]*pairInfo{}
	key := func(from, to string) string { return from + "->" + to }
	for _, p := range m.Pairs {
		info := &pairInfo{rec: p}
		if p.Proof != nil {
			pr, _ := json.Marshal(p.Proof)
			if err := json.Unmarshal(pr, &info.proof); err != nil {
				return nil, fmt.Errorf("pair %s proof: %w", p.To, err)
			}
		}
		pairs[key(p.From, p.To)] = info
	}
	forbidden := func(from, to string) map[string]bool {
		out := map[string]bool{}
		for _, e := range entries {
			sc := e.Rule.SetCondition
			if sc == nil || !strings.HasSuffix(sc.FactID, ".custom_resource_versions_set") {
				continue
			}
			if (constraintengine.RuleTransition{Component: e.Rule.Subject.Component, From: e.Rule.Subject.From, To: e.Rule.Subject.To}).IsAnchor(from, to) {
				for _, mem := range sc.Members {
					out[mem] = true
				}
			}
		}
		return out
	}
	var diffs []string
	usable := func(what, from, to string) *pairInfo {
		info := pairs[key(from, to)]
		switch {
		case info == nil:
			diffs = append(diffs, fmt.Sprintf("MISSING %s: the run has no pair %s -> %s", what, from, to))
			return nil
		case info.rec.Status != extract.PairDerived:
			diffs = append(diffs, fmt.Sprintf("WITHHELD %s: %s", what, info.rec.Reason))
			return nil
		}
		return info
	}
	expected := map[string]bool{}
	for _, e := range exp.Removals {
		expected[key(e.From, e.To)+"\x00"+e.Member] = true
		what := fmt.Sprintf("%s removed in %s", e.Member, e.To)
		info := usable(what, e.From, e.To)
		if info == nil {
			continue
		}
		found := false
		for _, rm := range info.proof.Removals {
			if rm.Member == e.Member {
				found = true
				if rm.Reason != e.Reason {
					diffs = append(diffs, fmt.Sprintf("REASON %s: expected %s, extractor %s", what, e.Reason, rm.Reason))
				}
			}
		}
		if !found {
			diffs = append(diffs, fmt.Sprintf("MISSING %s: the extractor finds no removal", what))
		} else if !forbidden(e.From, e.To)[e.Member] {
			diffs = append(diffs, fmt.Sprintf("NO-RULE %s: no rule forbids it", what))
		}
	}
	if len(exp.Removals) > 0 {
		for _, info := range pairs {
			for _, rm := range info.proof.Removals {
				if !expected[key(info.rec.From, info.rec.To)+"\x00"+rm.Member] {
					diffs = append(diffs, fmt.Sprintf("EXTRA %s removed in %s (%s): not expected", rm.Member, info.rec.To, rm.Reason))
				}
			}
		}
	}
	for _, r := range exp.Rules {
		got := forbidden(r.From, r.To)
		for _, mem := range r.Members {
			if !got[mem] {
				diffs = append(diffs, fmt.Sprintf("RULE %s: no rule for %s -> %s forbids %s", r.Name, r.From, r.To, mem))
			}
		}
	}
	expectedStorage := map[string]string{}
	for _, s := range exp.StorageChanges {
		expectedStorage[key(s.From, s.To)+"\x00"+s.CRD] = s.FromStorage + "->" + s.ToStorage
		what := fmt.Sprintf("storage change of %s in %s", s.CRD, s.To)
		info := usable(what, s.From, s.To)
		if info == nil {
			continue
		}
		found := false
		for _, sc := range info.proof.StorageChanges {
			if sc.CRD == s.CRD {
				found = true
				if sc.Earlier != s.FromStorage || sc.Later != s.ToStorage {
					diffs = append(diffs, fmt.Sprintf("STORAGE %s: expected %s -> %s, extractor %s -> %s", what, s.FromStorage, s.ToStorage, sc.Earlier, sc.Later))
				}
			}
		}
		if !found {
			diffs = append(diffs, fmt.Sprintf("MISSING %s", what))
		}
	}
	if len(exp.StorageChanges) > 0 {
		for _, info := range pairs {
			for _, sc := range info.proof.StorageChanges {
				if _, ok := expectedStorage[key(info.rec.From, info.rec.To)+"\x00"+sc.CRD]; !ok {
					diffs = append(diffs, fmt.Sprintf("EXTRA storage change of %s in %s: %s -> %s", sc.CRD, info.rec.To, sc.Earlier, sc.Later))
				}
			}
		}
	}
	for _, e := range exp.Pairs {
		what := fmt.Sprintf("pair %s -> %s", e.From, e.To)
		info := pairs[key(e.From, e.To)]
		if info == nil {
			diffs = append(diffs, fmt.Sprintf("MISSING %s: the run has no such pair", what))
			continue
		}
		if info.rec.Status != e.Status {
			diffs = append(diffs, fmt.Sprintf("STATUS %s: expected %s, extractor %s (%s)", what, e.Status, info.rec.Status, info.rec.Reason))
			continue
		}
		if e.Removals != nil && len(info.proof.Removals) != *e.Removals {
			diffs = append(diffs, fmt.Sprintf("REMOVALS %s: expected %d, extractor %d", what, *e.Removals, len(info.proof.Removals)))
		}
		if e.LineWide != nil && (info.proof.Lines == nil || info.proof.Lines.LineWide != *e.LineWide) {
			diffs = append(diffs, fmt.Sprintf("LINE-WIDE %s: expected %v", what, *e.LineWide))
		}
		if e.Attestable != nil && (info.proof.Completeness == nil || info.proof.Completeness.Attestable != *e.Attestable) {
			diffs = append(diffs, fmt.Sprintf("ATTESTABLE %s: expected %v", what, *e.Attestable))
		}
	}
	for _, info := range pairs {
		if info.rec.Status == extract.PairDerived {
			diffs = append(diffs, legacyDiffs(info.rec, info.proof)...)
		}
	}
	diffs = append(diffs, sourceDiffs(pairs2inventories(pairs))...)
	sort.Strings(diffs)
	return diffs, nil
}

// legacyDiffs reports a derived pair that is marked attestable although a
// release read left out a v1beta1 definition beside a v1 one: such a pair is
// never attestable, whatever an expectation says. The left-out definitions
// are the notes of the two anchors' inventories and of their install
// channels, the findings of reason v1beta1-superseded of the lines' scan
// records, and the completeness reason that counts them at any other
// release read.
func legacyDiffs(p extract.PairRecord, proof PairProof) []string {
	if proof.Completeness == nil || !proof.Completeness.Attestable {
		return nil
	}
	n, counted := 0, false
	for _, inv := range []*Inventory{proof.From, proof.To} {
		if inv == nil {
			continue
		}
		n += len(inv.Legacy)
		for i := range inv.Channels {
			n += len(inv.Channels[i].Legacy)
		}
	}
	if proof.Lines != nil {
		for _, line := range []LineRecord{proof.Lines.From, proof.Lines.To} {
			for _, tag := range line.Tags {
				for _, f := range tag.ScanFindings {
					if f.Reason == ReasonLegacySuperseded {
						n++
					}
				}
			}
		}
	}
	// A completeness reason says that a release read left definitions out
	// without holding them as notes in the proof (a release of a line that
	// is not an anchor). It counts once.
	for _, r := range proof.Completeness.Reasons {
		if strings.Contains(r, legacyLeftOutText) {
			counted = true
		}
	}
	if n == 0 && !counted {
		return nil
	}
	what := fmt.Sprintf("%d %s definition(s) left out beside v1 definitions", n, crdAPIVersionV1beta1)
	if counted {
		what = "left-out " + crdAPIVersionV1beta1 + " definitions that a completeness reason counts"
	}
	return []string{fmt.Sprintf("LEGACY %s -> %s: attestable over %s", p.From, p.To, what)}
}

// sourceDiffs checks, for every inventory of a derived pair (the listed
// paths, also those of another repository the release installs from, and
// each install channel), what no expectation can state. For every definition
// read from a source apiVersion other than v1: the apiVersion is the one the
// narrow reader admits, and the lines of every version (entry, served,
// storage) are set, so a citation never points at line 0. A version that
// carries impliedFlags is the spec.version-only form, on whatever record it
// sits: a v1beta1 definition of one version of a non-empty name, served and
// stored, the storage version its name, every line that of its key. A
// one-line v1beta1 entry without the marker is reported. For the v1beta1
// documents left out beside a v1 definition: no name is read as v1 and as
// v1beta1 in one listing (a v1beta1 source is read only where the listing
// holds no v1 definition of its name), every note names the v1 definition it
// was left out beside, and the record of its file holds it.
func sourceDiffs(invs []*Inventory) []string {
	var diffs []string
	for _, inv := range invs {
		if inv == nil {
			continue
		}
		diffs = append(diffs, listingSourceDiffs(inv.Tag, inv.CRDs, inv.Legacy, inv.Files)...)
		for _, ch := range inv.Channels {
			diffs = append(diffs, listingSourceDiffs(inv.Tag, ch.CRDs, ch.Legacy, ch.Files)...)
		}
	}
	return diffs
}

// listingSourceDiffs is sourceDiffs over one listing: its definitions read
// as sources, its notes and the records of its files.
func listingSourceDiffs(tag string, crds []CRD, notes []LegacyNote, files []FileRecord) []string {
	var diffs []string
	v1 := map[string]CRD{}
	for _, c := range crds {
		if c.SourceAPIVersion == "" {
			v1[c.Name] = c
		}
	}
	for _, c := range crds {
		// The marker is legal on one shape only, a v1beta1 definition read
		// from the spec.version-only form: exactly one version, of a name
		// that is not empty (the reader writes no other), served and stored,
		// the storage version its name, the one entry, its served and storage
		// keys and the versions key on one line. It is decided over every
		// record before the two passes below: a v1 record and a record of
		// another source apiVersion are passed by the first, a definition of
		// more than one version by the second, and the marker on any of them
		// is a violation.
		marked := false
		for _, v := range c.Versions {
			marked = marked || v.ImpliedFlags
		}
		v, one := CRDVersion{}, len(c.Versions) == 1
		if one {
			v = c.Versions[0]
		}
		oneLine := one && v.StartLine >= 1 && v.EndLine == v.StartLine && v.ServedLine == v.StartLine && v.StorageLine == v.StartLine && c.VersionsLine == v.StartLine
		if marked && !(c.SourceAPIVersion == crdAPIVersionV1beta1 && oneLine && v.Name != "" && v.Served && v.Storage && c.StorageVersion == v.Name) {
			diffs = append(diffs, fmt.Sprintf("SOURCE %s at %s: implied flags on a version that is not the spec.version-only form", c.Name, tag))
		}
		if c.SourceAPIVersion == "" {
			continue
		}
		if c.SourceAPIVersion != crdAPIVersionV1beta1 {
			diffs = append(diffs, fmt.Sprintf("SOURCE %s at %s: unexpected sourceApiVersion %q", c.Name, tag, c.SourceAPIVersion))
		}
		if _, both := v1[c.Name]; both {
			diffs = append(diffs, fmt.Sprintf("SOURCE %s at %s: read as v1 and as v1beta1", c.Name, tag))
		}
		if err := checkCitedLines(c); err != nil {
			diffs = append(diffs, fmt.Sprintf("LINES %s at %s: %v", c.Name, tag, err))
		}
		if c.SourceAPIVersion != crdAPIVersionV1beta1 {
			continue
		}
		if !marked && oneLine {
			// Fail closed: a one-line entry without the marker is a complete
			// entry in flow style, or a marker dropped.
			diffs = append(diffs, fmt.Sprintf("SOURCE %s at %s: one-line v1beta1 definition without impliedFlags", c.Name, tag))
		}
	}
	records := map[string]FileRecord{}
	for _, f := range files {
		records[f.Path] = f
	}
	leftOut := map[string]int{}
	for _, n := range notes {
		leftOut[n.Path]++
	}
	for _, n := range notes {
		if s := v1[n.Name]; s.Name != n.Name || s.Path != n.SourcePath || s.Document != n.SourceDocument {
			diffs = append(diffs, fmt.Sprintf("LEGACY %s at %s: left out beside no v1 definition", n.Name, tag))
		}
		if f, ok := records[n.Path]; !ok || n.Document < 1 || n.Document > f.Documents || f.Legacy != leftOut[n.Path] {
			diffs = append(diffs, fmt.Sprintf("LEGACY %s at %s: its file record does not hold it", n.Name, tag))
		}
	}
	return diffs
}
