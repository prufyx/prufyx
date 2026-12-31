// SPDX-License-Identifier: AGPL-3.0-only

package extractpack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
	"github.com/prufyx/prufyx/cli/internal/projectcheck"
)

func extractDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func clonePack(p *Pack) *Pack {
	cp := &Pack{Members: map[string]json.RawMessage{}, Entries: append([]json.RawMessage(nil), p.Entries...)}
	for k, v := range p.Members {
		cp.Members[k] = v
	}
	return cp
}

func attKeyString(a lineattest.LineAttestation) string { return a.Key().String() }

func ruleRenewed(rep *Report) map[string]bool {
	out := map[string]bool{}
	for _, id := range rep.RenewedRules {
		out[id] = true
	}
	return out
}

func attAllowed(rep *Report) map[string]bool {
	out := map[string]bool{}
	for _, k := range rep.AttAdded {
		out[k] = true
	}
	for _, k := range rep.AttRenewed {
		out[k] = true
	}
	return out
}

// merge adds the run's rules and attestations. A rule or attestation that
// exists with identical content is left alone; one that exists with
// different content is a collision, except a mechanical rule or attestation
// the run re-derived when the run asks to renew, under the conditions of
// ruleRenewable and renewable: that one replaces the stored one in place.
func merge(base *Pack, run *Run, rep *Report) (*Pack, map[string]bool, error) {
	head := clonePack(base)
	byID := map[string][]byte{}
	at := map[string]int{} // rule id -> position in head.Entries
	for i, e := range base.Entries {
		v, err := viewOf(e)
		if err != nil {
			return nil, nil, err
		}
		c, err := canon(e)
		if err != nil {
			return nil, nil, err
		}
		if _, dup := byID[v.Rule.ID]; dup {
			return nil, nil, fmt.Errorf("%w: rule id %s appears twice", ErrPack, v.Rule.ID)
		}
		byID[v.Rule.ID] = c
		at[v.Rule.ID] = i
	}
	allowed := map[string]bool{}
	for _, e := range run.Entries {
		v, err := viewOf(e)
		if err != nil {
			return nil, nil, err
		}
		c, err := canon(e)
		if err != nil {
			return nil, nil, err
		}
		if old, ok := byID[v.Rule.ID]; ok {
			if bytes.Equal(old, c) {
				rep.Unchanged = append(rep.Unchanged, v.Rule.ID)
				continue
			}
			cur := head.Entries[at[v.Rule.ID]]
			if run.renew && ruleKept(cur, e) {
				rep.Kept = append(rep.Kept, v.Rule.ID)
				continue
			}
			if run.renew && !ruleRenewable(cur, e) {
				// The one bounded content change: advice text of a listed rule
				// (see remediationRenewal). It counts once, like any renewal.
				if rec, ok := remediationRenewal(remediationAllowList, cur, e); ok {
					rep.RemediationRenewed = append(rep.RemediationRenewed, rec)
				} else {
					return nil, nil, fmt.Errorf("%w: rule %s is in the pack with different content", ErrCollision, v.Rule.ID)
				}
			} else if !run.renew {
				return nil, nil, fmt.Errorf("%w: rule %s is in the pack with different content", ErrCollision, v.Rule.ID)
			}
			head.Entries[at[v.Rule.ID]] = e
			byID[v.Rule.ID] = c
			rep.RenewedRules = append(rep.RenewedRules, v.Rule.ID)
			continue
		}
		byID[v.Rule.ID] = c
		at[v.Rule.ID] = len(head.Entries)
		head.Entries = append(head.Entries, e)
		allowed[v.Rule.ID] = true
		rep.Added = append(rep.Added, v.Rule.ID)
	}
	if len(run.Attestations) == 0 {
		return head, allowed, nil
	}
	var existing []lineattest.LineAttestation
	if raw, ok := base.Members[lineattest.PackMember]; ok {
		var err error
		if existing, err = lineattest.Parse(raw); err != nil {
			return nil, nil, fmt.Errorf("%w: lineAttestations: %v", ErrPack, err)
		}
	}
	idx := map[lineattest.Key][]byte{}
	for _, a := range existing {
		c, err := json.Marshal(a)
		if err != nil {
			return nil, nil, err
		}
		idx[a.Key()] = c
	}
	merged := append([]lineattest.LineAttestation(nil), existing...)
	for _, a := range run.Attestations {
		c, err := json.Marshal(a)
		if err != nil {
			return nil, nil, err
		}
		if old, ok := idx[a.Key()]; ok {
			if bytes.Equal(old, c) {
				rep.AttUnchanged = append(rep.AttUnchanged, attKeyString(a))
				continue
			}
			at := -1
			if run.renew {
				if slices.ContainsFunc(merged, func(o lineattest.LineAttestation) bool { return o.Key() == a.Key() && attKept(o, a) }) {
					rep.AttKept = append(rep.AttKept, attKeyString(a))
					continue
				}
				for i := range merged {
					if merged[i].Key() == a.Key() && renewable(merged[i], a) {
						at = i
					}
				}
			}
			if at < 0 {
				return nil, nil, fmt.Errorf("%w: the attestation for %s is in the pack with different content (a renewal is not an apply)", ErrCollision, attKeyString(a))
			}
			merged[at] = a
			idx[a.Key()] = c
			rep.AttRenewed = append(rep.AttRenewed, attKeyString(a))
			continue
		}
		idx[a.Key()] = c
		merged = append(merged, a)
		rep.AttAdded = append(rep.AttAdded, attKeyString(a))
	}
	if len(rep.AttAdded) > 0 || len(rep.AttRenewed) > 0 {
		raw, err := lineattest.Marshal(merged)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: lineAttestations: %v", ErrAdmission, err)
		}
		head.Members[lineattest.PackMember] = raw
	}
	return head, allowed, nil
}

// withdraw sets evidence.state to withdrawn on every active mechanical rule
// of the run's extractor that the run's derived pairs cover and no longer
// produce: the rule's subject is the anchor transition of a derived pair of
// the run, and the pair's rule list does not name it. Nothing else changes.
func withdraw(base *Pack, run *Run, rep *Report) (*Pack, map[string]bool, error) {
	head := clonePack(base)
	allowed := map[string]bool{}
	for i, e := range head.Entries {
		v, err := viewOf(e)
		if err != nil {
			return nil, nil, err
		}
		ev := v.Rule.Evidence
		if ev.State != "active" || ev.Basis != "mechanical" || ev.Extractor == nil || ev.Extractor.ID != run.Manifest.Extractor.ID {
			continue
		}
		covered, produced := false, false
		var covering *extract.PairRecord
		for pi := range run.Manifest.Pairs {
			pr := run.Manifest.Pairs[pi]
			if pr.Status != extract.PairDerived {
				continue
			}
			t := constraintengine.RuleTransition{Component: v.Rule.Subject.Component, From: v.Rule.Subject.From, To: v.Rule.Subject.To}
			if !t.IsAnchor(pr.From, pr.To) || v.Rule.Subject.Component != componentOf(run.Manifest.Repo) {
				continue
			}
			covered = true
			covering = &run.Manifest.Pairs[pi]
			for _, id := range pr.Rules {
				if id == v.Rule.ID {
					produced = true
				}
			}
		}
		if !covered || produced {
			continue
		}
		if err := supersedes(run, covering, v); err != nil {
			return nil, nil, err
		}
		c, err := setMember(e, []string{"rule", "evidence", "state"}, []byte(`"withdrawn"`))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: rule %s: %v", ErrPack, v.Rule.ID, err)
		}
		head.Entries[i] = c
		allowed[v.Rule.ID] = true
		rep.Withdrawn = append(rep.Withdrawn, v.Rule.ID)
	}
	return head, allowed, nil
}

// audit compares the result with the base and refuses any difference other
// than the allowed ones: new rules (add mode), renewed mechanical rules (add
// mode, see ruleRenewalOnly) or state-only changes (withdraw mode), new
// attestations, and the pack schema (add mode). A rule id twice in either
// pack is refused: a result that appends where it should replace is not
// hidden by a lookup keyed on the id.
func audit(base, head *Pack, allowed, renewed map[string]bool, allowedAtt map[string]bool, withdrawMode bool) error {
	canonByID := func(p *Pack) (map[string][]byte, error) {
		out := map[string][]byte{}
		for _, e := range p.Entries {
			v, err := viewOf(e)
			if err != nil {
				return nil, err
			}
			c, err := canon(e)
			if err != nil {
				return nil, err
			}
			if _, dup := out[v.Rule.ID]; dup {
				return nil, fmt.Errorf("%w: rule id %s appears twice", ErrForeignChange, v.Rule.ID)
			}
			out[v.Rule.ID] = c
		}
		return out, nil
	}
	b, err := canonByID(base)
	if err != nil {
		return err
	}
	h, err := canonByID(head)
	if err != nil {
		return err
	}
	for id, bc := range b {
		hc, ok := h[id]
		if !ok {
			return fmt.Errorf("%w: rule %s would be removed", ErrForeignChange, id)
		}
		if bytes.Equal(bc, hc) {
			continue
		}
		if withdrawMode && allowed[id] && withdrawalOnly(bc, hc) {
			continue
		}
		if !withdrawMode && renewed[id] && (ruleRenewalOnly(bc, hc) || remediationOnly(bc, hc)) {
			continue
		}
		return fmt.Errorf("%w: rule %s", ErrForeignChange, id)
	}
	for id := range h {
		if _, ok := b[id]; !ok && (withdrawMode || !allowed[id]) {
			return fmt.Errorf("%w: rule %s would be added", ErrForeignChange, id)
		}
	}
	for name, bv := range base.Members {
		hv, ok := head.Members[name]
		if ok && jsonEqual(bv, hv) {
			continue
		}
		switch {
		case !withdrawMode && name == "schema" && ok && schemaNotLower(bv, hv):
		case !withdrawMode && name == lineattest.PackMember && ok && attestationsExtend(bv, hv, allowedAtt):
		default:
			return fmt.Errorf("%w: pack member %s", ErrForeignChange, name)
		}
	}
	for name, hv := range head.Members {
		if _, ok := base.Members[name]; ok {
			continue
		}
		if withdrawMode || name != lineattest.PackMember || !attestationsExtend(nil, hv, allowedAtt) {
			return fmt.Errorf("%w: pack member %s would be added", ErrForeignChange, name)
		}
	}
	return nil
}

func jsonEqual(a, b json.RawMessage) bool {
	ca, err1 := canon(a)
	cb, err2 := canon(b)
	return err1 == nil && err2 == nil && bytes.Equal(ca, cb)
}

// withdrawalOnly reports whether two canonical entries differ only in
// rule.evidence.state, which goes from active to withdrawn.
func withdrawalOnly(a, b []byte) bool {
	strip := func(raw []byte) ([]byte, string, bool) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var g map[string]any
		if dec.Decode(&g) != nil {
			return nil, "", false
		}
		rule, _ := g["rule"].(map[string]any)
		ev, _ := rule["evidence"].(map[string]any)
		if ev == nil {
			return nil, "", false
		}
		state, _ := ev["state"].(string)
		delete(ev, "state")
		out, err := extract.Canonical(g)
		return out, state, err == nil
	}
	sa, stateA, ok1 := strip(a)
	sb, stateB, ok2 := strip(b)
	return ok1 && ok2 && stateA == "active" && stateB == "withdrawn" && bytes.Equal(sa, sb)
}

// ruleParts is an entry split for the rule renewal predicate: the provenance
// fields a renewal may change, and the canonical bytes of everything else.
type ruleParts struct {
	state, basis        string
	extID, extVersion   string
	extDigest           string
	derivedAt, reviewed string
	validUntil          string
	sourceIDs           map[string]bool
	rest                []byte
}

func partsOf(raw []byte) (ruleParts, bool) {
	var p ruleParts
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var g map[string]any
	if dec.Decode(&g) != nil {
		return p, false
	}
	rule, _ := g["rule"].(map[string]any)
	ev, _ := rule["evidence"].(map[string]any)
	ext, _ := ev["extractor"].(map[string]any)
	if ev == nil || ext == nil {
		return p, false
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	p.state, p.basis = str(ev, "state"), str(ev, "basis")
	p.extID, p.extVersion, p.extDigest = str(ext, "id"), str(ext, "version"), str(ext, "codeDigest")
	p.derivedAt, p.reviewed, p.validUntil = str(ev, "derivedAt"), str(ev, "reviewedAt"), str(ev, "validUntil")
	srcs, _ := ev["sources"].([]any)
	p.sourceIDs = map[string]bool{}
	for _, s := range srcs {
		m, _ := s.(map[string]any)
		id := str(m, "id")
		if id == "" {
			return p, false
		}
		p.sourceIDs[id] = true
	}
	for _, k := range []string{"extractor", "derivedAt", "reviewedAt", "validUntil", "sources"} {
		delete(ev, k)
	}
	rest, err := extract.Canonical(g)
	if err != nil {
		return p, false
	}
	p.rest = rest
	return p, true
}

// ruleRenewable reports whether the run's entry nw may replace old, the entry
// of the same rule id: both are active mechanical rules of the same extractor.
// At the same build (version and code digest) only a time-only renewal passes
// (see ruleTimeOnlyRenewal). At different builds the entries must be
// identical once rule.evidence.{extractor, derivedAt, reviewedAt, validUntil,
// sources} are removed, the source ids are the same set, nw's derivedAt is
// strictly later than old's (an unreadable one fails), nw's reviewedAt is its
// derivedAt and its validUntil is later than its derivedAt.
func ruleRenewable(old, nw []byte) bool {
	o, ok1 := partsOf(old)
	n, ok2 := partsOf(nw)
	if !ok1 || !ok2 {
		return false
	}
	if o.basis != "mechanical" || n.basis != "mechanical" || o.state != "active" || n.state != "active" {
		return false
	}
	if o.extID == "" || o.extID != n.extID {
		return false
	}
	if o.extVersion == n.extVersion && o.extDigest == n.extDigest {
		return ruleTimeOnlyRenewal(old, nw)
	}
	if !bytes.Equal(o.rest, n.rest) || len(o.sourceIDs) != len(n.sourceIDs) {
		return false
	}
	for id := range o.sourceIDs {
		if !n.sourceIDs[id] {
			return false
		}
	}
	od, err1 := time.Parse(time.RFC3339, o.derivedAt)
	nd, err2 := time.Parse(time.RFC3339, n.derivedAt)
	nv, err3 := time.Parse(time.RFC3339, n.validUntil)
	if err1 != nil || err2 != nil || err3 != nil || !nd.After(od) || n.reviewed != n.derivedAt || !nv.After(nd) {
		return false
	}
	return true
}

// ruleTimeOnlyRenewal is the rule twin of timeOnlyRenewal, for two entries of
// one extractor build: the entries are identical, sources and extractor
// included, once rule.evidence.{derivedAt, reviewedAt, validUntil} are removed;
// nw's derivedAt is strictly later than old's and nw's reviewedAt is its
// derivedAt; nw's validUntil is strictly later than old's; and nw's lease
// (validUntil minus derivedAt) is positive and not longer than old's. A build
// with an empty version or code digest is not known to be the same, and a time
// that cannot be read fails.
func ruleTimeOnlyRenewal(old, nw []byte) bool {
	o, n, ok := sameButDates(old, nw)
	if !ok {
		return false
	}
	lease := n.until.Sub(n.derived)
	return n.reviewedIsSame && n.derived.After(o.derived) && n.until.After(o.until) &&
		lease > 0 && lease <= o.until.Sub(o.derived)
}

// ruleDates are the times of an entry and the canonical bytes of the rest.
type ruleDates struct {
	derived, until time.Time
	reviewedIsSame bool
	rest           []byte
}

// sameButDates reads two entries and reports whether they are identical,
// sources and extractor included, once
// rule.evidence.{derivedAt, reviewedAt, validUntil} are removed. It fails on
// an empty extractor version or code digest (the build is then not known to be
// the same) and on a derivedAt or validUntil that cannot be read.
func sameButDates(old, nw []byte) (o, n ruleDates, ok bool) {
	read := func(raw []byte) (ruleDates, bool) {
		var t ruleDates
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var g map[string]any
		if dec.Decode(&g) != nil {
			return t, false
		}
		rule, _ := g["rule"].(map[string]any)
		ev, _ := rule["evidence"].(map[string]any)
		ext, _ := ev["extractor"].(map[string]any)
		version, _ := ext["version"].(string)
		digest, _ := ext["codeDigest"].(string)
		derived, _ := ev["derivedAt"].(string)
		reviewed, _ := ev["reviewedAt"].(string)
		until, _ := ev["validUntil"].(string)
		if version == "" || digest == "" {
			return t, false
		}
		var err1, err2 error
		t.derived, err1 = time.Parse(time.RFC3339, derived)
		t.until, err2 = time.Parse(time.RFC3339, until)
		if err1 != nil || err2 != nil {
			return t, false
		}
		t.reviewedIsSame = reviewed == derived
		for _, k := range []string{"derivedAt", "reviewedAt", "validUntil"} {
			delete(ev, k)
		}
		rest, err := extract.Canonical(g)
		if err != nil {
			return t, false
		}
		t.rest = rest
		return t, true
	}
	o, ok1 := read(old)
	n, ok2 := read(nw)
	return o, n, ok1 && ok2 && bytes.Equal(o.rest, n.rest)
}

// ruleKept reports whether a renewal leaves old exactly as stored: old and the
// run's entry nw are active mechanical rules of one extractor build that differ
// in nothing but derivedAt, reviewedAt and validUntil, and nw's validUntil is
// not later than old's. Such an entry is neither renewed nor a collision.
func ruleKept(old, nw []byte) bool {
	p, ok := partsOf(old)
	if !ok || p.basis != "mechanical" || p.state != "active" || p.extID == "" {
		return false
	}
	o, n, ok := sameButDates(old, nw)
	return ok && !n.until.After(o.until)
}

// attKept is ruleKept for two attestations of one key: both mechanical, of one
// extractor build, identical but for derivedAt, reviewedAt and validUntil
// (releases, rule ids and sources included), and nw's validUntil not later than
// old's.
func attKept(old, nw lineattest.LineAttestation) bool {
	oe, ne := old.Evidence, nw.Evidence
	if oe.Basis != "mechanical" || oe.Extractor == nil || oe.Extractor.ID == "" || oe.Extractor.Version == "" || oe.Extractor.CodeDigest == "" {
		return false
	}
	ov, err1 := time.Parse(time.RFC3339, oe.ValidUntil)
	nv, err2 := time.Parse(time.RFC3339, ne.ValidUntil)
	if err1 != nil || err2 != nil || nv.After(ov) {
		return false
	}
	old.Evidence.DerivedAt, old.Evidence.ReviewedAt, old.Evidence.ValidUntil = "", "", ""
	nw.Evidence.DerivedAt, nw.Evidence.ReviewedAt, nw.Evidence.ValidUntil = "", "", ""
	a, err1 := json.Marshal(old)
	b, err2 := json.Marshal(nw)
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// endsBefore reports whether nw ends before old does, or either end cannot be
// read.
func endsBefore(old, nw lineattest.LineAttestation) bool {
	ov, err1 := time.Parse(time.RFC3339, old.Evidence.ValidUntil)
	nv, err2 := time.Parse(time.RFC3339, nw.Evidence.ValidUntil)
	return err1 != nil || err2 != nil || nv.Before(ov)
}

// ruleRenewalOnly reports whether two canonical entries of one rule id are a
// renewal (see ruleRenewable).
func ruleRenewalOnly(a, b []byte) bool { return ruleRenewable(a, b) }

// renewable reports whether nw may replace old, the attestation of the same
// key: both are mechanical, derived by the same extractor, nw's derivedAt is
// later, the scope, completeness and rule ids are identical, and the releases
// only extend (every release of old is in nw in the same order). Install
// profiles are identical, or extend only for newer releases (see
// installProfilesExtend). The builds
// (version or code digest) may differ; at the same build nw must hold at least
// one release old lacks (a new upstream patch tag), nothing else may change.
// Sources and validUntil may change; at the same build validUntil is never
// earlier. The one exception is a time-only renewal:
// the same build and equal releases are renewable when nw's reviewedAt equals
// its derivedAt, its validUntil is later than old's, and everything else,
// sources included, is equal (see timeOnlyRenewal).
func renewable(old, nw lineattest.LineAttestation) bool {
	oe, ne := old.Evidence, nw.Evidence
	if oe.Basis != "mechanical" || ne.Basis != "mechanical" || oe.Extractor == nil || ne.Extractor == nil {
		return false
	}
	if oe.Extractor.ID != ne.Extractor.ID {
		return false
	}
	sameBuild := oe.Extractor.Version == ne.Extractor.Version && oe.Extractor.CodeDigest == ne.Extractor.CodeDigest
	if old.Key() != nw.Key() || old.Completeness != nw.Completeness || !equalIDs(old.RuleIDs, nw.RuleIDs) {
		return false
	}
	od, err1 := time.Parse(time.RFC3339, oe.DerivedAt)
	nd, err2 := time.Parse(time.RFC3339, ne.DerivedAt)
	if err1 != nil || err2 != nil || !nd.After(od) {
		return false
	}
	// Profiles that differ, and releases that differ on a record that holds
	// profiles (a new release with no profile leaves the profiles equal), are
	// decided by installProfilesExtend.
	profilesMove := !reflect.DeepEqual(old.InstallProfiles, nw.InstallProfiles) ||
		(len(nw.InstallProfiles) > 0 && !equalReleases(old.Releases, nw.Releases))
	if profilesMove && !installProfilesExtend(old, nw) {
		return false
	}
	if sameBuild && equalReleases(old.Releases, nw.Releases) {
		return timeOnlyRenewal(old, nw)
	}
	// At the same build no renewal gives a record an earlier end.
	if sameBuild && endsBefore(old, nw) {
		return false
	}
	if old.Releases == nil {
		return !sameBuild
	}
	if nw.Releases == nil {
		return false
	}
	if !releasesExtend(old.Releases.From, nw.Releases.From) || !releasesExtend(old.Releases.To, nw.Releases.To) {
		return false
	}
	return !sameBuild || len(nw.Releases.From)+len(nw.Releases.To) > len(old.Releases.From)+len(old.Releases.To)
}

// installProfilesExtend reports whether the install profiles of nw differ from
// old's only by the profiles of newer releases: both records are valid and hold
// profiles, each side of old's releases is the start of the same side of nw's
// (releases are in ascending version order, so every added release is newer
// than every release old names), at least one release is added, and the
// profiles of old's releases are exactly old's profiles. A record never gains
// or loses its profiles by a renewal.
func installProfilesExtend(old, nw lineattest.LineAttestation) bool {
	if len(old.InstallProfiles) == 0 || len(nw.InstallProfiles) == 0 || old.Validate() != nil || nw.Validate() != nil {
		return false
	}
	o, n := old.Releases, nw.Releases
	if !startsWith(n.From, o.From) || !startsWith(n.To, o.To) || len(n.From)+len(n.To) == len(o.From)+len(o.To) {
		return false
	}
	had := map[lineattest.Release]bool{}
	for _, side := range [][]lineattest.Release{o.From, o.To} {
		for _, r := range side {
			had[r] = true
		}
	}
	var kept []lineattest.InstallProfile
	for _, p := range nw.InstallProfiles {
		if had[lineattest.Release{Version: p.Version, Commit: p.Commit}] {
			kept = append(kept, p)
		}
	}
	return reflect.DeepEqual(old.InstallProfiles, kept)
}

// startsWith reports whether the first releases of list are exactly head.
func startsWith(list, head []lineattest.Release) bool {
	return len(list) >= len(head) && slices.Equal(list[:len(head)], head)
}

// equalReleases reports whether two release sets are both absent or hold the
// same From and To lists in the same order.
func equalReleases(a, b *lineattest.Releases) bool {
	if a == nil || b == nil {
		return a == b
	}
	return slices.Equal(a.From, b.From) && slices.Equal(a.To, b.To)
}

// timeOnlyRenewal reports whether nw differs from old (same build, equal
// releases) only in the times: reviewedAt equals derivedAt, validUntil is later
// than old's (a renewal never shortens the lease), and every other evidence
// field, sources included, is equal. A moved source means the input moved,
// which is not a renewal.
func timeOnlyRenewal(old, nw lineattest.LineAttestation) bool {
	oe, ne := old.Evidence, nw.Evidence
	ov, err1 := time.Parse(time.RFC3339, oe.ValidUntil)
	nv, err2 := time.Parse(time.RFC3339, ne.ValidUntil)
	if err1 != nil || err2 != nil || !nv.After(ov) || ne.ReviewedAt != ne.DerivedAt {
		return false
	}
	oe.DerivedAt, oe.ReviewedAt, oe.ValidUntil = "", "", ""
	ne.DerivedAt, ne.ReviewedAt, ne.ValidUntil = "", "", ""
	return reflect.DeepEqual(oe, ne)
}

func equalIDs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// releasesExtend reports whether every release of old is in nw, in the same
// order (nw may have more).
func releasesExtend(old, nw []lineattest.Release) bool {
	j := 0
	for _, o := range old {
		for j < len(nw) && nw[j] != o {
			j++
		}
		if j == len(nw) {
			return false
		}
		j++
	}
	return true
}

// renewalOnly reports whether two marshalled attestations of one key are a
// renewal (see renewable).
func renewalOnly(a, b []byte) bool {
	var x, y lineattest.LineAttestation
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return renewable(x, y)
}

// attestationsExtend reports whether after holds every attestation of
// before unchanged (or, for an allowed key, renewed), and every other one is allowed.
func attestationsExtend(before, after json.RawMessage, allowed map[string]bool) bool {
	var b, a []lineattest.LineAttestation
	var err error
	if before != nil {
		if b, err = lineattest.Parse(before); err != nil {
			return false
		}
	}
	if a, err = lineattest.Parse(after); err != nil {
		return false
	}
	old := map[lineattest.Key][]byte{}
	for _, x := range b {
		c, _ := json.Marshal(x)
		old[x.Key()] = c
	}
	seen := 0
	for _, x := range a {
		c, _ := json.Marshal(x)
		if oc, ok := old[x.Key()]; ok {
			if !bytes.Equal(oc, c) && !(allowed[x.Key().String()] && renewalOnly(oc, c)) {
				return false
			}
			seen++
			continue
		}
		if !allowed[x.Key().String()] {
			return false
		}
	}
	return seen == len(b)
}

// checkCandidates runs rulecheck over the rules the merge adds and the rules
// it renews. A renewed rule is in the pack already, so its id is not a
// published-id collision, and only when the packs hold that id as an active
// mechanical rule of the run's extractor; every other check applies to it.
func checkCandidates(head *Pack, allowed, renewed map[string]bool, opts Options, extractorID string) error {
	var added []json.RawMessage
	for _, e := range head.Entries {
		v, err := viewOf(e)
		if err != nil {
			return err
		}
		if allowed[v.Rule.ID] || renewed[v.Rule.ID] {
			added = append(added, e)
		}
	}
	if len(added) == 0 {
		return nil
	}
	raw, err := json.Marshal(added)
	if err != nil {
		return err
	}
	existing := append(append([]string(nil), opts.ExistingRules...), opts.PackPath)
	renewable := map[string]bool{}
	if len(renewed) > 0 {
		in, err := rulecheck.RenewableIn(existing, extractorID)
		if err != nil {
			return fmt.Errorf("%w: rulecheck: %v", ErrAdmission, err)
		}
		for id := range renewed {
			renewable[id] = in[id]
		}
	}
	res, err := rulecheck.Validate(raw, rulecheck.Options{AllowRange: true, ExistingRulesPaths: existing, RenewableIDs: renewable})
	if err != nil {
		return fmt.Errorf("%w: rulecheck: %v", ErrAdmission, err)
	}
	if !res.Valid {
		var lines []string
		for _, f := range res.Findings {
			lines = append(lines, fmt.Sprintf("%s: %s: %s", f.RuleID, f.Check, f.Message))
		}
		return fmt.Errorf("%w: rulecheck rejected the added rules:\n%s", ErrAdmission, strings.Join(lines, "\n"))
	}
	return nil
}

// checkAttestations validates the pack's attestation section against its own
// rules (exact set per component, line and family).
func checkAttestations(pack []byte) error {
	res, err := rulecheck.ValidatePackAttestations(pack, rulecheck.AttestationOptions{})
	if err != nil {
		return fmt.Errorf("%w: attestations: %v", ErrAdmission, err)
	}
	if !res.Valid {
		var lines []string
		for _, f := range res.Findings {
			lines = append(lines, fmt.Sprintf("%s: %s: %s", f.RuleID, f.Check, f.Message))
		}
		return fmt.Errorf("%w: rulecheck rejected the attestations:\n%s", ErrAdmission, strings.Join(lines, "\n"))
	}
	return nil
}

var schemaRE = regexp.MustCompile(`^(.*/v1alpha)([0-9]+)$`)

// bumpToAdmitted tries the pack at the next schema levels. A pack carries
// exactly the schema of the highest-level feature it uses, so the first
// level the loader admits is the right one.
func bumpToAdmitted(head *Pack, packPath string, admit func(string, []byte) error, levels int, first error) ([]byte, error) {
	m := schemaRE.FindStringSubmatch(schemaOf(head))
	if m == nil {
		return nil, fmt.Errorf("%w: %v", ErrAdmission, first)
	}
	n, _ := strconv.Atoi(m[2])
	for k := n + 1; k <= n+levels; k++ {
		cand := setSchema(head, m[1]+strconv.Itoa(k))
		out, err := cand.Render()
		if err != nil {
			return nil, err
		}
		if admit(packPath, out) == nil {
			return out, nil
		}
	}
	return nil, fmt.Errorf("%w: the engine loader refuses the merged pack at its schema and the next %d levels: %v", ErrAdmission, levels, first)
}

// AdmitFiles admits a rule pack with the engine loader of its family, using
// the registry files that sit beside the pack file (landscape-projects.json
// and priority-portfolio.json for the CNCF pack, projects.json for the
// community pack).
func AdmitFiles(packPath string, raw []byte) error {
	var head struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return err
	}
	dir := filepath.Dir(packPath)
	switch {
	case strings.HasPrefix(head.Schema, "prufyx.io/cncf-source-rule-pack/"):
		l, err := os.ReadFile(filepath.Join(dir, "landscape-projects.json"))
		if err != nil {
			return err
		}
		p, err := os.ReadFile(filepath.Join(dir, "priority-portfolio.json"))
		if err != nil {
			return err
		}
		_, err = cncfcheck.CheckPackFiles(l, p, raw)
		return err
	case strings.HasPrefix(head.Schema, "prufyx.io/community-project-source-rule-pack/"):
		r, err := os.ReadFile(filepath.Join(dir, "projects.json"))
		if err != nil {
			return err
		}
		_, err = projectcheck.CheckPackFiles(r, raw)
		return err
	}
	return fmt.Errorf("unknown pack schema %q", head.Schema)
}

// setMember replaces the value of an existing member at path in a JSON
// object, keeping the order of every member. It fails when the path does
// not exist.
func setMember(raw []byte, path []string, value []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("not an object")
	}
	var buf bytes.Buffer
	buf.WriteByte('{')
	found := false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		if key == path[0] {
			found = true
			if len(path) == 1 {
				val = value
			} else if val, err = setMember(val, path[1:], value); err != nil {
				return nil, err
			}
		}
		if buf.Len() > 1 {
			buf.WriteByte(',')
		}
		k, _ := json.Marshal(key)
		buf.Write(k)
		buf.WriteByte(':')
		buf.Write(val)
	}
	if !found {
		return nil, fmt.Errorf("no member %s", path[0])
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// newFactsHint names the facts the added rules require that no rule of the
// base pack uses. The engine refuses a rule whose fact its registry does
// not define, and says no more than that the pack failed its checks, so the
// names are the first thing to look at.
func newFactsHint(base, head *Pack, allowed map[string]bool) string {
	type entryFacts struct {
		RequiredFacts []struct {
			ID string `json:"id"`
		} `json:"requiredFacts"`
	}
	used := map[string]bool{}
	for _, e := range base.Entries {
		var f entryFacts
		if json.Unmarshal(e, &f) == nil {
			for _, rf := range f.RequiredFacts {
				used[rf.ID] = true
			}
		}
	}
	missing := map[string]bool{}
	for _, e := range head.Entries {
		v, err := viewOf(e)
		if err != nil || !allowed[v.Rule.ID] {
			continue
		}
		var f entryFacts
		if json.Unmarshal(e, &f) == nil {
			for _, rf := range f.RequiredFacts {
				if !used[rf.ID] {
					missing[rf.ID] = true
				}
			}
		}
	}
	if len(missing) == 0 {
		return ""
	}
	names := make([]string, 0, len(missing))
	for n := range missing {
		names = append(names, n)
	}
	sort.Strings(names)
	return "\nhint: the added rules require facts no rule of the pack uses yet (the engine's fact registry must define them): " + strings.Join(names, ", ")
}

// componentOf is the rule subject component of a repository key
// ("github.com/owner/name" is "pkg:github/owner/name"), lowercase like the
// catalog's subject components (cncfcheck.subjectComponent).
func componentOf(repo string) string {
	return "pkg:github/" + strings.ToLower(strings.TrimPrefix(repo, "github.com/"))
}

// supersedes requires that a run may withdraw a rule: the run is not older
// than the rule, was produced by the code that derived the rule, and read both
// commits of its pair, each of which the rule cites (and no other). A run that fails any of these says nothing about
// whether the rule still holds.
func supersedes(run *Run, pair *extract.PairRecord, v entryView) error {
	ev := v.Rule.Evidence
	runAt, err1 := time.Parse(time.RFC3339, run.Manifest.DerivedAt)
	ruleAt, err2 := time.Parse(time.RFC3339, ev.DerivedAt)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("%w: rule %s or the run has no readable derivedAt", ErrStale, v.Rule.ID)
	}
	if runAt.Before(ruleAt) {
		return fmt.Errorf("%w: the run was derived at %s, before rule %s (%s)", ErrStale, run.Manifest.DerivedAt, v.Rule.ID, ev.DerivedAt)
	}
	if ev.Extractor == nil || ev.Extractor.CodeDigest == "" || ev.Extractor.CodeDigest != run.Manifest.Extractor.CodeDigest {
		return fmt.Errorf("%w: rule %s was derived by other code than the run's", ErrStale, v.Rule.ID)
	}
	if len(ev.Sources) == 0 {
		return fmt.Errorf("%w: rule %s cites no source", ErrStale, v.Rule.ID)
	}
	var citesFrom, citesTo bool
	for _, s := range ev.Sources {
		if s.Revision != pair.FromCommit && s.Revision != pair.ToCommit {
			return fmt.Errorf("%w: rule %s cites commit %s, which the run's pair %s -> %s did not read", ErrStale, v.Rule.ID, s.Revision, pair.From, pair.To)
		}
		citesFrom = citesFrom || s.Revision == pair.FromCommit
		citesTo = citesTo || s.Revision == pair.ToCommit
	}
	if !citesFrom || !citesTo {
		return fmt.Errorf("%w: rule %s does not cite both commits of the run's pair %s -> %s", ErrStale, v.Rule.ID, pair.From, pair.To)
	}
	return nil
}

// schemaNotLower reports whether the head schema is the base schema or a
// higher level of the same family (".../v1alphaN"); a schema that does not
// have that shape must be unchanged.
func schemaNotLower(base, head json.RawMessage) bool {
	var b, h string
	if json.Unmarshal(base, &b) != nil || json.Unmarshal(head, &h) != nil {
		return false
	}
	if b == h {
		return true
	}
	bm, hm := schemaRE.FindStringSubmatch(b), schemaRE.FindStringSubmatch(h)
	if bm == nil || hm == nil || bm[1] != hm[1] {
		return false
	}
	bn, _ := strconv.Atoi(bm[2])
	hn, _ := strconv.Atoi(hm[2])
	return hn >= bn
}
