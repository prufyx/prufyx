// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"math"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// renewalNoQueue is added to a refusal in a merge queue run.
const renewalNoQueue = "a merge queue run admits no automated loosening change: while the renewal switch is on, main has no merge queue and such a change is merged directly"

// Who produced a change, as far as the renewal checks are concerned.
type renewalProducer int

const (
	// producerPerson: author, sender and every commit are identified and none
	// is automated.
	producerPerson renewalProducer = iota
	producerFactory
	// producerRenewal: the change is the renewal automation's alone.
	producerRenewal
	// producerMixed: the renewal automation took part, but the change is not
	// its alone.
	producerMixed
	// producerAutomation: another application account.
	producerAutomation
	// producerUnknown: the author or a commit cannot be identified.
	producerUnknown
)

func (p renewalProducer) String() string {
	return [...]string{"a person", "the factory automation", "the renewal automation", "the renewal automation mixed with others", "another automation account", "an unidentified producer"}[p]
}

func foldIn(login string, set []string) bool {
	for _, s := range set {
		if s != "" && strings.EqualFold(login, s) {
			return true
		}
	}
	return false
}

// producerOf identifies the producer from the author, the sender and every
// commit. The merge queue as sender says nothing about authorship; in its runs
// alone the commit list may end elsewhere than at the checked commit.
func producerOf(opts Options, state renewalState) renewalProducer {
	factory := append([]string{opts.BotLogin, DefaultBotLogin}, state.factory...)
	queued := opts.Sender == mergeQueueLogin
	logins := []string{opts.Author}
	if !queued {
		logins = append(logins, opts.Sender)
	}
	unknown := opts.Author == "" || opts.Sender == ""
	list := opts.Commits
	if list == nil || len(list.Commits) == 0 || list.TotalCommits != len(list.Commits) {
		unknown = true
	}
	if list != nil {
		for _, c := range list.Commits {
			for _, who := range []*loginField{c.Author, c.Committer} {
				if who == nil || who.Login == "" {
					unknown = true
					continue
				}
				logins = append(logins, who.Login)
			}
		}
		if n := len(list.Commits); !queued && n > 0 && list.Commits[n-1].SHA != opts.HeadSHA {
			unknown = true
		}
	}
	isFactory, isRenewal, isBot := false, false, false
	for _, l := range logins {
		switch {
		case foldIn(l, factory):
			isFactory = true
		case foldIn(l, state.renewal):
			isRenewal = true
		case strings.HasSuffix(strings.ToLower(l), "[bot]"):
			isBot = true
		}
	}
	switch {
	case isFactory && isRenewal:
		return producerMixed
	case isFactory:
		return producerFactory
	case isRenewal:
		own := state.sw.RenewalIdentity
		if own == "" || opts.Author != own || opts.Sender != own ||
			len(commitListReasons(opts, own, true, "the renewal automation")) > 0 {
			return producerMixed
		}
		return producerRenewal
	case isBot:
		return producerAutomation
	case unknown:
		return producerUnknown
	}
	return producerPerson
}

// renewalShape is a change of an existing mechanical rule, line attestation or
// served list in force on both sides under one extractor: both sides'
// extractor and times, and same, which reports whether the head equals the
// base once the named evidence members are replaced by the base's.
type renewalShape struct {
	extractor                [2]constraintengine.Extractor
	derived, reviewed, until [2]string
	same                     func(fields []string) bool
}

// renewalShapeOf reads the shape of c, or says why c is none.
func renewalShapeOf(c *Change) (renewalShape, string) {
	var (
		s            renewalShape
		basis, state [2]string
	)
	switch {
	case c.Section == "" && c.base != nil && c.head != nil:
		for i, e := range []*entry{c.base, c.head} {
			v := e.Evidence
			basis[i], state[i] = e.effectiveBasis(), v.State
			s.derived[i], s.reviewed[i], s.until[i] = v.DerivedAt, v.ReviewedAt, v.ValidUntil
			if v.Extractor == nil {
				return s, "no extractor is recorded"
			}
			s.extractor[i] = *v.Extractor
		}
		s.same = func(fields []string) bool {
			rest := deepCopy(c.head.generic)
			for _, f := range fields {
				v, ok := lookup(c.base.generic, "rule", "evidence", f)
				if !setOrDelete(rest, v, ok, "rule", "evidence", f) {
					return false
				}
			}
			return bytes.Equal(canonicalOf(rest), canonicalOf(c.base.generic))
		}
		if state[0] != "active" || state[1] != "active" {
			return s, "the rule is not active on both sides"
		}
	case (c.Section == sectionAttestations || c.Section == sectionServed) && c.rbase != nil && c.rhead != nil:
		for i, r := range []*record{c.rbase, c.rhead} {
			basis[i], state[i] = r.Basis, r.State
			s.derived[i], s.reviewed[i], s.until[i] = r.DerivedAt, r.ReviewedAt, r.ValidUntil
			if r.Extractor == nil {
				return s, "no extractor is recorded"
			}
			s.extractor[i] = *r.Extractor
		}
		s.same = func(fields []string) bool { return onlyEvidenceDiffers(c.rbase, c.rhead, fields...) }
		if state[0] != "active" || state[1] != "active" {
			return s, "the record is not in force on both sides"
		}
	default:
		return s, "not a change of an existing mechanical rule, line attestation or served list"
	}
	if basis[0] != "mechanical" || basis[1] != "mechanical" {
		return s, "the record is not mechanical on both sides"
	}
	if s.extractor[0].ID == "" || s.extractor[0].ID != s.extractor[1].ID {
		return s, "the extractor differs"
	}
	return s, ""
}

// renewalClassOf names the renewal class of a change at the gate's clock, or
// says why it is in none. Only a mechanical record that was and stays in force
// and differs from the base in its times and in nothing else is in a class; a
// line attestation of the extractors newBuildRefusal names may also differ in
// its extractor's version and code digest.
func renewalClassOf(c *Change, now time.Time) (string, string) {
	s, why := renewalShapeOf(c)
	if why != "" {
		return "", why
	}
	var at [5]time.Time
	for i, v := range []string{s.derived[0], s.derived[1], s.reviewed[1], s.until[0], s.until[1]} {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return "", "a time is unreadable"
		}
		at[i] = t
	}
	oldDerived, newDerived, newReviewed, oldUntil, newUntil := at[0], at[1], at[2], at[3], at[4]
	switch {
	case !newDerived.After(oldDerived):
		return "", "derivedAt is not later"
	case newDerived.After(now.Add(derivationClockSkew)):
		return "", "derivedAt is ahead of the gate's clock"
	case !newReviewed.Equal(newDerived):
		return "", "reviewedAt is not derivedAt"
	case !newUntil.After(oldUntil):
		return "", "validUntil is not later"
	case !newUntil.After(newDerived) || newUntil.Sub(newDerived) > MaxRenewedLease:
		return "", "validUntil is not within 90 days after derivedAt"
	}
	if s.extractor[0].Version == s.extractor[1].Version && s.extractor[0].CodeDigest == s.extractor[1].CodeDigest {
		if !s.same([]string{"derivedAt", "reviewedAt", "validUntil"}) {
			return "", "more than the times differ under the same extractor build"
		}
		return RenewalClassTimeOnly, ""
	}
	if why := newBuildRefusal(c, s.extractor[0], s.extractor[1]); why != "" {
		return "", why
	}
	return RenewalClassNewBuild, ""
}

// renewalOutputPath reports whether the renewal automation may change a path:
// the packs, their attestations, the generated files and generated blocks.
func renewalOutputPath(opts Options, blocks map[string]bool, p string) bool {
	for _, spec := range opts.Layout.Packs {
		if p == spec.Path || p == spec.AttestationPath {
			return true
		}
	}
	for _, g := range opts.Layout.Generated {
		if p == g.JSONPath || p == g.MarkdownPath {
			return true
		}
	}
	return blocks[p]
}

// renewalCheck refuses the loosening changes the base's switch and approval do
// not allow. It never admits a change: it only fails one.
//
// While the switch is on, the renewal automation renews only under a usable
// approval, and the factory automation renews nothing (factoryChangeRefusal):
// what it adds must be new, so nothing removed or lapsed can come back under
// another change, and an existing record it re-derived with other content
// passes as before the switch. Every other loosening of an automated or
// unidentified producer is refused. Both need a pull request run: a merge
// queue run is refused.
func (r *Report) renewalCheck(ctx context.Context, cls *Classification, opts Options, state renewalState, loadKeys func() (*ApprovalKeys, error)) {
	var until time.Time
	var approvalErr error
	if state.on {
		if approvalErr = state.err; approvalErr == nil {
			until, approvalErr = usableRenewalApproval(opts, state.sw, loadKeys)
		}
		switch left := until.Sub(opts.Now); {
		case approvalErr != nil:
			r.alarm(AlarmRenewalApproval, "the renewal approval is not usable, automated renewals are refused: %s", logSafe(approvalErr.Error()))
		case left <= RenewalAlarmAhead:
			r.alarm(AlarmRenewalApproval, "the renewal approval stops being usable at %s, in %d days: a new owner approval is needed before then", until.UTC().Format(time.RFC3339), int(math.Floor(left.Hours()/24)))
		}
	}

	producer := producerOf(opts, state)
	involved := producer == producerRenewal || producer == producerMixed
	loosening, refused := 0, []string{}
	var (
		seen       map[string]bool
		seenErr    error
		seenLoaded bool
	)
	history := func() (map[string]bool, error) {
		if !seenLoaded {
			seenLoaded = true
			seen, seenErr = recordHistory(ctx, opts.History, opts.Layout, opts.Base)
		}
		return seen, seenErr
	}
	refuse := func(c *Change, why string) {
		c.OK, c.Proof = false, ""
		why = "renewal approval: " + why
		if state.on && opts.Sender == mergeQueueLogin {
			why += "; " + renewalNoQueue
		}
		if c.Detail != "" {
			why = c.Detail + "; " + why
		}
		c.Detail = why
		refused = append(refused, c.Pack+"/"+logSafe(c.RuleID))
	}
	for _, c := range cls.Changes {
		if c.Class != ClassLoosening {
			continue
		}
		loosening++
		switch {
		case !state.on:
			if involved {
				refuse(c, "the renewal automation loosens nothing while the renewal switch is off")
			}
		case producer == producerPerson:
			// The approval binds automation only; the change needs its own
			// proof as before.
		case producer == producerFactory:
			if why := factoryChangeRefusal(c, cls, opts, state, history); why != "" {
				refuse(c, "the renewal switch is on and this loosening change comes from "+producer.String()+": "+why)
			}
		case producer != producerRenewal:
			refuse(c, "the renewal switch is on and this loosening change comes from "+producer.String())
		case approvalErr != nil:
			refuse(c, logSafe(approvalErr.Error()))
		case c.Proof != ProofRederived:
			refuse(c, "the renewal automation's renewal is admitted only when re-derived")
		default:
			if class, why := renewalClassOf(c, opts.Now); class == "" {
				refuse(c, "the renewal automation only renews, and this change is in no approved renewal class: "+why)
			}
		}
	}
	var foreign []string
	if involved {
		blocks := opts.Layout.admittedBlocks(opts.Base, opts.Head, false)
		for _, p := range r.ChangedPaths {
			if !renewalOutputPath(opts, blocks, p) {
				foreign = append(foreign, p)
			}
		}
	}
	r.add(checkRenewal, len(refused) == 0 && len(foreign) == 0, "switch %s; %d loosening changes from %s; %d refused%s; %d files the renewal automation may not change%s",
		map[bool]string{true: "on", false: "off"}[state.on], loosening, producer, len(refused), listDetail(refused), len(foreign), listDetail(foreign))
}

// renewalControlPath reports whether rel is the switch, the approval, the pins
// file or anything at or under their places, whatever the spelling. A file
// where the directory belongs is one too.
func renewalControlPath(rel string) bool {
	lower := strings.ToLower(rel)
	for _, p := range []string{RenewalDir, RenewalPinsPath} {
		if lower == p || strings.HasPrefix(lower, p+"/") {
			return true
		}
	}
	return false
}

// renewalControlCheck guards the switch, the approval and the pins file, and,
// while the switch is on, the kill switch's removal. It judges the head's files
// under the base's state, so no change is judged by what it brings. A change of
// pinned code or a new approval needs no usable approval, so neither can lock
// the other out.
func (r *Report) renewalControlCheck(opts Options, state renewalState, loadKeys func() (*ApprovalKeys, error)) {
	person := !botChange(opts) && producerOf(opts, state) == producerPerson
	const onlyPerson = "only a person may change this: the author, the sender and every commit must be identified and none automated"
	changed := 0
	var bad []string
	for _, p := range r.ChangedPaths {
		var why string
		switch {
		case state.on && p == opts.Layout.PausePath && !opts.Head.Exists(p):
			if !person {
				why = onlyPerson
			}
		case !renewalControlPath(p):
			continue
		case !person:
			why = onlyPerson
		case p == RenewalPinsPath:
		case p == RenewalApprovalPath:
			why = renewalApprovalChange(opts, loadKeys)
		case p == RenewalSwitchPath:
			why = renewalSwitchChange(opts, state, loadKeys)
		default:
			why = "unexpected file"
		}
		changed++
		if why != "" {
			bad = append(bad, p+" ("+why+")")
		}
	}
	r.add(checkRenewalControl, len(bad) == 0, "%d renewal control files changed%s", changed, listDetail(bad))
}

// renewalApprovalChange lets an approval only move forward: it is never
// removed, and a new one verifies and was decided strictly later.
func renewalApprovalChange(opts Options, loadKeys func() (*ApprovalKeys, error)) string {
	head, err := opts.Head.ReadOptional(RenewalApprovalPath, maxApprovalBytes+1)
	if err != nil {
		return logSafe(err.Error())
	}
	if head == nil {
		return "a renewal approval is never removed; revoke it with a later signed record"
	}
	keys, err := loadKeys()
	if err != nil {
		return logSafe(err.Error())
	}
	next, _, err := verifyRenewalSignature(head, *keys, opts.Now)
	if err != nil {
		return logSafe(err.Error())
	}
	if foldIn(next.Record.FactoryIdentity, []string{opts.Owner}) {
		return "an owner is not an automation identity"
	}
	if next.Record.Decision == ApprovalDecisionApprove {
		if until, err := time.Parse(time.RFC3339, next.Record.NotAfter); err != nil || !opts.Now.Before(until) {
			return "the new approval has expired"
		}
	}
	base, err := opts.Base.ReadOptional(RenewalApprovalPath, maxApprovalBytes+1)
	if err != nil {
		return logSafe(err.Error())
	}
	if base == nil {
		return ""
	}
	previous, err := decodeRenewalApproval(base)
	if err != nil {
		return "the base approval is unreadable, so a later decision cannot be established"
	}
	before, errB := time.Parse(time.RFC3339, previous.Record.DecidedAt)
	after, errA := time.Parse(time.RFC3339, next.Record.DecidedAt)
	if errB != nil || errA != nil || !after.After(before) {
		return "an approval is replaced only by one decided strictly later"
	}
	return ""
}

// renewalSwitchChange makes the switch one-way: it goes on, or changes while
// on, only under an approval the base already holds, and never goes off. A
// switch that is off must already name proper identities.
func renewalSwitchChange(opts Options, state renewalState, loadKeys func() (*ApprovalKeys, error)) string {
	raw, err := opts.Head.ReadOptional(RenewalSwitchPath, maxApprovalBytes+1)
	if err != nil {
		return logSafe(err.Error())
	}
	if raw == nil {
		if state.on {
			return "the renewal switch is never turned off"
		}
		return ""
	}
	next, err := ParseRenewalSwitch(raw)
	if err != nil {
		return logSafe(err.Error())
	}
	if !next.Enabled && state.on {
		return "the renewal switch is never turned off"
	}
	if foldIn(next.FactoryIdentity, ownerLogins(opts, loadKeys)) {
		return "an owner is not an automation identity"
	}
	if next.FactoryIdentity != opts.BotLogin {
		return "the switch's factory identity is not the automation account this gate is configured with"
	}
	if !next.Enabled {
		return ""
	}
	if _, err := usableRenewalApproval(opts, next, loadKeys); err != nil {
		return "the switch is on only with a usable approval already in the base: " + logSafe(err.Error())
	}
	return ""
}
