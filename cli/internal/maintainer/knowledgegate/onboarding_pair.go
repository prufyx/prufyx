// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"fmt"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Which release pair O6 derives. A batch is signed on the newest pair of the
// moment, and the project may release again before the batch merges. On the
// pull request (and only there, see Options.SignedPairGrace) the dry run of a
// project of kind new may still run on the signed pair, with at most
// maxNewerPairs pairs above it. Every other check of the dry run then runs on
// the signed pair. The newer pair is named in the output and checked by
// nothing here.

// pairRule is the rule the dry run chooses its pair by. The zero value is the
// strict one.
type pairRule int

const (
	// pairNewestOnly admits the newest pair the target names, nothing else.
	pairNewestOnly pairRule = iota
	// pairSignedOneNewer also admits the signed pair while at most
	// maxNewerPairs pairs have a later release.
	pairSignedOneNewer
)

// maxNewerPairs bounds how far the signed pair may be behind. It is a
// constant on purpose, never a flag or a variable of a run.
const maxNewerPairs = 1

const newerPairNotChecked = "newer pair not checked"

// SignedPairGraceUse records that a project's signed pair was derived although
// a newer pair exists upstream.
type SignedPairGraceUse struct {
	Project string         `json:"project"`
	Signed  OnboardingPair `json:"signed"`
	Newer   OnboardingPair `json:"newer"`
	Status  string         `json:"status"`
}

func (o Options) pairRule() pairRule {
	if o.SignedPairGrace {
		return pairSignedOneNewer
	}
	return pairNewestOnly
}

// choosePair picks the pair to derive from the extractor's own list: the
// newest one (the greatest later version, then the greatest earlier one), or,
// under pairSignedOneNewer, the pair whose two tags and two commits are all
// the signed ones when one to maxNewerPairs pairs have a later release; newer
// is then the newest of those. In every other case the newest pair is chosen,
// and the caller refuses it unless it is the signed one.
func choosePair(pairs []extract.VersionPair, signed OnboardingPair, rule pairRule) (chosen extract.VersionPair, newer *extract.VersionPair, ok bool) {
	if len(pairs) == 0 {
		return extract.VersionPair{}, nil, false
	}
	best := pairs[0]
	for _, p := range pairs[1:] {
		if c := compareVersions(p.To, best.To); c > 0 || (c == 0 && compareVersions(p.From, best.From) > 0) {
			best = p
		}
	}
	if rule != pairSignedOneNewer {
		return best, nil, true
	}
	for _, p := range pairs {
		if p.FromTag != signed.FromTag || p.FromCommit != signed.FromCommit || p.ToTag != signed.ToTag || p.ToCommit != signed.ToCommit {
			continue
		}
		above := 0
		for _, q := range pairs {
			if compareVersions(q.To, p.To) > 0 {
				above++
			}
		}
		if above >= 1 && above <= maxNewerPairs {
			n := best
			return p, &n, true
		}
		break
	}
	return best, nil, true
}

// signedPairGraceUse is the record of one use of the grace.
func signedPairGraceUse(slug string, signed OnboardingPair, newer extract.VersionPair) SignedPairGraceUse {
	return SignedPairGraceUse{
		Project: logSafe(slug),
		Signed:  signed,
		Newer:   OnboardingPair{FromTag: logSafe(newer.FromTag), FromCommit: newer.FromCommit, ToTag: logSafe(newer.ToTag), ToCommit: newer.ToCommit},
		Status:  newerPairNotChecked,
	}
}

// text is the line of one use. It starts with what was not checked, so a cut
// alarm keeps it.
func (u SignedPairGraceUse) text() string {
	return fmt.Sprintf("%s: %s: newer pair %s -> %s, signed pair %s -> %s", newerPairNotChecked, u.Project,
		u.Newer.FromTag, u.Newer.ToTag, logSafe(u.Signed.FromTag), logSafe(u.Signed.ToTag))
}

func signedPairGraceDetail(uses []SignedPairGraceUse) string {
	if len(uses) == 0 {
		return ""
	}
	lines := make([]string, len(uses))
	for i, u := range uses {
		lines[i] = u.text()
	}
	return "; " + strings.Join(lines, "; ")
}
