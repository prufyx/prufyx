// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin

import "time"

// BaselineUsable checks that a comparison is backed by the current, fresh
// resolution of its exact repository and baseline. Owner-choice callers must
// also verify the choice against the supplied owner baseline file.
func BaselineUsable(result ClassResult, repo RepoResolution, lines []LineResolution, now time.Time, maxAge time.Duration) bool {
	if result.Stale || repo.Stale || result.Owner != repo.Owner || result.Repo != repo.Repo || result.NewCommit == "" {
		return false
	}
	at, ok := repo.EvidenceAt()
	if !ok || !freshEvidence(at, now, maxAge) {
		return false
	}
	switch result.Baseline {
	case "", BaselineLatest:
		return repo.Status == repoResolved && result.BaselineTag != "" && result.BaselineTag == repo.CurrentTag && result.NewCommit == repo.CurrentCommit && result.Resolution == repo.Resolution
	case BaselineOwnerChoice:
		ob := repo.OwnerBaseline
		return repo.Status == repoPendingAmbiguous && ob != nil && result.BaselineEntryDigest != "" && ob.EntryDigest == result.BaselineEntryDigest && ob.Tag == result.BaselineTag && ob.Commit == result.NewCommit
	case BaselineReleaseLine, BaselineTagLine:
		if repo.Status != repoResolved && repo.Status != repoPendingAmbiguous {
			return false
		}
		basis := ""
		consistent := LineBaselineConsistent(result.PinnedTag, result.BaselineTag, result.BaselineLine)
		if result.Baseline == BaselineTagLine {
			basis = LineBasisGitTags
			consistent = TagLineBaselineConsistent(result.PinnedTag, result.BaselineTag, result.BaselineLine)
		}
		if !consistent {
			return false
		}
		for _, line := range lines {
			if line.Owner == result.Owner && line.Repo == result.Repo && line.Line == result.BaselineLine && line.Basis == basis && line.Status == lineResolved && line.Tag == result.BaselineTag && line.Commit == result.NewCommit && !line.Stale {
				at, ok := line.EvidenceAt()
				if ok && freshEvidence(at, now, maxAge) {
					return true
				}
			}
		}
	}
	return false
}

func freshEvidence(at, now time.Time, maxAge time.Duration) bool {
	return !at.After(now) && now.Sub(at) <= maxAge
}
