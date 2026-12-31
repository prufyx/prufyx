// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import "time"

// What the onboarding signer takes from the gate, so that it judges by the
// gate's own code and not by a copy of it.

// OnboardingReadySchema is the schema of the admission's frame.
const OnboardingReadySchema = onboardingReadySchema

// ExpectedProfile is the published admission profile this code and the base
// key file give for one signer and one base.
func ExpectedProfile(keys ApprovalKeys, digest, identity, keyID, base, tree string, now time.Time) (PublishedGateProfile, error) {
	return publishedProfile(keys, digest, identity, keyID, base, tree, now)
}

// AdmissionSample is the review sample of a version 2 record.
func AdmissionSample(r OnboardingRecordV2) ([]int, error) {
	return admissionSample(r.OnboardingRecord, r.AdmissionBinding)
}

// BotSignerKindPaused reads the two pause variables as the gate does: all is
// the switch for every kind, list the comma-separated kinds. A list that is not
// made of known words pauses every kind.
func BotSignerKindPaused(all bool, list, kind string) bool {
	return parseBotPause(all, list).paused(kind)
}
