// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// A line review that was withdrawn is deleted from the embedded pack, but a
// store package signed before that still carries it and would answer PASS with
// it. This table is the embedded tombstone of those reviews: it binds the line
// reviews of knowledge selected from a store, as embedded_withdrawal.go binds
// its rules.
//
// It identifies a review by component, release line and fact family (every
// entry is of the custom-resource versions family). A store review of a listed
// line is used only when its evidence.reviewedAt is strictly after
// reviewWithdrawnAt, that is, a review recorded after the withdrawal. The
// instant is one for all entries and is not earlier than any of the withdrawn
// reviews. Nothing else re-activates a line: not the store revision, its
// publication or import time, a later validUntil, different releases or
// different content. A dropped review leaves the line not attested (UNKNOWN).
const reviewWithdrawnAt = "2026-12-06T00:00:00Z"

// withdrawnLineReviews lists, per component, the release lines whose
// custom-resource versions review is withdrawn.
var withdrawnLineReviews = map[string][]string{
	"pkg:github/antrea-io/antrea":                  {"2.6", "2.7"},
	"pkg:github/cert-manager/cert-manager":         {"1.17", "1.18", "1.19", "1.20", "1.21"},
	"pkg:github/chaosblade-io/chaosblade-operator": {"1.5"},
	"pkg:github/cloudnative-pg/cloudnative-pg":     {"1.26", "1.27", "1.28", "1.29", "1.30"},
	"pkg:github/crossplane/crossplane":             {"2.3", "2.4"},
	"pkg:github/istio/istio":                       {"1.27", "1.28", "1.29", "1.30", "1.31"},
	"pkg:github/kubernetes-sigs/gateway-api":       {"1.2", "1.3", "1.5"},
	"pkg:github/longhorn/longhorn":                 {"1.11", "1.12", "1.13"},
	"pkg:github/openkruise/kruise":                 {"1.5", "1.6", "1.7", "1.8", "1.9"},
	"pkg:github/ricoberger/vault-secrets-operator": {"1.24", "1.25"},
	"pkg:github/rook/rook":                         {"1.17"},
	"pkg:github/strimzi/strimzi-kafka-operator":    {"0.50", "0.51", "1.1", "1.2", "1.3"},
	"pkg:github/velero-io/velero":                  {"1.14", "1.15", "1.16", "1.17", "1.18"},
}

// storeAttestations admits a store's line attestation section exactly as
// admitAttestations does, over the whole section, and then leaves out of the
// index every review the embedded tombstone withdraws. A review time that does
// not parse is an integrity failure. The store's own bytes are not changed.
func storeAttestations(section json.RawMessage, present bool, entries []Entry) (lineattest.Index, error) {
	index, err := admitAttestations(section, present, entries)
	if err != nil || !present {
		return index, err
	}
	atts, err := lineattest.Parse(section)
	if err != nil {
		return lineattest.Index{}, ErrIntegrity
	}
	withdrawnAt, err := constraintengine.ParseUTC(reviewWithdrawnAt)
	if err != nil {
		return lineattest.Index{}, ErrIntegrity
	}
	kept := make([]lineattest.LineAttestation, 0, len(atts))
	for _, a := range atts {
		if a.FactFamily == lineattest.FamilyCustomResourceVersions && slices.Contains(withdrawnLineReviews[a.Component], a.Line) {
			var reviewed time.Time
			if reviewed, err = constraintengine.ParseUTC(a.Evidence.ReviewedAt); err != nil {
				return lineattest.Index{}, ErrIntegrity
			}
			if !reviewed.After(withdrawnAt) {
				continue
			}
		}
		kept = append(kept, a)
	}
	return lineattest.NewIndex(kept), nil
}
