// SPDX-License-Identifier: AGPL-3.0-only

package lineattest

import (
	"encoding/json"
	"fmt"
)

// RecordWithoutEnd reports whether one line attestation's exact JSON carries no
// validUntil. It is an error when the member is missing from an attestation
// that needs one, and when the record cannot be read. A member that is present,
// even empty, is not a missing one: the caller reads it as a date and refuses
// what is none. A record without a factFamily (a served list, a path policy) is
// never without an end.
func RecordWithoutEnd(raw []byte) (bool, error) {
	var shape struct {
		FactFamily string                     `json:"factFamily"`
		Evidence   map[string]json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if _, present := shape.Evidence["validUntil"]; present {
		return false, nil
	}
	if !(LineAttestation{FactFamily: shape.FactFamily}).mayOmitEnd() {
		return false, fmt.Errorf("%w: evidence.validUntil is missing", ErrInvalid)
	}
	return true, nil
}
