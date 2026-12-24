// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import "errors"

// Both constants are empty: the publication names no minimum client version
// beyond the one the listed attestation family needs (ListedFamilyFloor).
const (
	PublicationMinClientVersion = ""
	PublicationMinClientReason  = ""
)

// ErrMinClientDeclaration is joined with ErrIntegrity when the stated minimum
// client version of a publication is incomplete or not a version.
var ErrMinClientDeclaration = errors.New("the stated minimum client version of the publication is incomplete or not a version")

func raiseMinClient(index *externalIndexDocument, version, reason string) error {
	return nil
}
