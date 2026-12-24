// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"errors"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
)

// The minimum client version of a publication, for a reason other than the
// listed attestation family (which names ListedFamilyFloor by itself).
//
// A package whose old clients would read a fact, a family, a range, an operator
// or a custom-resource row with a changed meaning, and so can end in a wrong
// PASS, is not published for them. Setting both constants shuts every client
// below the version out: it refuses the package before it reads anything else
// (exit 15, "the package requires prufyx X or newer"). The reason is for the
// reviewer of the change, and is required: a version without one is refused.
// The oldest supported client is shut out like any other below the version; the
// oldest-supported-client gate accepts that only as exit 15 with the too-new
// text.
//
// Both empty (the state today) states nothing: the index carries a minimum only
// when the listed family needs it, and the bytes of the package do not change.
const (
	PublicationMinClientVersion = ""
	PublicationMinClientReason  = ""
)

// ErrMinClientDeclaration is joined with ErrIntegrity when the stated minimum
// client version of a publication is incomplete or not a version.
var ErrMinClientDeclaration = errors.New("the stated minimum client version of the publication is incomplete or not a version")

// raiseMinClient writes a stated minimum client version into the index. Both
// empty changes nothing; a version without a reason, a reason without a
// version, a reason that is blank, or a version that is not vMAJOR.MINOR.PATCH
// with an optional prerelease is refused. It only raises: a minimum the index
// already has (the listed family's floor) stays when it is higher. A nil index
// is refused.
func raiseMinClient(index *externalIndexDocument, version, reason string) error {
	if index == nil {
		return ErrIntegrity
	}
	if version == "" && reason == "" {
		return nil
	}
	if version == "" || strings.TrimSpace(reason) == "" || !strings.HasPrefix(version, "v") || strings.Contains(version, "+") || !buildidentity.ValidVersion(version) {
		return errors.Join(ErrIntegrity, ErrMinClientDeclaration)
	}
	if index.MinClientVersion == "" || !buildidentity.AtLeast(index.MinClientVersion, version) {
		index.MinClientVersion = version
	}
	return nil
}
