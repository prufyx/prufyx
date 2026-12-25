// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"errors"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
)

// A stated minimum client version of a publication, on top of the one every
// publication already carries: a publication names its oldest supported client
// as minClientVersion (never below PublicationClientFloor), and a package with
// the listed attestation family names at least ListedFamilyFloor.
//
// A package whose old clients would read a fact, a family, a range, an operator
// or a custom-resource row with a changed meaning, and so can end in a wrong
// PASS, is not published for them. Setting both constants shuts every client
// below the version out: it refuses the package before it reads anything else
// (exit 15, "the package requires prufyx X or newer"). The reason is for the
// reviewer of the change, and is required: a version without one is refused.
//
// A minimum above the oldest supported client is NOT accepted by the publish
// workflow: the oldest-client gate there refuses a package that the pinned
// client turns away with "upgrade prufyx to >=" (knowledge-publish.yml, both
// the capability and the state mode), so nothing is published until the pin
// moves to a release at or above the minimum. That fails safe; it is not a way
// to shut out the oldest supported client.
//
// Both empty (the state today) adds nothing: the index carries the oldest
// supported client as its minimum, and nothing else changes.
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
