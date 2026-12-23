// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"errors"
	"fmt"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
)

// PublicationClientFloor is the oldest client a publication of the present data
// form may name as its oldest supported client (and so as its minClientVersion).
// A client below it cannot read the form; it learns that from the index
// (exit 15, "upgrade prufyx") only while the package names a release that
// carries the form. It is a build-time constant: raising it is a code change.
const PublicationClientFloor = "v0.1.0-beta.3"

// ErrPublicationClientTooOld is joined with ErrIntegrity when a publication is
// built for an oldest supported client below PublicationClientFloor.
var ErrPublicationClientTooOld = fmt.Errorf("the oldest supported client is below %s, the first release that reads this knowledge; move the oldest-supported-client pin to that release or later before publishing", PublicationClientFloor)

func (p *listedPolicy) publicationFloorValue() string {
	if p.publicationFloor != "" {
		return p.publicationFloor
	}
	return PublicationClientFloor
}

// checkPublicationClient refuses a publication whose oldest supported client
// is not a version, or is below the floor of the data form.
func (p *listedPolicy) checkPublicationClient() error {
	floor := p.publicationFloorValue()
	if !buildidentity.ValidVersion(floor) {
		return errors.Join(ErrIntegrity, ErrPublicationClientInvalid)
	}
	if !buildidentity.ValidVersion(p.oldestClient) {
		return errors.Join(ErrIntegrity, ErrPublicationClientInvalid)
	}
	if !buildidentity.AtLeast(p.oldestClient, floor) {
		return errors.Join(ErrIntegrity, ErrPublicationClientTooOld)
	}
	return nil
}
