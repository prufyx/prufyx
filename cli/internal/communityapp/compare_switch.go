// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"time"

	"github.com/prufyx/prufyx/cli/internal/optionsrecord/shipped"
)

// compareShipped replaces the option records built into the program. Test seam;
// nil is those records, and no flag or variable of the environment sets it.
var compareShipped func() (*shipped.Set, error)

// compareClock is the clock of the knowledge check of compare. Test seam; nil
// is the real time.
var compareClock func() time.Time

// compareCommand is the name of the command that compares two renders.
const compareCommand = "compare"

// compareReleased switches the command on in a released program. While it is
// false the command does not exist.
const compareReleased = true

// compareEnabled is compareReleased; tests switch it on.
var compareEnabled = compareReleased
