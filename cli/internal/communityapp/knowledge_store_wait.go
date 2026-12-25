// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import "github.com/prufyx/prufyx/cli/internal/knowledge"

// storeWait is what a command knows of the local database when it tells the
// user what to do next. The text of a refusal says what the store is in, not
// only what the run did: a second refusal of the same expired package changes
// nothing, and the database still waits.
type storeWait int

const (
	// waitUnread: the command did not read the store (db import, a package
	// kept by the user, a profile without a default store).
	waitUnread storeWait = iota
	// waitNone: the store was read and nothing in it waits for a package.
	waitNone
	// waitNewer: the trust state is ahead of the selection; checks wait until a
	// newer package is imported.
	waitNewer
	// waitFirstImport: a first import was interrupted and its mark is in the
	// store; scans and checks that use the store can be refused.
	waitFirstImport
)

// waitFromStatus maps the status read before an update to what is known. A
// state that is not named here (an integrity failure, an unreadable store) is
// not read as "nothing waits".
func waitFromStatus(status knowledge.Status) storeWait {
	switch status.State {
	case "TRUST_ADVANCED":
		return waitNewer
	case "RECOVERY_REQUIRED":
		// Only a store without any trust state is a first import. One with a
		// state may clear its mark on the next run, and is not named here.
		if status.TrustSource == "none" {
			return waitFirstImport
		}
	case "READY", "EXPIRED", "NO_SELECTION":
		return waitNone
	}
	return waitUnread
}
