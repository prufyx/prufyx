// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import "testing"

// Each run below is a bot approval, complete in every control, that must not be
// admitted.

// Nothing but the run's own switch may open the bot path to core files.
func TestBotCoreIsClosedWithoutItsOwnSwitch(t *testing.T) {
	t.Parallel()
	newCoreRun(t).refused(t, "KNOWLEDGE_BOT_CORE", nil)
}

// One account writes both readings and makes up the two reader names.
func TestBotCoreReadingsOfTheOwnerLoginDoNotCount(t *testing.T) {
	t.Parallel()
	newCoreRun(t).refused(t, "KNOWLEDGE_BOT_READER_LOGIN", nil)
}

// The change rewrites the workflow that reports its required checks.
func TestBotCoreRefusesAChangeOfItsOwnChecks(t *testing.T) {
	t.Parallel()
	newCoreRun(t).refused(t, ".github/", nil)
}
