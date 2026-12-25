// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

// PinnedLeaseMinClientVersion is the version the oldest supported client must
// reach before the knowledge gate admits a rule on a pinned lease
// (evidence.lease "pinned", knowledgegate). Clients that read the field exist
// since v0.1.0-beta.2, but the door is CLOSED ON PURPOSE: the value is far
// above every release, so no pin of the oldest supported client reaches it, now
// or when the pin moves with later releases. No pinned rule is in the pack, and
// none is admitted until the door is opened.
//
// Opening it is a decision of its own, not a side effect of moving the pin: it
// needs a ruling on who may sign a pinned-lease statement and on how a rule
// that runs ten years stays reviewed, and it is a code change of this constant
// to the first release that should admit them.
// TestPinnedLeaseDoorIsClosed holds the door shut until then. It is a
// build-time constant.
const PinnedLeaseMinClientVersion = "v999.0.0"
