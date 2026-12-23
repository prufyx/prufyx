// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"

	"github.com/prufyx/prufyx/cli/internal/k8sremovals"
)

// RemovedAt returns the release line since which Kubernetes does not serve the
// apiVersion and kind, when that line is at or below targetLine ("1.34"). It
// reads the removals, and applies the test, that the scan applies to count an
// object as not served.
func RemovedAt(apiVersion, kind, targetLine string) (string, bool) {
	group, version, found := strings.Cut(apiVersion, "/")
	if !found {
		group, version = "", apiVersion
	}
	for _, removal := range k8sremovals.AdmissionRemovedVersions() {
		if removalApplies(removal, group, version, kind, targetLine) {
			return removal.Line, true
		}
	}
	return "", false
}
