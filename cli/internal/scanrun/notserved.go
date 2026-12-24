// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/k8sremovals"
)

// ServedInstead names the apiVersions of the same group that the removal of
// apiVersion and kind records as served and that the target still serves; none
// when the removals record none.
func ServedInstead(apiVersion, kind, targetLine string) []string {
	group, version, found := strings.Cut(apiVersion, "/")
	if !found {
		group, version = "", apiVersion
	}
	var out []string
	for _, removals := range k8sremovals.ByTargetMinor() {
		for _, removal := range removals {
			if removal.Group != group || removal.Removed != version || !slices.Contains(removal.Kinds, kind) {
				continue
			}
			for _, served := range removal.Served {
				name := served
				if group != "" {
					name = group + "/" + served
				}
				if _, removed := RemovedAt(name, kind, targetLine); !removed {
					out = append(out, name)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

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
