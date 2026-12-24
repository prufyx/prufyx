// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import "testing"

// Every flag scan searches the manifests for is one the preparer reads.
func TestContainerArgsRemovedFlagsMatchThePreparers(t *testing.T) {
	t.Parallel()
	for _, flag := range argsProjects["cortex"].removedFlags {
		wantBlocked(t, argsCortex(t, argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, "-"+flag+"=true"))), argsCortexRule)
	}
	subcommand := map[string]string{"shipper.ignore-unequal-block-size": "receive", "debug.advertise-compatibility-label": "store"}
	flags := argsProjects["thanos"].removedFlags
	if len(flags) != len(subcommand) {
		t.Fatalf("flags %q", flags)
	}
	for _, flag := range flags {
		wantBlocked(t, argsThanos(t, argsWorkload("StatefulSet", "s", argsContainer("thanos", argsThanosImage, subcommand[flag], "--"+flag+"=true"))), argsThanosRule)
	}
}
