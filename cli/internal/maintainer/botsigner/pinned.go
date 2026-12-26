// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"strings"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// ownSources hold the signer's code and the strict JSON reader it judges its
// input with.
var ownSources = []string{
	"cli/internal/maintainer/botsigner/",
	"cli/internal/strictjson/",
	"cli/cmd/prufyx-bot-signer/",
}

// pinnedRequired must be pinned files of both commits: without them a
// comparison of two sets says nothing.
var pinnedRequired = []string{
	"cli/internal/maintainer/knowledgegate/onboarding_gate.go",
	"cli/internal/maintainer/knowledgegate/onboarding_narrow.go",
	"cli/internal/maintainer/botsigner/pinned.go",
	"cli/internal/maintainer/botsigner/supervisor.go",
	"cli/internal/strictjson/strictjson.go",
}

// Pinned reports whether the file at a repository path must be the same at the
// build revision and at the fetched base: every gate file, by the gate's own
// rule, and the signer's own sources. A signer built before a change of any of
// them signs nothing.
func Pinned(rel string) bool {
	if knowledgegate.IsGatePath(rel) {
		return true
	}
	for _, dir := range ownSources {
		if strings.HasPrefix(rel, dir) {
			return true
		}
	}
	return false
}
