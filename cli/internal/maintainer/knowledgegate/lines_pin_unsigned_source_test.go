// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"path/filepath"
	"testing"
)

// A target file that no signed record covers names no repository: gamma, which
// no catalogue lists, is neither read nor moved.
func TestLinesPinUnsignedTargetNamesNoRepository(t *testing.T) {
	t.Parallel()
	head := headPin()
	p := entryOf("3.0.0", "3.1.0")
	p.Repository = "o/gamma"
	head.Projects["gamma"] = p
	b, h := pinTrees(t, basePin(), head, baseLandscape())
	writeFile(t, filepath.Join(b.Root, filepath.FromSlash("cli/internal/extract/crdversions/target-gamma.json")),
		[]byte(`{"schema":"prufyx.io/crd-version-target/v1","target":{"project":"gamma","name":"Made Up","repo":"github.com/o/gamma","component":"pkg:github/o/gamma","factProject":"gamma","tagPrefixes":["v"],"minFrom":"0.1","paths":[{"path":"crd.yaml"}],"exclude":[]}}`))
	src := pinSource()
	src.tags["github.com/o/gamma"] = []string{"v3.0.0", "v3.1.0"}
	wantRefused(t, linesIntegrity(b, h, src, pinNow), "gamma: the base branch names no one GitHub repository")
	wantReads(t, src)
}
