// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import "testing"

// The feed signer meets the signing keys, so every file of its two
// directories, tests included, is a gate path: the test that counts its imports
// cannot be loosened without the owner.
func TestGatePathsHoldTheFeedSigner(t *testing.T) {
	t.Parallel()
	l := DefaultLayout()
	for _, p := range []string{
		"cli/cmd/prufyx-signer/main.go", "cli/cmd/prufyx-signer/sign.go", "cli/cmd/prufyx-signer/imports_test.go", "cli/cmd/prufyx-signer/brand_new.go",
		"cli/internal/maintainer/tufrole/tufrole.go", "cli/internal/maintainer/tufrole/tufrole_test.go", "cli/internal/maintainer/tufrole/brand_new.go",
	} {
		if !l.gatePath(p) {
			t.Errorf("%s is not a gate path", p)
		}
	}
	for _, p := range []string{"cli/cmd/prufyx-signerx/main.go", "cli/internal/maintainer/tufrolex/a.go"} {
		if l.gatePath(p) {
			t.Errorf("%s is a gate path", p)
		}
	}
}
