// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import "strings"

// Compile stubs of the withdrawal tests commit: they behave as the code did
// before the withdrawal existed, so every test of it fails for that reason.

func onboardingDirFiles(t Tree, dir string) (map[string][]byte, error) {
	return t.Dir(dir, maxOnboardingBytes+1, maxOnboardingFiles)
}

func historyBatchCount(listing []byte) int {
	return len(strings.Fields(string(listing)))
}
