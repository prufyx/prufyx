// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import "errors"

// The class table of content-bound approvals. This file holds compile stubs of
// the first commit: every function refuses, so every test that needs a class
// table fails for that reason.

var errContentClassesStub = errors.New("the content class table is not implemented")

func (st *onboardingState) contentEntries(slugs map[string]bool, envPath string) ([]ContentEntry, []string) {
	return nil, []string{errContentClassesStub.Error()}
}

func (st *onboardingState) contentSummary(item ContentChange, nonce string) string {
	return ""
}

func (st *onboardingState) contentTableProblem(entries []ContentEntry) string {
	return errContentClassesStub.Error()
}

func (st *onboardingState) contentDependency(key string) (ContentEntry, error) {
	return ContentEntry{}, errContentClassesStub
}

func (st *onboardingState) contentDependencyProblems(deps []ContentEntry) []string {
	return []string{errContentClassesStub.Error()}
}
