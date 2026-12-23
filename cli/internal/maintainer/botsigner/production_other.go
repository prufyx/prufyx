// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package botsigner

import (
	"errors"
	"fmt"
	"io"
)

// KillUIDMain refuses off linux.
func KillUIDMain(_ []string, stderr io.Writer) int {
	fmt.Fprintln(stderr, "kill-uid: refused")
	return 1
}

// makeProduction refuses off linux: the supervisor does not run there.
func makeProduction(Env) func(OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error) {
	return func(OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error) {
		return OnboardingConfig{}, OnboardingDeps{}, nil, errors.New("the onboarding kind needs linux")
	}
}
