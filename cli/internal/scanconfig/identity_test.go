// SPDX-License-Identifier: AGPL-3.0-only

package scanconfig

import (
	"errors"
	"testing"
)

// With the shipped (empty) community identity list an owner/repository name is
// an unknown project, as any other name without a row.
func TestParseRefusesANameWithoutARow(t *testing.T) {
	text := head + "current: {kube/state-metrics: 2.10.0}\ntarget: {kube/state-metrics: 2.11.0}\n"
	if _, err := Parse([]byte(text)); !errors.Is(err, ErrConfig) {
		t.Fatalf("a name without a row was accepted: %v", err)
	}
}
