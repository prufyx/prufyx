// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"
)

// A component no reader takes the option for is refused, with the known ones.
func TestProjectImageOptionUnknownComponent(t *testing.T) {
	t.Parallel()
	for _, component := range []string{"thanso", "keda", "Thanos"} {
		_, err := ParseArgs([]string{"-", "--project-image", component + "=example.com/x"})
		if !isUsage(err) || !strings.Contains(err.Error(), "cortex, prometheus, thanos") {
			t.Errorf("%s: %v", component, err)
		}
	}
}
