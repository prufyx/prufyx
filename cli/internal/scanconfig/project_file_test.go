// SPDX-License-Identifier: AGPL-3.0-only

package scanconfig

import (
	"errors"
	"strings"
	"testing"
)

// The scan configuration reader refuses a maintainer's project file and says
// which file is which.
func TestParseNamesTheProjectFile(t *testing.T) {
	_, err := Parse([]byte("apiVersion: prufyx.io/v1alpha1\nkind: ProjectSources\nrepository: example/operator\nproducts:\n  - {name: operator, tagPrefix: v}\n"))
	if !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
	for _, want := range []string{".prufyx-project.yaml", "prufyx.yaml", "ProjectSources"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("missing %q: %v", want, err)
		}
	}
}
