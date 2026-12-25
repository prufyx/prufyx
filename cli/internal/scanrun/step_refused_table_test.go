// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The limits themselves: what is refused, what is allowed, and a version that
// cannot be compared is never allowed.
func TestRefusedStepTable(t *testing.T) {
	const (
		longhorn   = "pkg:github/longhorn/longhorn"
		velero     = "pkg:github/velero-io/velero"
		crossplane = "pkg:github/crossplane/crossplane"
	)
	for _, c := range []struct {
		component, from, to, way string
		refused                  bool
	}{
		{longhorn, "1.11.3", "1.13.1", "go through 1.12 first", true},
		{longhorn, "v1.4.0", "1.9.0", "go through every minor from 1.5 to 1.8 first", true},
		{longhorn, "1.12.0", "1.13.1", "", false},
		{longhorn, "1.2.0", "1.4.0", "", false},
		{longhorn, "1.13", "1.13.1", "could not be compared", true},
		{velero, "1.17.9", "1.20.0", "could not be confirmed", true},
		{velero, "1.16.0", "1.18.0", "go through 1.17 first", true},
		{velero, "1.17.0", "1.18.0", "", false},
		{crossplane, "0.14.0", "2.0.0", "only 1.20", true},
		{velero, "1.18.5", "1.19.0", "", false},
		{crossplane, "2.3.0", "2.5.0", "go through 2.4 first", true},
		{crossplane, "1.19.0", "2.0.0", "go through 1.20 first", true},
		{crossplane, "1.18.0", "2.0.0", "go through 1.19 and then 1.20 first", true},
		{crossplane, "1.20.0", "2.1.0", "go through 2.0 first", true},
		{crossplane, "1.20.0", "2.0.0", "", false},
		{crossplane, "1.18.0", "1.20.0", "go through 1.19 first", true},
		{"pkg:github/strimzi/strimzi-kafka-operator", "0.45.0", "0.51.0", "", false},
	} {
		why, refused := refusedStep(c.component, c.from, c.to)
		if refused != c.refused || !strings.Contains(why.sentence, c.way) {
			t.Errorf("%s %s -> %s: %t %q", c.component, c.from, c.to, refused, why.sentence)
		}
		if refused && len(why.action()) > scanreport.MaxText {
			t.Errorf("%s %s -> %s: too long: %s", c.component, c.from, c.to, why.action())
		}
	}
}
