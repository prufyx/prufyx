// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import "testing"

func TestUpgradeOrderChecked(t *testing.T) {
	t.Parallel()
	const contour, cilium, ceph, mariadb = "pkg:github/projectcontour/contour", "pkg:github/cilium/cilium", "pkg:github/ceph/ceph", "pkg:github/mariadb-operator/mariadb-operator"
	for _, test := range []struct {
		component, from, to string
		want                bool
	}{
		{contour, "1.19.1", "1.20.0", true},
		{contour, "1.19.0", "1.20.0", false},
		{contour, "1.19.1", "1.21.0", false},
		{contour, "1.18.0", "1.19.0", false},
		{cilium, "1.18.14", "1.19.1", true},
		{cilium, "one", "1.19.1", false},
		{ceph, "18.2.0", "20.2.0", true},
		{mariadb, "26.3.0", "26.6.0", false},
		{"pkg:github/dapr/dapr", "1.0.0", "1.1.0", false},
	} {
		if got := UpgradeOrderChecked(test.component, test.from, test.to); got != test.want {
			t.Errorf("%s %s -> %s: %v", test.component, test.from, test.to, got)
		}
	}
}
