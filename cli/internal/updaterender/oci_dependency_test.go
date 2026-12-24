// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"errors"
	"strings"
	"testing"
)

const chartFile = "charts/logging/Chart.yaml"

func ociDependency(t *testing.T, repository string) (Plan, error) {
	t.Helper()
	diff, root := pull(t, "umbrella", []edit{{chartFile, "https://charts.example.com/loki", repository}},
		edit{chartFile, "version: 5.41.0", "version: 5.42.0"})
	return Make(diff, options(t, root))
}

// A dependency of the repository's own chart from a public OCI registry is
// rendered like any other chart of such a registry.
func TestOCIDependency(t *testing.T) {
	plan, err := ociDependency(t, "oci://ghcr.io/example-org/charts")
	if err != nil {
		t.Fatal(err)
	}
	const want = "template logging oci://ghcr.io/example-org/charts/loki --version 5.42.0 --namespace default --is-upgrade --include-crds --kube-version 1.34.0"
	if got := noValues(plan.New); got != want {
		t.Errorf("new: %s", got)
	}
	if got := noValues(plan.Old); got != strings.Replace(want, "5.42.0", "5.41.0", 1) {
		t.Errorf("old: %s", got)
	}
	if values := valuesOf(t, plan.New); len(values) != 1 || !strings.Contains(values[0], "replicas: 3") {
		t.Errorf("values: %q", values)
	}
}

// Only a public registry: no other name, no port, no user, no address.
func TestOCIDependencyRefused(t *testing.T) {
	for _, repository := range []string{
		"oci://localhost/charts", "oci://registry/charts", "oci://registry.example.com:5000/charts", "oci://user:pw@ghcr.io/charts",
		"oci://10.0.0.1/charts", "oci://registry.svc.cluster.local/charts", "oci://registry.corp.internal/charts",
		"oci://ghcr.io/x/../y", "oci://ghcr.io/x?a=b", "oci://",
	} {
		plan, err := ociDependency(t, repository)
		var refused *Unknown
		if !errors.As(err, &refused) || refused.Reason != reasonOCI || len(plan.Old)+len(plan.New) != 0 {
			t.Errorf("%s: %v %v", repository, plan.New, err)
		}
	}
}
