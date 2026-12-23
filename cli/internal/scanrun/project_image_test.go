// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import "testing"

func TestProjectImageOption(t *testing.T) {
	t.Parallel()
	request, err := ParseArgs([]string{"-", "--project-image", "thanos=registry.example.com:5000/obs/metrics",
		"--project-image=thanos=example/thanos-fork", "--project-image", "prometheus=example.com/prom",
		"--project-image", "prometheus=example.com/prom"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		component, image string
		want             bool
	}{
		{"thanos", "registry.example.com:5000/obs/metrics:v0.42.4", true},
		{"thanos", "REGISTRY.example.com:5000/obs/metrics@sha256:00", true},
		{"thanos", "docker.io/example/thanos-fork:v1", true},
		{"prometheus", "example.com/prom:v3", true},
		{"prometheus", "registry.example.com:5000/obs/metrics:v0.42.4", false},
		{"thanos", "registry.example.com:5000/obs/metrics-other:v0.42.4", false},
		{"thanos", "", false},
		{"cortex", "example.com/prom:v3", false},
	} {
		if got := request.ProjectImages.Has(c.component, c.image); got != c.want {
			t.Errorf("Has(%q, %q) = %v", c.component, c.image, got)
		}
	}
}

func TestProjectImageOptionRefused(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"", "thanos", "=example.com/x", "thanos=", "thanos=example.com/x:v1", "thanos=x:latest",
		"thanos=example.com/x@sha256:00", "thanos=example.com/ x", "thanos=example.com//x", "tha nos=example.com/x",
	} {
		if _, err := ParseArgs([]string{"-", "--project-image", value}); !isUsage(err) {
			t.Errorf("%q: %v", value, err)
		}
	}
	// One repository cannot be two components.
	if _, err := ParseArgs([]string{"-", "--project-image", "thanos=example.com/x", "--project-image", "cortex=example.com/x"}); !isUsage(err) {
		t.Errorf("one repository for two components: %v", err)
	}
}
