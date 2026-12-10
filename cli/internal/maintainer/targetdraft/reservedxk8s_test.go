package targetdraft

import "testing"

// The generic owner rule: a proper subgroup of x-k8s.io is not a reserved stop
// for a repository owned exactly by kubernetes or kubernetes-sigs; every other
// case keeps the stop. No slug and no table record take part.
func TestXK8sSubgroupOwnerRule(t *testing.T) {
	for _, c := range []struct {
		name, group, repo string
		allowed           bool
	}{
		{"sigs autoscaling", "autoscaling.x-k8s.io", "kubernetes-sigs/autoscaler", true},
		{"sigs kueue", "kueue.x-k8s.io", "kubernetes-sigs/kueue", true},
		{"kubernetes autoscaling", "autoscaling.x-k8s.io", "kubernetes/autoscaler", true},
		{"kubernetes kueue", "kueue.x-k8s.io", "kubernetes/kueue", true},
		{"nested subgroup", "a.b.x-k8s.io", "kubernetes-sigs/x", true},

		{"x-k8s.io exact", "x-k8s.io", "kubernetes-sigs/kueue", false},
		{"k8s.io exact", "k8s.io", "kubernetes/kubernetes", false},
		{"k8s.io subgroup", "foo.k8s.io", "kubernetes/kubernetes", false},
		{"kubernetes.io exact", "kubernetes.io", "kubernetes/kubernetes", false},
		{"kubernetes.io subgroup", "foo.kubernetes.io", "kubernetes-sigs/kueue", false},
		{"no dot prefix", ".x-k8s.io", "kubernetes-sigs/kueue", false},
		{"empty label", "a..x-k8s.io", "kubernetes-sigs/kueue", false},
		{"upper case group", "Kueue.x-k8s.io", "kubernetes-sigs/kueue", false},
		{"lookalike group", "kueue.xx-k8s.io", "kubernetes-sigs/kueue", false},
		{"core group", "", "kubernetes-sigs/kueue", false},
		{"plain group", "apps", "kubernetes-sigs/kueue", false},

		{"lookalike owner", "kueue.x-k8s.io", "kubernetes-sigs-evil/kueue", false},
		{"lookalike owner prefix", "kueue.x-k8s.io", "evil-kubernetes-sigs/kueue", false},
		{"owner case", "kueue.x-k8s.io", "Kubernetes-Sigs/kueue", false},
		{"owner case 2", "kueue.x-k8s.io", "Kubernetes/kueue", false},
		{"dot git", "kueue.x-k8s.io", "kubernetes-sigs/kueue.git", false},
		{"ssh form", "kueue.x-k8s.io", "git@github.com:kubernetes-sigs/kueue", false},
		{"url form", "kueue.x-k8s.io", "https://github.com/kubernetes-sigs/kueue", false},
		{"host form", "kueue.x-k8s.io", "github.com/kubernetes-sigs/kueue", false},
		{"trailing slash", "kueue.x-k8s.io", "kubernetes-sigs/kueue/", false},
		{"trailing dot", "kueue.x-k8s.io", "kubernetes-sigs/kueue.", false},
		{"extra path", "kueue.x-k8s.io", "kubernetes-sigs/kueue/sub", false},
		{"no name", "kueue.x-k8s.io", "kubernetes-sigs/", false},
		{"owner only", "kueue.x-k8s.io", "kubernetes-sigs", false},
		{"leading slash", "kueue.x-k8s.io", "/kubernetes-sigs/kueue", false},
		{"empty repo", "kueue.x-k8s.io", "", false},
		{"fork owner", "kueue.x-k8s.io", "some-user/kueue", false},
		{"fork under name", "kueue.x-k8s.io", "some-user/kubernetes-sigs", false},
		{"fork nested", "kueue.x-k8s.io", "some-user/kubernetes-sigs/kueue", false},
	} {
		if got := xk8sSubgroupOwner(c.group, c.repo); got != c.allowed {
			t.Errorf("%s: xk8sSubgroupOwner(%q, %q) = %v, want %v", c.name, c.group, c.repo, got, c.allowed)
		}
		// Through reservedStop the slug must not matter (no record needed).
		for _, slug := range []string{"", "anything"} {
			if got := !reservedStop(c.group, slug, c.repo); c.allowed && !got {
				t.Errorf("%s: reservedStop(%q, %q, %q) stopped an allowed group", c.name, c.group, slug, c.repo)
			} else if !c.allowed && got && !xk8sGroupUnreserved(c.group) {
				t.Errorf("%s: reservedStop(%q, %q, %q) did not stop", c.name, c.group, slug, c.repo)
			}
		}
	}
}

// xk8sGroupUnreserved names the table cases whose group is not in a reserved
// namespace at all (not subject to the stop).
func xk8sGroupUnreserved(group string) bool {
	switch group {
	case "Kueue.x-k8s.io", "kueue.xx-k8s.io":
		return true
	}
	return false
}
