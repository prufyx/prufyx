package targetdraft

import (
	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// reservedStop reports whether a group of a CustomResourceDefinition stops
// the generator as reserved: every group of a Kubernetes-reserved namespace
// does, except a group for which the reviewed ownership list holds a record
// naming exactly this project (slug) and this upstream repository, and except
// a subgroup of x-k8s.io whose upstream repository owner is exactly kubernetes
// or kubernetes-sigs (xk8sSubgroupOwner). A carrier of the group, a project
// without a record and any other repository keep the stop.
//
// Trust boundary: slug and repository are the operator's claim (CLI flags);
// the source is a local directory not bound to that repository, so a fork
// checkout run with the recorded slug and repository is accepted here.
// Generate trusts that claim. The binding to the real upstream is done
// downstream by the onboarding verifier (per-slug recipe/bundle commit equals
// the peeled upstream tag commit) and by review; the generator output is a
// draft, never an admission.
func reservedStop(group, slug, ownerRepo string) bool {
	if !customresources.ReservedNamespace(group) && !customresources.KubernetesGroup(group) {
		return false
	}
	if xk8sSubgroupOwner(group, ownerRepo) {
		return false
	}
	return !ownsReserved(customresources.ReservedGroups(), group, slug, ownerRepo)
}

// xk8sSubgroupOwner is the generic owner rule (customresources.XK8sSubgroupOwner):
// exact, case-sensitive, canonical "<owner>/<name>" with owner kubernetes or
// kubernetes-sigs, and a proper subgroup of x-k8s.io. Same trust boundary as
// reservedStop: the repository is the operator's claim.
func xk8sSubgroupOwner(group, ownerRepo string) bool {
	return customresources.XK8sSubgroupOwner(group, ownerRepo)
}

// ownsReserved reports whether records holds a record of group for slug whose
// repository is exactly https://github.com/<ownerRepo>. The comparison is an
// exact, case-sensitive string compare; ownerRepo is already canonical
// (repoCanonical), so a spelling that is not byte-equal (case, .git, ssh,
// trailing dot or slash) is not accepted. customresources validates that a
// group has at most one record, so the first match is the only one.
func ownsReserved(records []customresources.ReservedGroup, group, slug, ownerRepo string) bool {
	if group == "" || slug == "" || ownerRepo == "" {
		return false
	}
	for _, r := range records {
		if r.Name == group {
			return r.Owner == slug && r.Repository == "https://github.com/"+ownerRepo
		}
	}
	return false
}
