package targetdraft

import (
	"strings"

	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// reservedStop reports whether a group of a CustomResourceDefinition stops
// the generator as reserved: every group of a Kubernetes-reserved namespace
// does, except a group for which the reviewed ownership list holds a record
// naming exactly this project (slug) and this upstream repository, and except
// a subgroup of x-k8s.io whose upstream repository owner is exactly kubernetes
// or kubernetes-sigs (xk8sSubgroupOwner). For the second exception the run
// does not rely on the table to know the group: it emits the ownership record
// (reservedRecordFor) next to the table row, so the record is reviewed with the
// batch and table validation accepts the row exactly as it accepts a
// hand-written one. A carrier of the group, a project without a record and any
// other repository keep the stop.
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
	if xk8sSubgroupOwner(group, ownerRepo) && slug != "" && !hasRecord(customresources.ReservedGroups(), group) {
		return false
	}
	return !ownsReserved(customresources.ReservedGroups(), group, slug, ownerRepo)
}

// xk8sSubgroupOwner is the generator-side owner rule: group is a proper
// subgroup of x-k8s.io (never x-k8s.io itself, k8s.io, kubernetes.io or their
// other subgroups; lower case labels only) and ownerRepo is the canonical
// "<owner>/<name>" of a GitHub repository whose owner is exactly kubernetes or
// kubernetes-sigs. The comparison is exact and case-sensitive; any doubt
// (empty, ".git", trailing slash or dot, extra path, ssh or URL form, version,
// query or fragment) is false. The rule lives only here and in the factory
// classifier; the table validation and the knowledge gate are unchanged and
// still demand a reviewed record, which this run emits.
func xk8sSubgroupOwner(group, ownerRepo string) bool {
	const suffix = ".x-k8s.io"
	if len(group) <= len(suffix) || !strings.HasSuffix(group, suffix) {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(group, suffix), ".") {
		if label == "" {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	owner, name, ok := strings.Cut(ownerRepo, "/")
	if !ok || name == "" || strings.HasSuffix(name, ".git") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return owner == "kubernetes" || owner == "kubernetes-sigs"
}

// hasRecord reports whether the reviewed list already holds a record of group
// for any owner; a recorded group is decided by that record alone, never by the
// owner rule.
func hasRecord(records []customresources.ReservedGroup, group string) bool {
	for _, r := range records {
		if r.Name == group {
			return true
		}
	}
	return false
}

// ReservedRecord is the ownership record the generator proposes for a group
// admitted by the owner rule; it has the fields of the reviewed list in
// the custom-resource table and must be added there, owner-reviewed, with the
// row.
type ReservedRecord struct {
	Name       string `json:"name"`
	Owner      string `json:"owner"`
	Repository string `json:"repository"`
	Reason     string `json:"reason"`
}

// reservedRecordFor returns the record the run proposes for group, or false
// when the group needs none: it is not a rule-admitted subgroup, the slug is
// empty, or the reviewed list already holds the exact record.
func reservedRecordFor(group, slug, ownerRepo string) (ReservedRecord, bool) {
	if slug == "" || !customresources.ReservedNamespace(group) || !xk8sSubgroupOwner(group, ownerRepo) {
		return ReservedRecord{}, false
	}
	if hasRecord(customresources.ReservedGroups(), group) {
		return ReservedRecord{}, false
	}
	return ReservedRecord{
		Name:       group,
		Owner:      slug,
		Repository: "https://github.com/" + ownerRepo,
		Reason:     "admitted by the x-k8s.io owner rule for github.com/" + ownerRepo + "; the reviewer confirms that this repository defines the group",
	}, true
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
