// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"errors"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
)

// Community targets and older clients.
//
// A client that predates CommunityTargetFloor refuses a whole package when it
// holds a target of a community project outside its own compiled table. A
// published package therefore carries a community target only for a project
// every supported client knows, or only once the oldest supported client is at
// CommunityTargetFloor, which accepts such a target by the shape of its path
// and never reads its data. Until then the publisher leaves the target out and
// counts it, as it does for the listed attestation family (listedfloor.go). A
// left-out project is missing for newer clients too. Whether a client reads the
// package at all is decided first by the capability (forwardcompat.go): equal
// engine capability, or an index base capability equal to the client's own.

// CommunityTargetFloor is the first release that accepts a target of a
// community project it does not know: by the shape of its path in the targets
// role and in the index, when it reads the package at all, and without ever
// reading or answering for that project. It is a build-time constant:
// raising it is a code change, and it must be above every release that
// predates the behaviour. A test pins the tag rule.
const CommunityTargetFloor = "v0.1.0-beta.3"

// ErrCommunityClientUnknown is joined with ErrIntegrity when the oldest
// supported client is not a version, or is below CommunityTargetFloor and has
// no reviewed list of the community projects it knows. The publisher then
// refuses instead of guessing.
var ErrCommunityClientUnknown = errors.New("the oldest supported client has no reviewed list of the community projects it knows")

// communityKnownByClient lists, per release below CommunityTargetFloor, the
// community projects of that release's compiled custom-resource table. A row
// is proved against the table of the release itself (a test reads it from the
// release tag), and the row of the oldest supported client against the pinned
// source tree (TestOldestClientRefusesListedFamilyTooNewCommunityRow). A
// release without a row is unknown, and unknown refuses.
var communityKnownByClient = map[string][]string{
	"v0.1.0-beta.1": {
		"awx-operator", "burrito", "cass-operator", "chaosblade-operator", "cluster-api",
		"cyclops", "datadog-operator", "eck-operator", "fluent-operator", "function-mesh",
		"furiko", "gateway-api", "github-actions-runner-operator", "grafana-operator", "k6-operator",
		"k8s-cleaner", "kong-ingress-controller", "kube-green", "kubemod", "kubernetes-ingress",
		"kubeswift", "kueue", "mariadb-operator", "moco", "mongodb-kubernetes",
		"movetokube-postgres-operator", "node-feature-discovery", "ollama-operator", "onepassword-operator", "opentelemetry-operator",
		"operator-lifecycle-manager", "percona-postgresql-operator", "percona-server-mysql-operator", "prometheus-operator", "rancher",
		"redis-operator", "renovate-operator", "sealed-secrets", "temporal-operator", "trivy-operator",
		"vault-secrets-operator",
	},
	"v0.1.0-beta.2": {
		"actions-runner-controller", "aerospike-kubernetes-operator", "argocd-commenter", "argocd-rbac-operator", "arkmq-org-broker-operator",
		"atlas-operator", "awx-operator", "burrito", "cass-operator", "ceph-s3-operator",
		"chaosblade-operator", "chisel-operator", "cluster-api", "cluster-operator", "crownlabs",
		"cyclops", "datadog-operator", "dynatrace-operator", "eck-operator", "educates-training-platform",
		"falco-operator", "fluent-operator", "function-mesh", "furiko", "gateway-api",
		"github-actions-runner-operator", "grafana-operator", "hermes-operator", "istio-operator", "k6-operator",
		"k8s-cleaner", "kamaji", "kong-ingress-controller", "kube-green", "kubemod",
		"kubernetes-ingress", "kubernetes-nmstate", "kubeswift", "kueue", "kuperator",
		"lbconfig-operator", "mariadb-operator", "moco", "mongodb-kubernetes", "movetokube-postgres-operator",
		"node-feature-discovery", "ollama-operator", "onepassword-operator", "opentelemetry-operator", "operator-lifecycle-manager",
		"percona-postgresql-operator", "percona-server-mysql-operator", "prometheus-operator", "rancher", "redis-operator",
		"renovate-operator", "sealed-secrets", "temporal-operator", "trivy-operator", "vault-secrets-operator",
	},
}

// PublishExclusions is what a publication left out of the package because the
// oldest supported client cannot read it.
type PublishExclusions struct {
	// ListedAttestations is the number of changelog.listed_entries
	// attestations left out (ExcludeListedAttestations).
	ListedAttestations int
	// CommunityProjects are the community projects whose target and index
	// entry were left out, in slug order. Their data stays in the repository
	// knowledge.
	CommunityProjects []string
	// ReleaseNotes is the number of release notes address records left out
	// (ExcludeReleaseNotes), not counting those of a community project that
	// is left out whole.
	ReleaseNotes int
}

// communityKnownFor decides which community projects a client no older than
// oldestClient knows. everything is true when the client is at or above floor:
// it accepts the target of any community project by its path shape, except a
// project that moved between the catalogues, and only when it reads the
// package at all. Otherwise known holds the reviewed list of
// its release. A value that is not a version, or a release below the floor
// without a row, is an error: never a guess.
func communityKnownFor(table map[string][]string, floor, oldestClient string) (known map[string]bool, everything bool, err error) {
	unknown := errors.Join(ErrIntegrity, ErrCommunityClientUnknown)
	if !buildidentity.ValidVersion(floor) || !buildidentity.ValidVersion(oldestClient) {
		return nil, false, unknown
	}
	if buildidentity.AtLeast(oldestClient, floor) {
		return nil, true, nil
	}
	slugs, ok := table[oldestClient]
	if !ok || len(slugs) == 0 {
		return nil, false, unknown
	}
	known = make(map[string]bool, len(slugs))
	for _, slug := range slugs {
		known[slug] = true
	}
	return known, false, nil
}

// CommunityProjectsOfRelease returns the reviewed list of the community
// projects a release below CommunityTargetFloor knows, in slug order. The bool
// is false for a release without a row. It is exported only because the proof
// of the pinned client's row runs in the package of the CI step that builds the
// pinned client (knowledgerelease), which no other caller needs.
func CommunityProjectsOfRelease(version string) ([]string, bool) {
	row, ok := communityKnownByClient[version]
	return append([]string(nil), row...), ok
}

// CommunityTargetShips reports whether a package built for clients no older
// than oldestClient may carry the target of the community project slug: when
// that client is at CommunityTargetFloor or above, or its release has a
// reviewed list that names slug. An oldestClient that is not a version, or a
// release below the floor without a list, is an error, never a guess. It is
// exported only for the tests of knowledgerelease and communityapp, which check
// a written package against the same question outside this package.
func CommunityTargetShips(slug, oldestClient string) (bool, error) {
	known, everything, err := communityKnownFor(communityKnownByClient, CommunityTargetFloor, oldestClient)
	if err != nil {
		return false, err
	}
	return everything || known[slug], nil
}

// ErrCommunityTargetTooNew is joined with ErrIntegrity when an index lists a
// community project that the oldest supported client does not know.
var ErrCommunityTargetTooNew = errors.New("the index lists a community project the oldest supported client does not know")

// CheckCommunityTargetsForClient is the check of a set of targets that was not
// built by the publisher in this process (a directory handed to the signing
// commands): it refuses an index that lists a community project the oldest
// supported client does not know, as the publisher would have left it out. An
// index without a community project never reads oldestClient, so only a package
// that needs the answer needs the flag; an oldestClient that is not a version,
// or a release below the floor without a reviewed list, refuses. The signing
// commands call it before any role is prepared or finalized.
func CheckCommunityTargetsForClient(indexRaw []byte, oldestClient string) error {
	return checkCommunityTargets(communityKnownByClient, CommunityTargetFloor, indexRaw, oldestClient)
}

func checkCommunityTargets(table map[string][]string, floor string, indexRaw []byte, oldestClient string) error {
	index, err := ParseExternalIndex(indexRaw)
	if err != nil {
		return err
	}
	var community, other []string
	for _, entry := range index.Entries() {
		if entry.Catalog == CatalogCommunity || strings.HasPrefix(entry.TargetPath, ExternalCommunityTargetPrefix) {
			community = append(community, entry.Project)
		} else {
			other = append(other, entry.Project)
		}
	}
	known, everything, err := communityKnownFor(table, floor, oldestClient)
	if err != nil {
		// An index without a community project does not depend on the client's
		// list, and one that does not name a version is not held to it.
		if len(community) == 0 {
			return nil
		}
		return err
	}
	if everything {
		return nil
	}
	for _, project := range community {
		if !known[project] {
			return errors.Join(ErrIntegrity, ErrCommunityTargetTooNew)
		}
	}
	// A project the client holds as a community project, listed under the CNCF
	// path, is refused by that client: the project changed catalogue.
	for _, project := range other {
		if known[project] {
			return errors.Join(ErrIntegrity, ErrCommunityTargetTooNew)
		}
	}
	return nil
}

// communityDecision is the publisher's reading of what the oldest supported
// client knows, taken once per build.
type communityDecision struct {
	decided    bool
	everything bool
	known      map[string]bool
}

// leaves reports whether the target of a community project must stay out.
func (d communityDecision) leaves(project string) bool {
	return !d.everything && !d.known[project]
}

// moved reports whether the oldest supported client holds project as a
// community project, so that the client refuses it under the CNCF path. A
// project of the landscape for which this is true cannot ship.
func (d communityDecision) moved(project string) bool {
	return d.decided && !d.everything && d.known[project]
}

// applyCommunity removes every community project the oldest supported client
// does not know from the per-project maps of a build, and returns the slugs
// removed. A pack without a community project never reads the oldest client:
// its bytes depend on nothing new. With one, an unknown oldest client is an
// error.
func (p *listedPolicy) applyCommunity(base bundle, byProject map[string][]Entry, records map[string]recordSections) ([]string, error) {
	hasCommunity := false
	for project := range byProject {
		if base.isCommunity(project) {
			hasCommunity = true
		}
	}
	table, floor := p.communityTable, p.communityFloor
	if table == nil {
		table = communityKnownByClient
	}
	if floor == "" {
		floor = CommunityTargetFloor
	}
	known, everything, err := communityKnownFor(table, floor, p.oldestClient)
	if err != nil {
		// Without a community project in the pack nothing depends on what the
		// client knows, and the bytes do not depend on it.
		if !hasCommunity {
			return nil, nil
		}
		return nil, err
	}
	p.community = communityDecision{decided: true, everything: everything, known: known}
	// A project the oldest client knows as a community project, which this
	// build holds in the landscape, is listed under the CNCF path; that client
	// refuses such an entry (it knows the slug as a community one), so it
	// stays out like a project the client does not know.
	var out []string
	for project := range byProject {
		if p.community.leaves(project) && base.isCommunity(project) || p.community.moved(project) && !base.isCommunity(project) {
			out = append(out, project)
		}
	}
	sort.Strings(out)
	for _, project := range out {
		delete(byProject, project)
		delete(records, project)
	}
	return out, nil
}

// checkCommunityShipped is the last guard of a build: no index entry of a
// community project outside the oldest supported client's knowledge may remain.
// It refuses on any entry it cannot place, so a defect in the removal never
// ships.
func (p *listedPolicy) checkCommunityShipped(base bundle, entries []ExternalIndexEntry) error {
	for _, entry := range entries {
		if entry.Catalog == "" && !base.isCommunity(entry.Project) {
			if p.community.moved(entry.Project) {
				return errors.Join(ErrIntegrity, ErrCommunityTargetTooNew)
			}
			continue
		}
		if !p.community.decided || p.community.leaves(entry.Project) {
			return errors.Join(ErrIntegrity, ErrCommunityClientUnknown)
		}
	}
	return nil
}
