// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The runner of add-on upgrade hops: it installs the from chart on a cluster
// it is given, seeds objects, probes, upgrades the release in place with the
// same values, probes again, and writes the hop run file the evaluation
// reads. It never creates a cluster, and it refuses one that is not a kind
// cluster. Everything it touches sits behind three small interfaces, so its
// logic is tested with fakes and no cluster.

// hopHelm is the helm side of a hop.
type hopHelm interface {
	// Version is the version of helm.
	Version(ctx context.Context) (string, error)
	// Pull fetches the package of a chart of an https or oci repository into
	// dir and returns its path.
	Pull(ctx context.Context, repository, name, version, dir string) (string, error)
	// Install installs a package as a release and waits for it.
	Install(ctx context.Context, req helmRequest) helmOutcome
	// Upgrade upgrades the release in place and waits for it.
	Upgrade(ctx context.Context, req helmRequest) helmOutcome
	// Releases lists the releases of every namespace.
	Releases(ctx context.Context) ([]string, error)
	// Uninstall removes a release; a release that is not there is no error.
	Uninstall(ctx context.Context, release, namespace string) error
}

// helmRequest is one install or upgrade.
type helmRequest struct {
	// Release and Namespace name the release.
	Release, Namespace string
	// Package is the chart package and Values the values file.
	Package, Values string
	// Timeout is the wait budget.
	Timeout time.Duration
}

// The outcomes of an install or an upgrade.
const (
	helmOK            = "ok"
	helmRejected      = "helm-rejected"
	helmServerRefused = "server-refused"
	helmTimedOut      = "timed-out"
	helmError         = "error"
)

// helmOutcome is what helm answered. Reason and Object name a refusal of the
// server; Message is the first line of what helm said.
type helmOutcome struct {
	Kind, Reason, Object, Message string
}

// hopCluster is the kubectl side of a hop, against one cluster.
type hopCluster interface {
	// Info reads what a run records of the cluster, and whether it is a kind
	// cluster.
	Info(ctx context.Context) (clusterInfo, error)
	// Namespaces lists the namespaces of the cluster.
	Namespaces(ctx context.Context) ([]string, error)
	// CRDs lists the definitions of the cluster with their served versions.
	CRDs(ctx context.Context) ([]HopCRDRef, error)
	// Create creates one object.
	Create(ctx context.Context, namespace string, manifest []byte) clusterAnswer
	// DryRun asks the server to create the object and creates nothing.
	DryRun(ctx context.Context, namespace string, manifest []byte) clusterAnswer
	// Exists reports whether the object is there.
	Exists(ctx context.Context, apiVersion, kind, namespace, name string) (bool, error)
	// Condition waits for a condition of the object; false when it did not
	// come in time.
	Condition(ctx context.Context, apiVersion, kind, namespace, name string, c HopCondition) (bool, error)
	// Readiness reads the workloads of a namespace once.
	Readiness(ctx context.Context, namespace string) (hopReadiness, error)
	// Images reads the images the pods of a namespace run.
	Images(ctx context.Context, namespace string) ([]HopImage, error)
	// DeleteNamespace and DeleteCRDs remove what a hop left.
	DeleteNamespace(ctx context.Context, namespace string) error
	// DeleteCRDs removes definitions.
	DeleteCRDs(ctx context.Context, names []string) error
}

// clusterInfo is what a run records of its cluster.
type clusterInfo struct {
	// Kind is true only for a kind cluster.
	Kind bool
	// ServerVersion, Architecture, ContainerRuntimeVersion and ClusterUID are
	// the members of the run of those names.
	ServerVersion, Architecture, ContainerRuntimeVersion, ClusterUID string
	// Nodes are the nodes by role and ordinal.
	Nodes []HopNode
}

// The answers of the server to a create.
const (
	answerAccepted = "accepted"
	answerRejected = "rejected"
	answerError    = "error"
)

// clusterAnswer is the answer of the server to one object.
type clusterAnswer struct {
	// Outcome is accepted, rejected or error.
	Outcome string
	// Reason is the reason the server gave, Object the object it named.
	Reason, Object string
	// Message is the first line of the answer.
	Message string
}

// hopReadiness is one reading of the workloads of a namespace.
type hopReadiness struct {
	// Ready is true when every workload is available and up to date.
	Ready bool
	// Unready lists the workloads that are not.
	Unready []UnreadyWorkload
	// Failure is image-pull-failed, unschedulable or oom-killed when a pod
	// says so, else empty.
	Failure string
}

// hopResolver resolves a host.
type hopResolver interface {
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
}

// hopClock is the time of a run.
type hopClock interface {
	Now() time.Time
	Sleep(d time.Duration)
}

// systemClock is the clock of a real run.
type systemClock struct{}

func (systemClock) Now() time.Time        { return time.Now() }
func (systemClock) Sleep(d time.Duration) { time.Sleep(d) }

// netResolver resolves through the system resolver.
type netResolver struct{}

func (netResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, err
}

// Bounds of a run of hops.
const (
	// DefaultHopTimeout is the rollout wait budget of a claim that names none.
	DefaultHopTimeout = 300 * time.Second
	// hopPollInterval is the time between two readings of the workloads.
	hopPollInterval = 5 * time.Second
	// hopStableReads is how many readings in a row must be ready.
	hopStableReads = 2
	// hopProbeTries and hopProbeGap bound the retry of a probe that was
	// refused or found nothing: it is recorded only when every try agrees.
	hopProbeTries = 3
	hopProbeGap   = 2 * time.Second
)

// baseNamespaces are the namespaces a new kind cluster has.
var baseNamespaces = map[string]bool{"default": true, "kube-system": true, "kube-public": true, "kube-node-lease": true, "local-path-storage": true}

// extraNonPublic are the ranges, besides the private, loopback, link-local,
// multicast and unspecified ones, that are no public address.
var extraNonPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001:db8::/32"),
}

// publicAddress reports whether ip is a global unicast address in no range
// that is reserved, private, shared or for documentation.
func publicAddress(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range extraNonPublic {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// hopRunner runs hops against one cluster.
type hopRunner struct {
	helm     hopHelm
	cluster  hopCluster
	resolver hopResolver
	clock    hopClock
	// workdir holds the packages and the values files of the run.
	workdir string
	// baseline are the definitions the cluster had before the first hop.
	baseline map[string]bool
	// seq numbers the hops of the run: each fetches into directories of its
	// own, so that a package of an earlier hop is never taken for its own.
	seq int
	// created are the definitions this hop's install or upgrade added; cleanup
	// deletes these and no other.
	created map[string]bool
}

// hopRunConfig is what a run is told about its cluster.
type hopRunConfig struct {
	// Line, Image and Observed are the release line, the node image and the
	// digests the node container really runs.
	Line, Image string
	Observed    []string
	// ClusterConfigDigest is the digest of the configuration the cluster was
	// created from.
	ClusterConfigDigest string
}

// argSafe reports whether s may stand as one argument of helm: it is no
// option and holds no control character.
func argSafe(s string) bool {
	return s != "" && !strings.HasPrefix(s, "-") && strings.IndexFunc(s, func(r rune) bool { return r < 0x21 || r == 0x7f }) < 0
}

// clusterScopedKinds are the kinds of the Kubernetes API that no namespace
// holds. A seed of one of them would outlive the namespace of the hop.
var clusterScopedKinds = map[string]bool{
	"Namespace": true, "Node": true, "PersistentVolume": true, "ClusterRole": true, "ClusterRoleBinding": true,
	"CustomResourceDefinition": true, "StorageClass": true, "PriorityClass": true, "IngressClass": true,
	"ValidatingWebhookConfiguration": true, "MutatingWebhookConfiguration": true, "APIService": true,
	"CSIDriver": true, "CSINode": true, "RuntimeClass": true, "VolumeAttachment": true,
	"ValidatingAdmissionPolicy": true, "ValidatingAdmissionPolicyBinding": true,
	"MutatingAdmissionPolicy": true, "MutatingAdmissionPolicyBinding": true,
	"CertificateSigningRequest": true, "ClusterTrustBundle": true, "DeviceClass": true,
	"ResourceSlice": true, "PodSecurityPolicy": true, "FlowSchema": true, "PriorityLevelConfiguration": true,
	"SelfSubjectAccessReview": true, "SubjectAccessReview": true, "TokenReview": true,
	"VolumeAttributesClass": true, "ServiceCIDR": true, "IPAddress": true, "StorageVersionMigration": true,
	"DeviceTaintRule": true, "ClusterCIDR": true,
}

// refuseSeedScope refuses a claim whose seed leaves the namespace of the hop:
// an object that names another namespace, or a kind that is cluster-scoped.
// Cleanup removes the namespace, and with the definitions the hop added the
// objects of those; nothing else a seed makes would be removed.
func refuseSeedScope(c Claim) error {
	heads, _ := seedHeads(c.Subject.Seed)
	for _, hd := range heads {
		if clusterScopedKinds[hd.Kind] {
			return fmt.Errorf("claim %s: the seed %s is cluster-scoped: a seed lives in the namespace of the hop", c.ID, hd.Kind)
		}
		if hd.Metadata != nil && hd.Metadata.Namespace != "" && hd.Metadata.Namespace != c.Subject.Namespace {
			return fmt.Errorf("claim %s: a seed names the namespace %q, not the namespace of the hop", c.ID, hd.Metadata.Namespace)
		}
	}
	return nil
}

// hopPreflight refuses, before anything is fetched or touched, a claim that
// breaks the contract of its kind, and a claim the runner cannot pin: a chart that is not named by an explicit version and a
// sha256 (an embedded control chart is pinned by the tool), or one whose name
// or version could be read as an option.
func hopPreflight(claims []Claim) error {
	for _, c := range claims {
		// The contract again, whatever file the claim came from: a seed with
		// data, a private repository, an embedded chart outside the controls.
		if err := validateAddonHop(c); err != nil {
			return fmt.Errorf("claim %s: %v", c.ID, err)
		}
		if err := refuseSeedScope(c); err != nil {
			return err
		}
		control := strings.HasPrefix(c.ID, "control.")
		for _, side := range []struct {
			name string
			raw  json.RawMessage
		}{{"from", c.Subject.From}, {"to", c.Subject.To}} {
			end, err := hopEnd(side.raw)
			if err != nil {
				return fmt.Errorf("claim %s: %s: %v", c.ID, side.name, err)
			}
			ch := end.Chart
			if control && ch.Repository == embeddedChartRepository {
				if !controlChartVersions[ch.Version] {
					return fmt.Errorf("claim %s: %s chart version %q is not an embedded control chart", c.ID, side.name, ch.Version)
				}
				continue
			}
			if !argSafe(ch.Name) || !argSafe(ch.Version) {
				return fmt.Errorf("claim %s: the %s chart needs a name and an explicit version that are no option", c.ID, side.name)
			}
			if !isDigest(ch.SHA256) {
				return fmt.Errorf("claim %s: the %s chart is not pinned by sha256: a run fetches only a package whose digest the claim names", c.ID, side.name)
			}
		}
	}
	return nil
}

// repositoryCheck says what the host of a chart repository is: public when it
// passes the rules of the contract and resolves to public addresses only;
// private when it fails them or any address is not public; unresolved when it
// does not resolve. Nothing is fetched before it says public.
func (r *hopRunner) repositoryCheck(ctx context.Context, repository string, control bool) string {
	if control && repository == embeddedChartRepository {
		return RepositoryPublic
	}
	if !validChartRepository(repository, control) || repository == embeddedChartRepository {
		return RepositoryPrivate
	}
	var host string
	if strings.HasPrefix(repository, "oci://") {
		host = hostOf(repository, "oci://")
	} else if u, err := url.Parse(repository); err == nil {
		host = u.Hostname()
	}
	if host == "" {
		return RepositoryPrivate
	}
	ips, err := r.resolver.LookupIP(ctx, host)
	if err != nil || len(ips) == 0 {
		return RepositoryUnresolved
	}
	for _, ip := range ips {
		if !publicAddress(ip) {
			return RepositoryPrivate
		}
	}
	return RepositoryPublic
}

// newHopResult is the result of a claim before anything ran: every stage and
// every entry the claim declares is skipped.
func newHopResult(c Claim) HopResult {
	s := c.Subject
	h := HopResult{ID: c.ID, ClaimDigest: claimDigest(c), Project: s.Project, Profile: s.Profile, Release: s.ReleaseName, Namespace: s.Namespace}
	h.ValuesDigest, h.SeedDigest, h.ProbesDigest = valuesDigest(s), seedDigest(s), probesDigest(s)
	h.CleanBefore, h.RepositoryCheck = CleanUnverified, RepositoryUnresolved
	h.Stages = HopStages{Install: StageSkipped, Ready: StageSkipped, Seed: StageSkipped, Upgrade: StageSkipped, After: StageSkipped}
	h.SeedObjects, h.Probes, h.Rejections, h.Unready = []SeedObjectResult{}, []HopProbeResult{}, []HopRejection{}, []UnreadyWorkload{}
	h.Images = HopImages{From: []HopImage{}, To: []HopImage{}}
	h.CRDs = HopCRDs{From: []HopCRDRef{}, To: []HopCRDRef{}, Removed: []string{}, Leftover: []string{}}
	for _, p := range s.Probes {
		h.Probes = append(h.Probes, HopProbeResult{Kind: p.Probe, When: p.when(), Target: p.target(s.Namespace), Outcome: StageSkipped})
	}
	heads, _ := seedHeads(s.Seed)
	for _, hd := range heads {
		if hd.After {
			h.Probes = append(h.Probes, HopProbeResult{Kind: ProbeCreateAfter, When: WhenAfter, Target: probeTarget(hd.APIVersion, hd.Kind, hd.Metadata.Name), Outcome: StageSkipped})
			continue
		}
		h.SeedObjects = append(h.SeedObjects, SeedObjectResult{API: hd.APIVersion + " " + hd.Kind, Name: hd.Metadata.Name, Outcome: StageSkipped})
	}
	return h
}

// boundedText is free text as a run may hold it: redacted, at most max
// characters, and redacted again once it was cut.
func boundedText(s string, max int) string {
	s = strings.ToValidUTF8(redactFreeText(strings.TrimSpace(s)), "")
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "")
	}
	s = redactFreeText(s)
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "")
	}
	return s
}

// seedManifest is the object of a seed as the server gets it: without the
// `after` member, which is the claim's, not Kubernetes'.
func seedManifest(raw json.RawMessage) ([]byte, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	delete(members, "after")
	return json.Marshal(members)
}

// seedNamespace is the namespace an object of a seed is created in.
func seedNamespace(h seedHead, claimNamespace string) string {
	if h.Metadata != nil && h.Metadata.Namespace != "" {
		return h.Metadata.Namespace
	}
	return claimNamespace
}

// chartSide is what the runner holds of one side of a hop after it fetched
// and checked the package.
type chartSide struct {
	// path of the package; ok is false when it was not read or not accepted.
	path string
	ok   bool
}

// fetchChart gets the package of one side, reads what it says of itself,
// pins it, and records the chart as the run read it. A package that is not
// the one the claim names stops the hop with its failure code.
func (r *hopRunner) fetchChart(ctx context.Context, side string, end HopEnd, control bool, ref *HopChartRef, h *HopResult) chartSide {
	ch := end.Chart
	embedded := control && ch.Repository == embeddedChartRepository
	if !embedded && !isDigest(ch.SHA256) {
		return failHop(h, ReasonChartDigestMismatch, "the "+side+" chart is not pinned by sha256: nothing is fetched that the claim does not pin")
	}
	dir := filepath.Join(r.workdir, fmt.Sprintf("hop-%03d", r.seq), side)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return failHop(h, ReasonToolFailed, err.Error())
	}
	var path string
	if control && ch.Repository == embeddedChartRepository {
		pkg, err := controlChartPackage(ch.Version)
		if err != nil {
			return failHop(h, ReasonToolFailed, err.Error())
		}
		path = filepath.Join(dir, "kindval-control-"+ch.Version+".tgz")
		if err = os.WriteFile(path, pkg, 0o600); err != nil {
			return failHop(h, ReasonToolFailed, err.Error())
		}
	} else {
		var err error
		if path, err = r.helm.Pull(ctx, ch.Repository, ch.Name, ch.Version, dir); err != nil {
			return failHop(h, ReasonToolFailed, "fetch of the "+side+" chart: "+err.Error())
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > MaxChartPackage {
		return failHop(h, ReasonToolFailed, "the "+side+" chart package is missing or too large")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return failHop(h, ReasonToolFailed, err.Error())
	}
	meta, err := readChartPackage(data)
	if err != nil {
		return failHop(h, ReasonToolFailed, "the "+side+" chart: "+err.Error())
	}
	digest := digestOf(data)
	*ref = HopChartRef{Repository: ch.Repository, SHA256: digest}
	if ch.SHA256 != "" && ch.SHA256 != digest {
		// What the package says of itself is not recorded: the run holds the
		// claim's own name, version and appVersion beside the digest it read.
		ref.Name, ref.Version, ref.AppVersion = ch.Name, ch.Version, end.AppVersion
		return failHop(h, ReasonChartDigestMismatch, "the "+side+" chart package is not the one the claim pins")
	}
	// The package is the pinned one: what it says of itself is recorded, the
	// name only when it is the claim's.
	if meta.Name == ch.Name {
		ref.Name = meta.Name
	}
	if isChartVersion(meta.Version) {
		ref.Version = meta.Version
	}
	if isChartVersion(meta.AppVersion) {
		ref.AppVersion = meta.AppVersion
	}
	switch {
	case meta.Name == "" || meta.Version == "" || meta.AppVersion == "" || !isChartVersion(meta.Version) || !isChartVersion(meta.AppVersion):
		return failHop(h, ReasonToolFailed, "the "+side+" chart does not name a name, a version and an appVersion")
	case meta.Name != ch.Name:
		return failHop(h, ReasonToolFailed, "the "+side+" chart package is of another chart than the claim names")
	case ch.Version != meta.Version || (ch.SHA256 != "" && ch.SHA256 != digest):
		return failHop(h, ReasonChartDigestMismatch, "the "+side+" chart package is not the one the claim pins")
	case normalizeAppVersion(meta.AppVersion) != normalizeAppVersion(end.AppVersion):
		return failHop(h, ReasonChartAppVersionMismatch, "the "+side+" chart declares another appVersion than the claim says")
	}
	return chartSide{path: path, ok: true}
}

// failHop gives the hop a failure code, once, with the text that says why.
func failHop(h *HopResult, code, text string) chartSide {
	if h.Failure == "" {
		h.Failure, h.Error = code, boundedText(text, MaxFreeText)
	}
	return chartSide{}
}

// cleanBefore says what the run found of the cluster before the hop: fresh
// for the first hop of a run on a cluster that holds nothing but the base
// namespaces, no release and no definition of its own; verified for a later
// hop after the same holds for the namespace of the hop; unverified when
// anything is left.
func (r *hopRunner) cleanBefore(ctx context.Context, namespace string, first bool) string {
	namespaces, err := r.cluster.Namespaces(ctx)
	releases, err2 := r.helm.Releases(ctx)
	crds, err3 := r.cluster.CRDs(ctx)
	if err != nil || err2 != nil || err3 != nil || len(releases) > 0 || !sameNames(hopCRDNames(crds), r.baseline) {
		return CleanUnverified
	}
	for _, n := range namespaces {
		if n == namespace || (first && !baseNamespaces[n]) {
			return CleanUnverified
		}
	}
	if first {
		return CleanFresh
	}
	return CleanVerified
}

// hopCRDNames is the set of the names of definitions.
func hopCRDNames(crds []HopCRDRef) map[string]bool {
	out := map[string]bool{}
	for _, c := range crds {
		out[c.Name] = true
	}
	return out
}

// sameNames reports whether two sets are one.
func sameNames(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// newCRDs are the definitions of the cluster that the baseline lacks, sorted.
func (r *hopRunner) newCRDs(crds []HopCRDRef) []HopCRDRef {
	out := []HopCRDRef{}
	for _, c := range crds {
		if !r.baseline[c.Name] {
			out = append(out, HopCRDRef{Name: c.Name, Versions: append([]string{}, c.Versions...)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// removedVersions are "<definition> <version>" for every version served at
// from and not at to, and leftover the definitions from had and to has not.
func removedVersions(from, to []HopCRDRef) (removed, leftover []string) {
	removed, leftover = []string{}, []string{}
	served := map[string]map[string]bool{}
	for _, c := range to {
		served[c.Name] = map[string]bool{}
		for _, v := range c.Versions {
			served[c.Name][v] = true
		}
	}
	for _, c := range from {
		if served[c.Name] == nil {
			leftover = append(leftover, c.Name)
		}
		for _, v := range c.Versions {
			if !served[c.Name][v] {
				removed = append(removed, c.Name+" "+v)
			}
		}
	}
	sort.Strings(removed)
	sort.Strings(leftover)
	return removed, leftover
}

// unreadyTracker follows the not-ready workloads over several readings, so
// that restarts agree only when the readings saw one exit code each time.
type unreadyTracker struct {
	entries map[string]*trackedUnready
}

// trackedUnready is one container followed over readings.
type trackedUnready struct {
	last  UnreadyWorkload
	codes map[int]bool
	seen  bool
}

// add takes one reading.
func (t *unreadyTracker) add(sample []UnreadyWorkload) {
	if t.entries == nil {
		t.entries = map[string]*trackedUnready{}
	}
	for _, e := range t.entries {
		e.seen = false
	}
	for _, u := range sample {
		key := u.Workload + "\x00" + u.Container
		e := t.entries[key]
		if e == nil {
			e = &trackedUnready{codes: map[int]bool{}}
			t.entries[key] = e
		}
		e.last, e.seen = u, true
		if u.ExitCode != 0 {
			e.codes[u.ExitCode] = true
		}
	}
}

// list is the containers of the last reading, at most MaxUnready, with their
// restarts agreeing when the readings saw one exit code, and at least three
// terminations.
func (t *unreadyTracker) list() []UnreadyWorkload {
	out := []UnreadyWorkload{}
	for _, e := range t.entries {
		if !e.seen {
			continue
		}
		u := e.last
		u.RestartsAgree = len(e.codes) == 1 && u.ExitCode != 0 && u.Terminations >= 3
		u.Message = boundedText(u.Message, MaxFreeText)
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Workload != out[j].Workload {
			return out[i].Workload < out[j].Workload
		}
		return out[i].Container < out[j].Container
	})
	if len(out) > MaxUnready {
		out = out[:MaxUnready]
	}
	return out
}

// awaitReady reads the workloads until they are ready on hopStableReads
// readings in a row, or the budget is spent. A release that flaps never
// stands twice in a row and is not ready.
func (r *hopRunner) awaitReady(ctx context.Context, namespace string, budget time.Duration) (stage string, unready []UnreadyWorkload, failure string, err error) {
	deadline := r.clock.Now().Add(budget)
	var tracker unreadyTracker
	consecutive := 0
	for {
		rd, err := r.cluster.Readiness(ctx, namespace)
		if err != nil {
			return StageError, nil, "", err
		}
		tracker.add(rd.Unready)
		if rd.Ready {
			consecutive++
			if consecutive >= hopStableReads {
				return StageReady, []UnreadyWorkload{}, "", nil
			}
		} else {
			consecutive, failure = 0, rd.Failure
		}
		if !r.clock.Now().Before(deadline) {
			return StageNotReady, tracker.list(), failure, nil
		}
		r.clock.Sleep(hopPollInterval)
	}
}

// stillReady reads the workloads once more: a release that was ready and is
// not any more was flapping.
func (r *hopRunner) stillReady(ctx context.Context, namespace string) (bool, error) {
	rd, err := r.cluster.Readiness(ctx, namespace)
	return err == nil && rd.Ready, err
}

// rejection is the refusal of the server as a result records it: the reason
// and the object it named; deterministic only for one of four reasons with an
// object.
func rejection(stage string, a clusterAnswer) HopRejection {
	reason := a.Reason
	if reason == "" {
		reason = "Rejected"
	}
	r := HopRejection{Stage: stage, Reason: boundedText(reason, MaxReason), Object: boundedText(a.Object, MaxFreeText)}
	r.Deterministic = deterministicReasons[r.Reason] && r.Object != ""
	return r
}

// tryAnswer asks until the answer is the one asked for or the tries are spent: a
// refusal or an absence is recorded only when every try agrees.
func (r *hopRunner) tryAnswer(ask func() clusterAnswer) clusterAnswer {
	var a clusterAnswer
	for i := 0; i < hopProbeTries; i++ {
		if a = ask(); a.Outcome != answerRejected {
			return a
		}
		if i < hopProbeTries-1 {
			r.clock.Sleep(hopProbeGap)
		}
	}
	return a
}

// runProbe runs one probe of the claim at the cluster and records its
// outcome. seeds holds the manifests of the before-seeds by identity, for a
// writable probe.
func (r *hopRunner) runProbe(ctx context.Context, s Subject, p HopProbe, res *HopProbeResult, h *HopResult, seeds map[string][]byte) {
	ns := p.Namespace
	if ns == "" {
		ns = s.Namespace
	}
	unmet := func() {
		res.Outcome = ProbeUnmet
	}
	fail := func(err error) {
		res.Outcome, res.Detail = StageError, boundedText(err.Error(), MaxFreeText)
	}
	switch p.Probe {
	case ProbeReadable:
		for i := 0; i < hopProbeTries; i++ {
			ok, err := r.cluster.Exists(ctx, p.APIVersion, p.Kind, ns, p.Name)
			if err != nil {
				fail(err)
				return
			}
			if ok {
				res.Outcome = ProbeOK
				return
			}
			if i < hopProbeTries-1 {
				r.clock.Sleep(hopProbeGap)
			}
		}
		unmet()
	case ProbeCondition:
		ok, err := r.cluster.Condition(ctx, p.APIVersion, p.Kind, ns, p.Name, *p.Condition)
		switch {
		case err != nil:
			fail(err)
		case ok:
			res.Outcome = ProbeOK
		default:
			unmet()
		}
	case ProbeWritable:
		manifest := seeds[seedKeyOf(p.APIVersion, p.Kind, ns, p.Name)]
		if manifest == nil {
			fail(errors.New("the before-seed of a writable probe was not found"))
			return
		}
		r.answerProbe(res, h, r.tryAnswer(func() clusterAnswer { return r.cluster.DryRun(ctx, ns, manifest) }))
	}
}

// answerProbe records the server's answer to a probe that asked it to take an
// object.
func (r *hopRunner) answerProbe(res *HopProbeResult, h *HopResult, a clusterAnswer) {
	switch a.Outcome {
	case answerAccepted:
		res.Outcome = ProbeOK
	case answerRejected:
		res.Outcome, res.Detail = ProbeRejected, boundedText(a.Message, MaxFreeText)
		h.Rejections = append(h.Rejections, rejection(res.Target, a))
	default:
		res.Outcome, res.Detail = StageError, boundedText(a.Message, MaxFreeText)
	}
}

// seedKeyOf is the identity of an object of a seed.
func seedKeyOf(apiVersion, kind, namespace, name string) string {
	return apiVersion + "\x00" + kind + "\x00" + namespace + "\x00" + name
}

// helmStage maps the outcome of an install or an upgrade to the stage and,
// for a refusal of the server, the rejection of the hop.
func helmStage(o helmOutcome, ok string, refused string) (stage string) {
	switch o.Kind {
	case helmOK:
		return ok
	case helmRejected:
		return StageHelmRejected
	case helmServerRefused:
		return refused
	case helmTimedOut:
		return StageFailed
	}
	return StageError
}

// runHop runs one hop on the cluster and returns its result. Everything it
// touched is removed before it returns.
func (r *hopRunner) runHop(ctx context.Context, c Claim, first bool) (h HopResult) {
	s := c.Subject
	control := strings.HasPrefix(c.ID, "control.")
	from, _ := hopEnd(s.From)
	to, _ := hopEnd(s.To)
	r.seq++
	r.created = map[string]bool{}
	h = newHopResult(c)
	budget := time.Duration(s.TimeoutSeconds) * time.Second
	if budget == 0 {
		budget = DefaultHopTimeout
	}
	h.TimeoutSeconds = int(budget / time.Second)
	// Nothing is fetched or touched until the repository is public.
	h.RepositoryCheck = r.repositoryCheck(ctx, from.Chart.Repository, control)
	if h.RepositoryCheck == RepositoryPublic {
		h.RepositoryCheck = r.repositoryCheck(ctx, to.Chart.Repository, control)
	}
	if h.RepositoryCheck != RepositoryPublic {
		return h
	}
	// Both packages are fetched, read and pinned before anything is installed.
	fromPkg := r.fetchChart(ctx, "from", from, control, &h.FromChart, &h)
	toPkg := r.fetchChart(ctx, "to", to, control, &h.ToChart, &h)
	if !fromPkg.ok || !toPkg.ok {
		return h
	}
	h.CleanBefore = r.cleanBefore(ctx, s.Namespace, first)
	if h.CleanBefore == CleanUnverified {
		return h
	}
	values := filepath.Join(r.workdir, fmt.Sprintf("hop-%03d", r.seq), "values.json")
	if err := os.WriteFile(values, s.Values, 0o600); err != nil {
		failHop(&h, ReasonToolFailed, err.Error())
		return h
	}
	defer r.cleanup(ctx, s, &h)
	req := helmRequest{Release: s.ReleaseName, Namespace: s.Namespace, Values: values, Timeout: budget}

	// The from side.
	req.Package = fromPkg.path
	out := r.helm.Install(ctx, req)
	r.noteCRDs(ctx)
	h.Stages.Install = helmStage(out, StageInstalled, StageFailed)
	if out.Kind != helmOK {
		h.Detail = boundedText(out.Message, MaxDetail)
		if out.Kind == helmError {
			h.Error = boundedText(out.Message, MaxFreeText)
		}
		return h
	}
	stage, unready, failure, err := r.awaitReady(ctx, s.Namespace, budget)
	h.Stages.Ready = stage
	if err != nil {
		h.Error = boundedText(err.Error(), MaxFreeText)
	}
	if stage != StageReady {
		h.Unready, h.Failure = unready, failure
		return h
	}
	fromCRDs, err := r.cluster.CRDs(ctx)
	if err != nil {
		failHop(&h, ReasonToolFailed, err.Error())
		return h
	}
	r.noteCRDs(ctx)
	h.CRDs.From = r.newCRDs(fromCRDs)
	if h.Images.From, err = r.images(ctx, s.Namespace); err != nil {
		failHop(&h, ReasonToolFailed, err.Error())
		return h
	}

	heads, _ := seedHeads(s.Seed)
	seeds := map[string][]byte{}
	h.Stages.Seed = StageAccepted
	n := 0
	for i, hd := range heads {
		manifest, err := seedManifest(s.Seed[i])
		if err != nil {
			failHop(&h, ReasonToolFailed, err.Error())
			return h
		}
		ns := seedNamespace(hd, s.Namespace)
		seeds[seedKeyOf(hd.APIVersion, hd.Kind, ns, hd.Metadata.Name)] = manifest
		if hd.After {
			continue
		}
		o := &h.SeedObjects[n]
		n++
		if h.Stages.Seed != StageAccepted {
			continue
		}
		a := r.cluster.Create(ctx, ns, manifest)
		o.Message = boundedText(a.Message, MaxFreeText)
		switch a.Outcome {
		case answerAccepted:
			o.Outcome = "created"
		case answerRejected:
			o.Outcome, h.Stages.Seed = StageRejected, StageRejected
		default:
			o.Outcome, h.Stages.Seed = StageError, StageError
		}
	}
	if h.Stages.Seed != StageAccepted {
		return h
	}
	for i, p := range s.Probes {
		if p.when() == WhenFrom {
			r.runProbe(ctx, s, p, &h.Probes[i], &h, seeds)
		}
	}
	if state, _ := probeState(h.Probes, WhenFrom); state != "" {
		return h
	}
	// A release that was ready and is not any more, after its seeds and its
	// probes, was flapping.
	if ok, err := r.stillReady(ctx, s.Namespace); err != nil || !ok {
		h.Stages.Ready = StageNotReady
		if err != nil {
			h.Stages.Ready, h.Error = StageError, boundedText(err.Error(), MaxFreeText)
		}
		return h
	}

	// The upgrade in place, with the same values.
	req.Package = toPkg.path
	out = r.helm.Upgrade(ctx, req)
	r.noteCRDs(ctx)
	h.Stages.Upgrade = helmStage(out, StageUpgraded, StageApplyRejected)
	if out.Kind != helmOK {
		h.Detail = boundedText(out.Message, MaxDetail)
	}
	switch out.Kind {
	case helmServerRefused:
		h.Rejections = append(h.Rejections, rejection("upgrade", clusterAnswer{Reason: out.Reason, Object: out.Object}))
	case helmError:
		h.Error = boundedText(out.Message, MaxFreeText)
	}
	if out.Kind != helmOK && out.Kind != helmTimedOut {
		return h
	}
	stage, unready, failure, err = r.awaitReady(ctx, s.Namespace, budget)
	h.Stages.After = stage
	if err != nil {
		h.Error = boundedText(err.Error(), MaxFreeText)
	}
	if stage != StageReady {
		h.Unready, h.Failure = unready, failure
		r.afterImagesAndCRDs(ctx, s.Namespace, &h)
		return h
	}
	if out.Kind != helmOK {
		// helm gave up on a release the readings find ready: not a result.
		h.Stages.After = StageError
		failHop(&h, ReasonUnclassifiedFailure, "helm timed out on an upgrade the workloads then read ready")
		return h
	}
	// The after-seeds, then the probes at to.
	idx := len(s.Probes)
	for _, hd := range heads {
		if !hd.After {
			continue
		}
		res := &h.Probes[idx]
		idx++
		ns := seedNamespace(hd, s.Namespace)
		manifest := seeds[seedKeyOf(hd.APIVersion, hd.Kind, ns, hd.Metadata.Name)]
		r.answerProbe(res, &h, r.tryAnswer(func() clusterAnswer { return r.cluster.Create(ctx, ns, manifest) }))
	}
	for i, p := range s.Probes {
		if p.when() == WhenAfter {
			r.runProbe(ctx, s, p, &h.Probes[i], &h, seeds)
		}
	}
	if ok, err := r.stillReady(ctx, s.Namespace); err != nil || !ok {
		h.Stages.After = StageNotReady
		if err != nil {
			h.Stages.After, h.Error = StageError, boundedText(err.Error(), MaxFreeText)
		}
	}
	r.afterImagesAndCRDs(ctx, s.Namespace, &h)
	return h
}

// imageIDDigest is the digest an image ID names: the ID itself when it is a
// digest, else the digest after the last @ of a reference, with a scheme
// (docker-pullable://) put aside. A runtime that gives no digest gives none.
func imageIDDigest(id string) (string, bool) {
	if _, rest, ok := strings.Cut(id, "://"); ok {
		id = rest
	}
	if i := strings.LastIndex(id, "@"); i >= 0 {
		id = id[i+1:]
	}
	return id, isDigest(id)
}

// images reads the images of the pods of a namespace, once each, in order.
// Each image ID is recorded as the digest the runtime resolved it to, and an
// image that is no image reference, or has no digest, is no reading.
func (r *hopRunner) images(ctx context.Context, namespace string) ([]HopImage, error) {
	list, err := r.cluster.Images(ctx, namespace)
	if err != nil {
		return nil, err
	}
	for i := range list {
		digest, ok := imageIDDigest(list[i].ImageID)
		if !ok || !validImageRef(list[i].Image) {
			return nil, errors.New("a pod runs an image that is no image reference with a digest the runtime resolved")
		}
		list[i].ImageID = digest
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Image != list[j].Image {
			return list[i].Image < list[j].Image
		}
		return list[i].ImageID < list[j].ImageID
	})
	out := []HopImage{}
	for i, img := range list {
		if i == 0 || img != list[i-1] {
			out = append(out, img)
		}
	}
	return out, nil
}

// afterImagesAndCRDs records the images and the definitions at to; what
// cannot be read is a failure of the hop, never an empty list.
func (r *hopRunner) afterImagesAndCRDs(ctx context.Context, namespace string, h *HopResult) {
	imgs, err := r.images(ctx, namespace)
	if err != nil {
		failHop(h, ReasonToolFailed, err.Error())
		return
	}
	h.Images.To = imgs
	crds, err := r.cluster.CRDs(ctx)
	if err != nil {
		failHop(h, ReasonToolFailed, err.Error())
		return
	}
	r.noteCRDs(ctx)
	h.CRDs.To = r.newCRDs(crds)
	h.CRDs.Removed, h.CRDs.Leftover = removedVersions(h.CRDs.From, h.CRDs.To)
}

// noteCRDs records the definitions the cluster holds that the baseline lacks
// as this hop's. A read that fails records nothing: cleanup then finds the
// definitions unrecorded and leaves them, which is a failure of the hop.
func (r *hopRunner) noteCRDs(ctx context.Context) {
	crds, err := r.cluster.CRDs(ctx)
	if err != nil {
		return
	}
	for _, c := range r.newCRDs(crds) {
		r.created[c.Name] = true
	}
}

// cleanup removes what the hop left: the release, the namespace and the
// definitions the charts added. A cluster that is not clean afterwards is a
// failure of the hop, and the next hop finds it unverified.
func (r *hopRunner) cleanup(ctx context.Context, s Subject, h *HopResult) {
	var problems []string
	// Definitions registered at run time are recorded before anything is removed.
	r.noteCRDs(ctx)
	if err := r.helm.Uninstall(ctx, s.ReleaseName, s.Namespace); err != nil {
		problems = append(problems, "uninstall: "+err.Error())
	}
	if err := r.cluster.DeleteNamespace(ctx, s.Namespace); err != nil {
		problems = append(problems, "namespace: "+err.Error())
	}
	crds, err := r.cluster.CRDs(ctx)
	if err != nil {
		problems = append(problems, "definitions: "+err.Error())
	}
	// Deleted: every definition not in the baseline that was recorded up to the
	// start of cleanup, whoever made it (one that appeared between the clean
	// check and the start of cleanup is the hop's). One that appears later is
	// not recorded, is left in place, and is a failure.
	var added, stray []string
	for _, c := range r.newCRDs(crds) {
		if r.created[c.Name] {
			added = append(added, c.Name)
		} else {
			stray = append(stray, c.Name)
		}
	}
	if err := r.cluster.DeleteCRDs(ctx, added); err != nil {
		problems = append(problems, "definitions: "+err.Error())
	}
	if len(stray) > 0 {
		problems = append(problems, "definitions that this hop did not record were left in place")
	}
	if len(problems) == 0 {
		if r.cleanBefore(ctx, s.Namespace, false) != CleanVerified {
			problems = append(problems, "the cluster is not clean after the cleanup")
		}
	}
	if len(problems) > 0 {
		h.CleanupError = boundedText(strings.Join(problems, "; "), MaxFreeText)
		if h.Failure == "" {
			h.Failure = ReasonCleanupFailed
		}
	}
}

// runHops runs the claims in order on the cluster and returns the run: every
// text redacted, the observations digested, the file sealed, and the whole
// checked as the reader checks it. A run that does not pass is no run.
func (r *hopRunner) runHops(ctx context.Context, claims []Claim, cfg hopRunConfig) (HopRun, error) {
	run := HopRun{Schema: HopRunSchema, Line: cfg.Line, Image: cfg.Image, ObservedImageDigests: cfg.Observed, ClusterConfigDigest: cfg.ClusterConfigDigest, Hops: []HopResult{}}
	// The contract and the pins, before anything of the cluster is read.
	if err := hopPreflight(claims); err != nil {
		return run, err
	}
	info, err := r.cluster.Info(ctx)
	if err != nil {
		return run, fmt.Errorf("cluster: %w", err)
	}
	if !info.Kind {
		return run, errors.New("the cluster is not a kind cluster: a hop runs on a kind cluster only")
	}
	if lineOf(strings.TrimPrefix(info.ServerVersion, "v")) != cfg.Line || !isLine(cfg.Line) {
		return run, fmt.Errorf("the API server is %s, not line %s", info.ServerVersion, cfg.Line)
	}
	helmVersion, err := r.helm.Version(ctx)
	if err != nil {
		return run, fmt.Errorf("helm: %w", err)
	}
	crds, err := r.cluster.CRDs(ctx)
	if err != nil {
		return run, fmt.Errorf("cluster: %w", err)
	}
	r.baseline = hopCRDNames(crds)
	run.ServerVersion, run.HelmVersion, run.TakenAt = info.ServerVersion, helmVersion, r.clock.Now().UTC().Format(time.RFC3339)
	run.Architecture, run.ContainerRuntimeVersion, run.Nodes, run.ClusterUID = info.Architecture, info.ContainerRuntimeVersion, info.Nodes, info.ClusterUID
	for i, c := range claims {
		h := r.runHop(ctx, c, i == 0)
		h.ObservationDigest = observationDigest(h)
		run.Hops = append(run.Hops, h)
	}
	// The one place free text is cleaned before it is written.
	redactRun(&run)
	run = sealedRun(run)
	if err := run.validate(); err != nil {
		return run, fmt.Errorf("the run does not pass its own contract, and is not written: %w", err)
	}
	return run, nil
}

// writeHopRun writes a run file, only where none exists.
func writeHopRun(path string, run HopRun) error {
	data, err := json.MarshalIndent(run, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}
