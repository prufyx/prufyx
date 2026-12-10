package targetdraft

import (
	"bytes"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
)

const (
	roGroup = "kueue.x-k8s.io"
	roSlug  = "kueue"
	roRepo  = "kubernetes-sigs/kueue"
)

func roRecords() []customresources.ReservedGroup {
	return []customresources.ReservedGroup{
		{Name: "a.x-k8s.io", Owner: "a", Repository: "https://github.com/sigs/a", Reason: "r"},
		{Name: "b.x-k8s.io", Owner: "b", Repository: "https://github.com/sigs/b", Reason: "r"},
	}
}

func TestOwnsReservedExactRecordOnly(t *testing.T) {
	rec := roRecords()
	if !ownsReserved(rec, "a.x-k8s.io", "a", "sigs/a") {
		t.Fatal("exact owner and repository must be accepted")
	}
	for name, c := range map[string][4]string{
		"carrier slug":          {"a.x-k8s.io", "b", "sigs/a"},
		"other slug":            {"a.x-k8s.io", "A", "sigs/a"},
		"other repository":      {"a.x-k8s.io", "a", "sigs/b"},
		"fork repository":       {"a.x-k8s.io", "a", "fork/a"},
		"case variant":          {"a.x-k8s.io", "a", "Sigs/a"},
		"trailing dot":          {"a.x-k8s.io", "a", "sigs/a."},
		"dot git":               {"a.x-k8s.io", "a", "sigs/a.git"},
		"trailing slash":        {"a.x-k8s.io", "a", "sigs/a/"},
		"host prefixed":         {"a.x-k8s.io", "a", "github.com/sigs/a"},
		"ssh spelling":          {"a.x-k8s.io", "a", "git@github.com:sigs/a"},
		"no record for group":   {"c.x-k8s.io", "a", "sigs/a"},
		"record of other group": {"b.x-k8s.io", "a", "sigs/a"},
		"subgroup of record":    {"x.a.x-k8s.io", "a", "sigs/a"},
		"empty group":           {"", "a", "sigs/a"},
		"empty slug":            {"a.x-k8s.io", "", "sigs/a"},
		"empty repository":      {"a.x-k8s.io", "a", ""},
	} {
		if ownsReserved(rec, c[0], c[1], c[2]) {
			t.Errorf("%s accepted", name)
		}
	}
	if ownsReserved(nil, "a.x-k8s.io", "a", "sigs/a") {
		t.Error("no records accepted")
	}
	// The record's own repository spelling must be the exact URL.
	rec[0].Repository = "https://github.com/Sigs/a"
	if ownsReserved(rec, "a.x-k8s.io", "a", "sigs/a") {
		t.Error("record with a case-variant repository accepted")
	}
	rec[0].Repository = "https://github.com/sigs/a.git"
	if ownsReserved(rec, "a.x-k8s.io", "a", "sigs/a") {
		t.Error("record with a .git repository accepted")
	}
}

// The shipped list: the owner of each reviewed record is accepted for its own
// repository and nobody else is; a group outside the list stays stopped.
func TestReservedStopAgainstShippedRecords(t *testing.T) {
	recs := customresources.ReservedGroups()
	if len(recs) == 0 {
		t.Fatal("no shipped records")
	}
	seen := map[string]bool{}
	for _, r := range recs {
		if seen[r.Name] {
			t.Fatalf("two records for %s: validate must make this impossible", r.Name)
		}
		seen[r.Name] = true
		repo := r.Repository[len("https://github.com/"):]
		if reservedStop(r.Name, r.Owner, repo) {
			t.Errorf("%s: owner with exact repository stopped", r.Name)
		}
		// The generic x-k8s.io owner rule lets a kubernetes or kubernetes-sigs
		// repository through the reserved stop whatever the slug; the stop that
		// takes over for a carrier or another repository is the index one
		// (group-owned-elsewhere), asserted through classify.
		generic := xk8sSubgroupOwner(r.Name, repo)
		if generic {
			for _, other := range []string{repo, "kubernetes-sigs/other-repo", "kubernetes/other-repo"} {
				if reservedStop(r.Name, r.Owner+"-carrier", other) {
					t.Errorf("%s: generic rule did not admit %s", r.Name, other)
				}
				if !roHas(roStops(r.Owner+"-carrier", other, r.Name, false), StopGroupOwnedElsewhere) {
					t.Errorf("%s: carrier %s did not get %s", r.Name, other, StopGroupOwnedElsewhere)
				}
			}
		} else {
			if !reservedStop(r.Name, r.Owner+"-carrier", repo) {
				t.Errorf("%s: carrier slug not stopped", r.Name)
			}
			if !reservedStop(r.Name, r.Owner, repo+"x") {
				t.Errorf("%s: other repository not stopped", r.Name)
			}
			if !reservedStop("x."+r.Name, r.Owner, repo) {
				t.Errorf("%s: subgroup of a record not stopped", r.Name)
			}
		}
		if !reservedStop(r.Name, r.Owner, "fork/"+repo) || !reservedStop(r.Name, r.Owner, "some-user/"+r.Owner) {
			t.Errorf("%s: fork repository not stopped", r.Name)
		}
	}
	if !reservedStop("unrecorded.storage.k8s.io", "some-project", "some-org/some-project") {
		t.Error("group without a record not stopped")
	}
	// snapshot.storage.k8s.io: stopped for its candidate owner exactly when
	// the shipped list holds no record naming that owner and repository.
	snapOwned := ownsReserved(customresources.ReservedGroups(), "snapshot.storage.k8s.io", "external-snapshotter", "kubernetes-csi/external-snapshotter")
	if reservedStop("snapshot.storage.k8s.io", "external-snapshotter", "kubernetes-csi/external-snapshotter") == snapOwned {
		t.Error("snapshot group: stop does not follow the shipped record")
	}
	if !reservedStop("snapshot.storage.k8s.io", "some-project", "some-org/some-project") {
		t.Error("snapshot group stopped for a non-owner: not stopped")
	}
	if !reservedStop("policy.networking.k8s.io", roSlug, roRepo) {
		t.Error("unrelated reserved group not stopped")
	}
	if !reservedStop("apps", roSlug, roRepo) || !reservedStop("", roSlug, roRepo) {
		t.Error("Kubernetes API group not stopped")
	}
	if reservedStop("widgets.example.test", "x", "o/x") {
		t.Error("ordinary group stopped")
	}
}

func roFinding(path, group string) *finding {
	return &finding{Path: path, CRDs: []crd{{Group: group, Kind: "K", Versions: []string{"v1:true:true"}}}}
}

func roStops(slug, repo, group string, filtered bool) []Stop {
	const p = "config/crd/x.yaml"
	rules := &Rules{Schema: RulesSchema, InstallPaths: []InstallPathRule{{Path: p, Reason: "r", Evidence: "e"}}}
	if filtered {
		rules.PathFilter = []PathFilterRule{{Glob: p, Reason: "r", Evidence: "e", ExpectFiles: 1}}
	}
	r := classify("v1.0.0", "c", []*finding{roFinding(p, group)}, rules, slug, repo, customresources.DefaultIndex(), nil)
	// A fixture whose only file is filtered has no source: not the subject.
	var out []Stop
	for _, st := range r.stops {
		if st.Code != StopNoCRDSource {
			out = append(out, st)
		}
	}
	return out
}

func roHas(stops []Stop, code string) bool {
	for _, s := range stops {
		if s.Code == code {
			return true
		}
	}
	return false
}

// Read site: the recorded owner is no longer stopped; a carrier, a wrong
// repository, a spelling that is not byte-equal and a group other than the
// record's keep the typed stop.
func TestClassifyReservedGroupReadSite(t *testing.T) {
	if s := roStops(roSlug, roRepo, roGroup, false); len(s) != 0 {
		t.Fatalf("record owner stopped: %+v", s)
	}
	for name, c := range map[string][3]string{
		"carrier":          {"csi-driver-nfs", "some-org/kueue", roGroup},
		"other repository": {roSlug, "fork/kueue", roGroup},
		"case variant":     {roSlug, "Kubernetes-sigs/kueue", roGroup},
		"dot git":          {roSlug, roRepo + ".git", roGroup},
		"other group":      {roSlug, "some-org/kueue", "other.x-k8s.io"},
		"unrecorded group": {"some-project", "some-org/some-project", "unrecorded.storage.k8s.io"},
		"kubernetes.io":    {roSlug, roRepo, "x.kubernetes.io"},
		"k8s.io":           {roSlug, roRepo, "policy.networking.k8s.io"},
	} {
		if !roHas(roStops(c[0], c[1], c[2], false), StopReservedGroup) {
			t.Errorf("%s: not stopped with %s", name, StopReservedGroup)
		}
	}
}

// Filtered-copy site: the same decision. A carrier's copy stays a legitimate
// copy; the recorded owner may not hide its own group behind a filter; a
// group without a record is unchanged.
func TestClassifyReservedGroupFilteredSite(t *testing.T) {
	if s := roStops("csi-driver-nfs", "some-org/kueue", roGroup, true); len(s) != 0 {
		t.Fatalf("carrier copy changed: %+v", s)
	}
	if s := roStops(roSlug, roRepo, "policy.networking.k8s.io", true); len(s) != 0 {
		t.Fatalf("unrelated reserved copy changed: %+v", s)
	}
	if s := roStops(roSlug, "fork/kueue", roGroup, true); len(s) != 0 {
		t.Fatalf("wrong-repository copy changed: %+v", s)
	}
	if !roHas(roStops(roSlug, roRepo, roGroup, true), StopFilterHidesOwned) {
		t.Fatal("recorded owner hiding its own group behind a filter must stop")
	}
}

// Filtered-copy site for the owners the generic rule is for: a kubernetes or
// kubernetes-sigs target. A filtered copy of a group another project lists is a
// legitimate copy; of an unlisted x-k8s.io subgroup it stops (filter-hides-
// unowned, no longer a silent reserved-namespace copy); of the target's own
// group it stops (filter-hides-owned).
func TestClassifyFilteredSiteForKubernetesOwners(t *testing.T) {
	for _, repo := range []string{"kubernetes-sigs/kueue", "kubernetes/kueue"} {
		if s := roStops(roSlug, repo, "cluster.x-k8s.io", true); len(s) != 0 {
			t.Errorf("%s: filtered copy of a listed group stopped: %+v", repo, s)
		}
		if !roHas(roStops(roSlug, repo, "unlisted-thing.x-k8s.io", true), StopFilterHidesUnowned) {
			t.Errorf("%s: filtered copy of an unlisted x-k8s.io subgroup not stopped with %s", repo, StopFilterHidesUnowned)
		}
		if !roHas(roStops(roSlug, repo, roGroup, true), StopFilterHidesOwned) {
			t.Errorf("%s: filtered copy of the own group not stopped with %s", repo, StopFilterHidesOwned)
		}
		// outside the two organisations the reserved stop keeps the old result
		if s := roStops(roSlug, "some-user/kueue", "unlisted-thing.x-k8s.io", true); len(s) != 0 {
			t.Errorf("fork: filtered reserved copy changed: %+v", s)
		}
	}
}

// Read site: the generic rule admits an unlisted subgroup for kubernetes and
// kubernetes-sigs owners only.
func TestClassifyReadSiteOwnerRule(t *testing.T) {
	for _, repo := range []string{"kubernetes-sigs/thing", "kubernetes/thing"} {
		if s := roStops("thing", repo, "unlisted-thing.x-k8s.io", false); len(s) != 0 {
			t.Errorf("%s: owner rule stopped: %+v", repo, s)
		}
	}
	for _, repo := range []string{"some-user/thing", "kubernetes-sigs-evil/thing", "Kubernetes-Sigs/thing", "kubernetes-sigs/thing.git"} {
		if !roHas(roStops("thing", repo, "unlisted-thing.x-k8s.io", false), StopReservedGroup) {
			t.Errorf("%s: not stopped with %s", repo, StopReservedGroup)
		}
	}
}

// The admission is visible: the report carries one owner-admitted-group
// decision for a rule-admitted group and none for a recorded one.
func TestGenerateReportsOwnerAdmittedGroup(t *testing.T) {
	src := ipSource(func(_ string, m *memTree) {
		m.files["api/config/crd/thing.x-k8s.io_things.yaml"] = ipDocs(ipCRD("unlisted-thing.x-k8s.io", "Thing"))
	})
	i := ipInput(src, ipRules(t, `[`+ipEntry+`]`))
	i.Slug, i.Name, i.Repo = "thing", "Thing", "github.com/kubernetes-sigs/thing"
	res, err := Generate(i)
	if err != nil || res == nil {
		t.Fatalf("generate: %v", err)
	}
	n := 0
	for _, d := range res.Report.Decisions {
		if d.Rule == RuleOwnerAdmittedGroup && d.Subject == "unlisted-thing.x-k8s.io" && strings.Contains(d.Detail, "kubernetes-sigs/thing") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("report has %d %s decisions, want 1: %+v", n, RuleOwnerAdmittedGroup, res.Report.Decisions)
	}
	// a recorded owner gets no such decision
	rec := ipSource(func(_ string, m *memTree) {
		m.files["api/config/crd/kueue.x-k8s.io_workloads.yaml"] = ipDocs(ipCRD(roGroup, "Workload"))
	})
	j := ipInput(rec, ipRules(t, `[`+ipEntry+`]`))
	j.Slug, j.Name, j.Repo = roSlug, "Kueue", "github.com/"+roRepo
	if res, err := Generate(j); err != nil || res == nil {
		t.Fatalf("recorded owner: %v", err)
	} else {
		for _, d := range res.Report.Decisions {
			if d.Rule == RuleOwnerAdmittedGroup {
				t.Errorf("recorded owner got %+v", d)
			}
		}
	}
}

// End to end: Generate wires the upstream repository through to the decision.
// The shipped kueue record accepts its exact slug and repository; the same
// fixture under another repository string stays a reserved-group stop.
func TestGenerateReservedGroupRecordEndToEnd(t *testing.T) {
	src := ipSource(func(_ string, m *memTree) {
		m.files["api/config/crd/kueue.x-k8s.io_workloads.yaml"] = ipDocs(ipCRD(roGroup, "Workload"))
	})
	in := func(slug, repo string) Input {
		i := ipInput(src, ipRules(t, `[`+ipEntry+`]`))
		i.Slug, i.Name, i.Repo = slug, "Kueue", repo
		return i
	}
	res, err := Generate(in(roSlug, "github.com/"+roRepo))
	if err != nil {
		t.Fatalf("recorded owner: generate: %v", err)
	}
	if res == nil {
		t.Fatal("recorded owner: nil result")
	}
	if !bytes.Contains(res.A, []byte(roGroup)) {
		t.Errorf("emitted target does not name %s", roGroup)
	}
	for _, c := range [][2]string{{roSlug, "github.com/fork/kueue"}, {"carrier", "github.com/some-org/kueue"}} {
		res, err := Generate(in(c[0], c[1]))
		if res != nil {
			t.Errorf("%v: result returned with a stop", c)
		}
		se := wantStop(t, err, StopReservedGroup)
		for _, st := range se.Stops {
			if st.Code != StopReservedGroup {
				t.Errorf("%v: unrelated stop %+v", c, st)
			}
		}
	}
}
