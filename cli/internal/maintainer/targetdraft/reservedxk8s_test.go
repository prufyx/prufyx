package targetdraft

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// The generator-side owner rule: a proper subgroup of x-k8s.io of a repository
// owned exactly by kubernetes or kubernetes-sigs is not a reserved stop (the
// run emits the ownership record instead); every other case keeps the stop.
func TestXK8sSubgroupOwnerRule(t *testing.T) {
	for _, c := range []struct {
		name, group, repo string
		allowed           bool
	}{
		{"sigs autoscaling", "autoscaling.x-k8s.io", "kubernetes-sigs/autoscaler", true},
		{"sigs kueue", "kueue.x-k8s.io", "kubernetes-sigs/kueue", true},
		{"kubernetes autoscaling", "autoscaling.x-k8s.io", "kubernetes/autoscaler", true},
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
		{"version", "kueue.x-k8s.io", "kubernetes-sigs/kueue@v1", false},
		{"query", "kueue.x-k8s.io", "kubernetes-sigs/kueue?x=y", false},
		{"fragment", "kueue.x-k8s.io", "kubernetes-sigs/kueue#f", false},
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
	}
}

// reservedStop for an unrecorded subgroup: admitted for the two owners with a
// slug, stopped for everything else, and a group that has a record is decided
// by the record alone.
func TestReservedStopOwnerRule(t *testing.T) {
	const g = "unlisted-thing.x-k8s.io"
	for _, repo := range []string{"kubernetes-sigs/thing", "kubernetes/thing"} {
		if reservedStop(g, "thing", repo) {
			t.Errorf("%s: owner rule stopped", repo)
		}
		if !reservedStop(g, "", repo) {
			t.Errorf("%s: empty slug not stopped", repo)
		}
	}
	for _, c := range [][2]string{
		{g, "some-user/thing"}, {g, "kubernetes-sigs-evil/thing"}, {g, "Kubernetes-Sigs/thing"},
		{g, "kubernetes-sigs/thing.git"}, {g, ""}, {"x-k8s.io", "kubernetes-sigs/thing"},
		{"foo.k8s.io", "kubernetes/thing"}, {"foo.kubernetes.io", "kubernetes/thing"},
		{"kubernetes.io", "kubernetes/thing"}, {"k8s.io", "kubernetes/thing"},
	} {
		if !reservedStop(c[0], "thing", c[1]) {
			t.Errorf("reservedStop(%q, thing, %q) did not stop", c[0], c[1])
		}
	}
	// a recorded group: another slug or repository stays stopped even under a
	// kubernetes-sigs repository
	if !reservedStop(roGroup, "kueue-carrier", "kubernetes-sigs/other") || !reservedStop(roGroup, roSlug, "kubernetes-sigs/other") {
		t.Error("recorded group admitted by the owner rule")
	}
	if _, ok := reservedRecordFor(roGroup, "kueue-carrier", "kubernetes-sigs/other"); ok {
		t.Error("record proposed for an already recorded group")
	}
}

func xk8sInput(t *testing.T, slug, repo, group string) Input {
	t.Helper()
	src := ipSource(func(_ string, m *memTree) {
		m.files["api/config/crd/thing.x-k8s.io_things.yaml"] = ipDocs(ipCRD(group, "Thing"))
	})
	i := ipInput(src, ipRules(t, `[`+ipEntry+`]`))
	i.Slug, i.Name, i.Repo = slug, "Thing", repo
	return i
}

// The run admits an unlisted subgroup for the two owners and emits the
// reserved ownership record next to the row; the row and the record load
// through the real table validation exactly as hand-written ones.
func TestGenerateEmitsReservedRecordForOwnerRule(t *testing.T) {
	const g = "unlisted-thing.x-k8s.io"
	for _, owner := range []string{"kubernetes-sigs", "kubernetes"} {
		res := mustGenerate(t, xk8sInput(t, "thing", "github.com/"+owner+"/thing", g))
		want := ReservedRecord{Name: g, Owner: "thing", Repository: "https://github.com/" + owner + "/thing"}
		if len(res.Report.ReservedRecords) != 1 {
			t.Fatalf("%s: %d records, want 1: %+v", owner, len(res.Report.ReservedRecords), res.Report.ReservedRecords)
		}
		rec := res.Report.ReservedRecords[0]
		if rec.Name != want.Name || rec.Owner != want.Owner || rec.Repository != want.Repository {
			t.Fatalf("%s: record %+v, want %+v", owner, rec, want)
		}
		if !strings.Contains(rec.Reason, "reviewer confirms") || strings.Contains(rec.Reason, "is defined by") {
			t.Errorf("%s: reason must be neutral: %q", owner, rec.Reason)
		}
		n := 0
		for _, d := range res.Report.Decisions {
			if d.Rule == RuleOwnerAdmittedGroup && d.Subject == g {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: %d %s decisions, want 1", owner, n, RuleOwnerAdmittedGroup)
		}
		// the row (reserved group only; the fixture's documentation-domain group
		// is refused on its own account) with the emitted record loads
		var rowDoc map[string]any
		if err := json.Unmarshal(res.TableRow, &rowDoc); err != nil {
			t.Fatal(err)
		}
		var only []any
		for _, grp := range rowDoc["groups"].([]any) {
			if grp.(map[string]any)["name"] == g {
				only = append(only, grp)
			}
		}
		rowDoc["groups"] = only
		recJSON, _ := json.Marshal(rec)
		var recDoc map[string]any
		_ = json.Unmarshal(recJSON, &recDoc)
		raw, _ := json.Marshal(map[string]any{"schema": customresources.TableSchema, "projects": []any{rowDoc}, "reserved": []any{recDoc}})
		if _, _, err := customresources.LoadTable(raw); err != nil {
			t.Fatalf("%s: emitted row and record refused by table validation: %v", owner, err)
		}
		// control: the row without its record is refused (the table and the
		// gate still demand the record)
		noRec, _ := json.Marshal(map[string]any{"schema": customresources.TableSchema, "projects": []any{rowDoc}, "reserved": []any{}})
		if _, _, err := customresources.LoadTable(noRec); err == nil {
			t.Fatalf("%s: control: the row without a record must be refused", owner)
		}
	}
}

// Negative: every other owner, spelling and group keeps the typed stop and
// emits no record.
func TestGenerateOwnerRuleRefusals(t *testing.T) {
	for _, c := range []struct{ name, slug, repo, group string }{
		{"other owner", "thing", "github.com/some-org/thing", "unlisted-thing.x-k8s.io"},
		{"fork owner", "thing", "github.com/some-user/kubernetes-sigs", "unlisted-thing.x-k8s.io"},
		{"lookalike owner", "thing", "github.com/kubernetes-sigs-evil/thing", "unlisted-thing.x-k8s.io"},
		{"owner case", "thing", "github.com/Kubernetes-Sigs/thing", "unlisted-thing.x-k8s.io"},
		{"dot git", "thing", "github.com/kubernetes-sigs/thing.git", "unlisted-thing.x-k8s.io"},
		{"x-k8s.io itself", "thing", "github.com/kubernetes-sigs/thing", "x-k8s.io"},
		{"k8s.io subgroup", "thing", "github.com/kubernetes/thing", "unlisted-thing.k8s.io"},
		{"kubernetes.io subgroup", "thing", "github.com/kubernetes/thing", "unlisted-thing.kubernetes.io"},
		{"recorded group, carrier slug", "kueue-carrier", "github.com/kubernetes-sigs/other", roGroup},
		{"recorded group, other repo", roSlug, "github.com/kubernetes-sigs/other", roGroup},
	} {
		res, err := Generate(xk8sInput(t, c.slug, c.repo, c.group))
		if res != nil {
			t.Errorf("%s: result returned", c.name)
			continue
		}
		// a non-canonical repository spelling is refused earlier, by the
		// canonical-form stop; either way nothing is admitted and no record exists
		want := StopReservedGroup
		if c.repo != strings.ToLower(c.repo) || strings.HasSuffix(c.repo, ".git") {
			want = StopRepoNotCanonical
		}
		wantStop(t, err, want)
	}
	// empty repository is refused before any rule (bad input), never admitted
	if res, err := Generate(xk8sInput(t, "thing", "", "unlisted-thing.x-k8s.io")); res != nil || err == nil {
		t.Errorf("empty repository admitted: %v", err)
	}
	// the report of an ordinary or recorded run proposes no record
	res := mustGenerate(t, func() Input {
		src := ipSource(func(_ string, m *memTree) {
			m.files["api/config/crd/kueue.x-k8s.io_workloads.yaml"] = ipDocs(ipCRD(roGroup, "Workload"))
		})
		i := ipInput(src, ipRules(t, `[`+ipEntry+`]`))
		i.Slug, i.Name, i.Repo = roSlug, "Kueue", "github.com/"+roRepo
		return i
	}())
	if len(res.Report.ReservedRecords) != 0 || strings.Contains(string(res.TableRow), "reservedRecords") {
		t.Errorf("recorded owner got records: %+v", res.Report.ReservedRecords)
	}
}
