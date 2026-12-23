// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// storeFixture is a local knowledge database signed with ephemeral test
// keys, in one of the two CNCF layouts.
type storeFixture struct {
	t        *testing.T
	repo     *knowledgefixture.ProjectsRepository
	dir      string
	root     string
	store    string
	layout   string
	version  int64
	projects []string
	// client is the oldest supported client the package is built for; empty
	// builds for no named client, which leaves the release notes out.
	client string
}

func newStoreFixture(t *testing.T, layout string, projects ...string) *storeFixture {
	t.Helper()
	if len(projects) == 0 {
		projects = []string{kubernetesSlug, "etcd"}
	}
	repo, err := knowledgefixture.NewProjectsRepository(time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	dir := t.TempDir()
	f := &storeFixture{t: t, repo: repo, dir: dir, store: filepath.Join(dir, "store"), layout: layout, projects: projects}
	f.root = f.write("root.json", repo.Root)
	return f
}

func (f *storeFixture) write(name string, raw []byte) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return path
}

// importPack signs pack (nil: the embedded pack) at revision in the
// fixture's layout and imports it into the store.
func (f *storeFixture) importPack(pack []byte, revision string) {
	f.t.Helper()
	targets := map[string][]byte{}
	switch f.layout {
	case cncfknowledge.LayoutSingleTarget:
		raw := boundedLegacyScanFixture(f.t, pack, revision, f.projects)
		targets[knowledge.ConstraintsTargetPath] = raw
	default:
		var index cncfcheck.ExternalTarget
		var projects []cncfcheck.ExternalTarget
		var err error
		switch {
		case pack == nil && f.client != "":
			index, projects, _, err = cncfcheck.BuildEmbeddedExternalTargetsPinned(revision, nil, f.client)
		case pack == nil:
			index, projects, err = cncfcheck.BuildEmbeddedExternalTargets(revision, nil)
		case f.client != "":
			index, projects, _, err = cncfcheck.BuildExternalTargetsFromPackPinned(pack, revision, f.client)
		default:
			index, projects, err = cncfcheck.BuildExternalTargetsFromPack(pack, revision)
		}
		if err != nil {
			f.t.Fatal(err)
		}
		targets[index.Path] = index.Bytes
		for _, project := range projects {
			targets[project.Path] = project.Bytes
		}
	}
	f.version++
	raw, err := f.repo.Package(knowledgefixture.ProjectsPackage{Version: f.version, Targets: targets})
	if err != nil {
		f.t.Fatal(err)
	}
	request := knowledge.ImportRequest{PackagePath: f.write("package.tar", raw), StoreRoot: f.store}
	if f.version == 1 {
		request.BootstrapRootPath, request.BootstrapRootDigest = f.root, f.repo.RootDigest
	}
	if f.layout == cncfknowledge.LayoutSingleTarget {
		_, err = knowledge.ImportConstraints(request)
	} else {
		_, err = knowledge.ImportConstraintsProjects(request)
	}
	if err != nil {
		f.t.Fatal(err)
	}
}

// openAt opens the store for kubernetes and moves its evaluation instant to
// at. Only tests move the instant; the command always evaluates at the
// verifier's clock.
func openAt(t *testing.T, store, at string) *Store {
	t.Helper()
	opened, err := OpenStore(store, []string{kubernetesSlug})
	if err != nil {
		t.Fatal(err)
	}
	instant, err := time.Parse(time.RFC3339, at)
	if err != nil {
		t.Fatal(err)
	}
	moved := *opened
	moved.info.EvaluatedAt = instant
	return &moved
}

// storeArgs are args without --now.
func storeArgs(paths []string, extra ...string) []string {
	return append(append(append([]string{}, paths...), declared...), extra...)
}

// embeddedPack is the embedded rule pack as published.
func embeddedPack(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(testdata), "..", "cncfcheck", "data", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// embeddedPackWithoutServedLists is the embedded rule pack without its
// served-API lists, at the line attestation schema the pack had before them.
// The tests that drop a project from the pack build on it: a list of the
// dropped project would otherwise still decide its manifests.
func embeddedPackWithoutServedLists(t *testing.T) []byte {
	t.Helper()
	var pack map[string]any
	decoder := json.NewDecoder(bytes.NewReader(embeddedPack(t)))
	decoder.UseNumber()
	if err := decoder.Decode(&pack); err != nil {
		t.Fatal(err)
	}
	delete(pack, "servedAPIs")
	delete(pack, "pathPolicies")
	// The release-note removal rules (crossing) and the entries of community
	// projects need a higher schema level than the one this pack takes, and
	// play no part in these tests.
	var entries []any
	for _, item := range pack["entries"].([]any) {
		entry := item.(map[string]any)
		if _, crossing := entry["rule"].(map[string]any)["crossing"]; !crossing && !cncfcheck.IsCommunityProject(entry["project"].(string)) {
			entries = append(entries, item)
		}
	}
	pack["entries"] = entries
	pack["schema"] = "prufyx.io/cncf-source-rule-pack/v1alpha4"
	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	// Admission wants the exact schema level, so a kept entry or pack member
	// that needs another one must fail here, not later in an import. editPack
	// drops the attestations of the components left without a rule, as the
	// tests that use this pack do.
	admitted := editPack(t, out, func(string, map[string]any) bool { return true })
	if _, _, err := cncfcheck.BuildExternalTargetsFromPack(admitted, "1"); err != nil {
		t.Fatalf("embeddedPackWithoutServedLists: the filtered pack is not admitted at schema %v; filter out the entry or pack member that needs another schema level: %v", pack["schema"], err)
	}
	return out
}

// editPack rewrites the pack's entries with edit; an entry for which edit
// returns false is dropped.
func editPack(t *testing.T, raw []byte, edit func(project string, rule map[string]any) bool) []byte {
	t.Helper()
	var pack map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&pack); err != nil {
		t.Fatal(err)
	}
	var kept []any
	for _, item := range pack["entries"].([]any) {
		entry := item.(map[string]any)
		if edit(entry["project"].(string), entry["rule"].(map[string]any)) {
			kept = append(kept, entry)
		}
	}
	pack["entries"] = kept
	// The shipped upgrade-path policy is left out: these tests state what the
	// store answers over rules whose leases they move, and a policy that
	// planned the hops would add its own lease to every case.
	delete(pack, "pathPolicies")
	// A line attestation of a component none of whose rules is kept goes with
	// them: the edited pack must not decide lines of a project it dropped.
	if atts, ok := pack["lineAttestations"].([]any); ok {
		components := map[string]bool{}
		for _, item := range kept {
			rule := item.(map[string]any)["rule"].(map[string]any)
			components[rule["subject"].(map[string]any)["component"].(string)] = true
		}
		var keptAtts []any
		for _, item := range atts {
			if components[item.(map[string]any)["component"].(string)] {
				keptAtts = append(keptAtts, item)
			}
		}
		if len(keptAtts) == 0 {
			delete(pack, "lineAttestations")
		} else {
			pack["lineAttestations"] = keptAtts
		}
	}
	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// withoutComponentRecords removes the pack's line attestations of
// component (a pack without a project's rules is a pack without its
// records) and sets the schema to the level of what remains: the line
// attestation level while an attestation remains, else the set level when
// a set rule remains, else the ranged level.
func withoutComponentRecords(t *testing.T, raw []byte, component string) []byte {
	t.Helper()
	var pack map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&pack); err != nil {
		t.Fatal(err)
	}
	for member := range pack {
		switch member {
		case "schema", "revision", "policyId", "policyDigest", "landscapeFileDigest", "registryDigest", "entries", "lineAttestations":
		default:
			t.Fatalf("pack member %s is not handled", member)
		}
	}
	var kept []any
	if attestations, ok := pack["lineAttestations"].([]any); ok {
		for _, item := range attestations {
			if item.(map[string]any)["component"] != component {
				kept = append(kept, item)
			}
		}
	}
	delete(pack, "lineAttestations")
	pack["schema"] = "prufyx.io/cncf-source-rule-pack/v1alpha2"
	for _, item := range pack["entries"].([]any) {
		if item.(map[string]any)["rule"].(map[string]any)["operator"] == "forbid_set_member" {
			pack["schema"] = "prufyx.io/cncf-source-rule-pack/v1alpha3"
		}
	}
	if len(kept) > 0 {
		pack["lineAttestations"] = kept
		pack["schema"] = "prufyx.io/cncf-source-rule-pack/v1alpha4"
	}
	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// withoutProvenance is the report JSON with the provenance member removed.
func withoutProvenance(t *testing.T, report scanreport.Report) []byte {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(jsonOf(t, report), &members); err != nil {
		t.Fatal(err)
	}
	if _, found := members["provenance"]; !found {
		t.Fatal("report has no provenance")
	}
	delete(members, "provenance")
	out, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// humanBody is the human output before the provenance footer.
func humanBody(report scanreport.Report) string {
	human := string(scanreport.Human(report, scanreport.HumanOptions{Verbose: true, ShowPasses: true}))
	index := strings.Index(human, "\nevaluated at ")
	if index < 0 {
		return human
	}
	return human[:index]
}

var storeLayouts = []string{cncfknowledge.LayoutSingleTarget, cncfknowledge.LayoutPerProject}

// TestScanStoreMatchesEmbedded: a database that holds the embedded pack, in
// either layout, gives the embedded answer: the same exit, and the same JSON
// and human output apart from provenance. Provenance names the database.
func TestScanStoreMatchesEmbedded(t *testing.T) {
	type scenario struct {
		name     string
		options  knowledgeOptions
		manifest string
		extra    []string
		exit     int
	}
	// The pack's own single basis: the Kubernetes removal rules are reviewed
	// today and mechanical once the served-API supersede is on main. The line
	// attestations stay reviewed, so a mechanical-only path cannot be decided
	// (UNKNOWN) while a reviewed-only one is (BLOCKED).
	ownBasis, _ := kubernetesRuleBases()
	ownBasisExit := scanreport.ExitBlocked
	if supersedeids.Superseded() {
		ownBasisExit = scanreport.ExitUnknown
	}
	scenarios := []scenario{
		{"one line, no reviews", knowledgeOptions{}, cronjobV1beta1, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3"}, scanreport.ExitBlocked},
		{"reviewed path, blocked", knowledgeOptions{lines: allLines, policy: "current"}, cronjobV1beta1, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4"}, scanreport.ExitBlocked},
		{"reviewed path, pass", knowledgeOptions{lines: allLines, policy: "current"}, cronjobV1, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4"}, scanreport.ExitUnknown},
		// The one pass: one step with the kubelet it runs.
		{"one reviewed step, pass", knowledgeOptions{lines: allLines, policy: "current"}, cronjobV1, []string{"--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4", "--kubelet-version-min", "1.29.6"}, scanreport.ExitPass},
		{"one line unreviewed", knowledgeOptions{lines: without(allLines, "1.28"), policy: "current"}, cronjobV1, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4"}, scanreport.ExitUnknown},
		{"require mechanical", knowledgeOptions{lines: allLines, policy: "current"}, cronjobV1, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4", "--require-basis", "mechanical"}, scanreport.ExitUnknown},
		{"require the pack's own basis only", knowledgeOptions{lines: allLines, policy: "current"}, cronjobV1beta1, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4", "--require-basis", ownBasis}, ownBasisExit},
		{"require reviewed and mechanical", knowledgeOptions{lines: allLines, policy: "current"}, cronjobV1beta1, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4", "--require-basis", "reviewed,mechanical"}, scanreport.ExitBlocked},
		{"other component", knowledgeOptions{}, cronjobV1beta1, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--to", "etcd=3.5.0"}, scanreport.ExitBlocked},
	}
	for _, layout := range storeLayouts {
		fixture := newStoreFixture(t, layout)
		fixture.importPack(nil, "5")
		store := openAt(t, fixture.store, testNow)
		info := store.Store()
		for _, s := range scenarios {
			dir, _ := files(t, map[string]string{"applyset.yaml": s.manifest})
			inDir(t, dir, func() {
				embedded := mustScan(t, newKnowledge(t, s.options), args([]string{"applyset.yaml"}, s.extra...)...)
				options := s.options
				options.base = store
				selected := mustScan(t, newKnowledge(t, options), storeArgs([]string{"applyset.yaml"}, s.extra...)...)
				if embedded.Exit != s.exit || selected.Exit != s.exit {
					t.Fatalf("%s %s: exit embedded %d, database %d, want %d", layout, s.name, embedded.Exit, selected.Exit, s.exit)
				}
				if s.name == "reviewed path, pass" {
					if rest := kubeletUndeclared(t, selected.Report, longSteps...); len(rest.Gaps) != 0 || len(rest.Findings) != 0 {
						t.Fatalf("%s %s: gaps %v", layout, s.name, gapReasons(selected.Report))
					}
				}
				if a, b := withoutProvenance(t, embedded.Report), withoutProvenance(t, selected.Report); !bytes.Equal(a, b) {
					t.Fatalf("%s %s: reports differ:\nembedded %s\ndatabase %s", layout, s.name, a, b)
				}
				if a, b := humanBody(embedded.Report), humanBody(selected.Report); a != b {
					t.Fatalf("%s %s: human output differs:\nembedded %s\ndatabase %s", layout, s.name, a, b)
				}
				p, e := selected.Report.Provenance, embedded.Report.Provenance
				if p.EvaluatedAt != testNow || p.KnowledgeOrigin != "external_signed_local" || p.KnowledgeRevision != "5" || p.KnowledgeDigest != store.digest || p.EngineContractDigest != e.EngineContractDigest || p.InputDigest != e.InputDigest || e.KnowledgeStore != nil {
					t.Fatalf("%s %s: provenance %+v (embedded %+v)", layout, s.name, p, e)
				}
				ks := p.KnowledgeStore
				if ks == nil || ks.Path != fixture.store || ks.Layout != layout || ks.TrustReceiptDigest == "" || ks.Purpose != "operator_provided" || ks.ImportedVerifiedAt == "" {
					t.Fatalf("%s %s: knowledge store %+v", layout, s.name, ks)
				}
				switch layout {
				case cncfknowledge.LayoutSingleTarget:
					if ks.TargetPath != knowledge.ConstraintsTargetPath || len(ks.Projects) != 0 {
						t.Fatalf("single-target provenance %+v", ks)
					}
				default:
					if ks.TargetPath != knowledge.ConstraintsProjectsIndexTargetPath || len(ks.Projects) != 1 {
						t.Fatalf("per-project provenance %+v", ks)
					}
					project := ks.Projects[0]
					if project.Project != kubernetesSlug || project.Status != "present" || project.TargetPath != cncfcheck.ProjectTargetPath(kubernetesSlug) || project.Revision != "5" || project.Digest != store.digests[kubernetesSlug] || project.Digest == p.KnowledgeDigest {
						t.Fatalf("project provenance %+v", project)
					}
				}
				if !reflectEqualInfo(ks, &info.Provenance) {
					t.Fatalf("report provenance %+v differs from the database %+v", ks, info.Provenance)
				}
				human := string(scanreport.Human(selected.Report, scanreport.HumanOptions{}))
				if !strings.Contains(human, "knowledge database "+fixture.store+"; layout "+layout+"; target "+ks.TargetPath) {
					t.Fatalf("human provenance:\n%s", human)
				}
				conformReport(t, layout+" "+s.name, selected.Report)
			})
		}
	}
}

func reflectEqualInfo(a, b *scanreport.KnowledgeStore) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// latestKubernetesExpiry is the latest validUntil of the embedded Kubernetes
// rules and of the shipped upgrade-path policies.
func latestKubernetesExpiry(t *testing.T) time.Time {
	t.Helper()
	var latest time.Time
	var policies struct {
		PathPolicies []struct {
			Evidence struct {
				ValidUntil time.Time `json:"validUntil"`
			} `json:"evidence"`
		} `json:"pathPolicies"`
	}
	if err := json.Unmarshal(embeddedPack(t), &policies); err != nil {
		t.Fatal(err)
	}
	for _, policy := range policies.PathPolicies {
		if policy.Evidence.ValidUntil.After(latest) {
			latest = policy.Evidence.ValidUntil
		}
	}
	editPack(t, embeddedPack(t), func(project string, rule map[string]any) bool {
		if project == kubernetesSlug {
			until, err := time.Parse(time.RFC3339, rule["evidence"].(map[string]any)["validUntil"].(string))
			if err != nil {
				t.Fatal(err)
			}
			if until.After(latest) {
				latest = until
			}
		}
		return true
	})
	if latest.IsZero() {
		t.Fatal("the embedded pack holds no Kubernetes rule")
	}
	return latest
}

// renewedPack renews every Kubernetes rule: a review on the day the latest
// embedded lease ends (later than every embedded review) and a lease of 60
// days from the next day, as a renewal published after the embedded leases ran
// out. The dates follow the embedded pack.
func renewedPack(t *testing.T) []byte {
	latest := latestKubernetesExpiry(t).Truncate(24 * time.Hour)
	reviewed, until := latest.Format(time.RFC3339), latest.AddDate(0, 0, 61).Format(time.RFC3339)
	return editPack(t, embeddedPack(t), func(project string, rule map[string]any) bool {
		if project == kubernetesSlug {
			evidence := rule["evidence"].(map[string]any)
			evidence["reviewedAt"], evidence["validUntil"] = reviewed, until
		}
		return true
	})
}

// afterExpiry is an instant after every embedded Kubernetes rule expired (the
// day after the latest validUntil) and inside the renewed leases.
func afterExpiry(t *testing.T) string {
	t.Helper()
	return latestKubernetesExpiry(t).Truncate(24*time.Hour).AddDate(0, 0, 1).Format(time.RFC3339)
}

// TestScanStoreRenewedRule: after the embedded rules expired, a database
// holding renewed rules evaluates them as current, and the scan finds the
// blocker the stale embedded rule can no longer decide. A database holding
// the stale pack behaves exactly like the embedded knowledge.
func TestScanStoreRenewedRule(t *testing.T) {
	afterExpiry := afterExpiry(t)
	scanArgs := []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3"}
	for _, layout := range storeLayouts {
		dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
		inDir(t, dir, func() {
			// After the leases ended the shipped path policy is no longer
			// current either: the scan names that gap and plans no hop. The
			// renewed pack below carries no policy (editPack), so its one
			// whole-upgrade hop is the one the rule decides.
			embedded := mustScan(t, nil, append(storeArgs([]string{"applyset.yaml"}, scanArgs...), "--now", afterExpiry)...)
			if embedded.Exit != scanreport.ExitUnknown || len(embedded.Report.Findings) != 0 || !contains(gapReasons(embedded.Report), "PATH_POLICY_NOT_CURRENT") {
				t.Fatalf("embedded after expiry: exit %d gaps %v", embedded.Exit, gapReasons(embedded.Report))
			}

			renewed := newStoreFixture(t, layout)
			renewed.importPack(renewedPack(t), "6")
			result := mustScan(t, openAt(t, renewed.store, afterExpiry), storeArgs([]string{"applyset.yaml"}, scanArgs...)...)
			if result.Exit != scanreport.ExitBlocked || len(result.Report.Findings) != 1 || result.Report.Findings[0].RuleID != supersedeids.ID("kubernetes.cronjob-v1beta1-removed.1-24-0-to-1-25-0") || contains(gapReasons(result.Report), "EVIDENCE_EXPIRED 1.24.17->1.25.3") {
				t.Fatalf("%s renewed: exit %d findings %+v gaps %v", layout, result.Exit, result.Report.Findings, gapReasons(result.Report))
			}
			if result.Report.Provenance.EvaluatedAt != afterExpiry || result.Report.Provenance.KnowledgeRevision != "6" {
				t.Fatalf("provenance %+v", result.Report.Provenance)
			}
			// Before the renewal's review the renewed rules are not current
			// either: the database's own dates decide.
			early := mustScan(t, openAt(t, renewed.store, testNow), storeArgs([]string{"applyset.yaml"}, scanArgs...)...)
			if early.Exit != scanreport.ExitUnknown || len(early.Report.Findings) != 0 {
				t.Fatalf("%s renewed before review: exit %d gaps %v", layout, early.Exit, gapReasons(early.Report))
			}

			stale := newStoreFixture(t, layout)
			stale.importPack(nil, "5")
			same := mustScan(t, openAt(t, stale.store, afterExpiry), storeArgs([]string{"applyset.yaml"}, scanArgs...)...)
			if same.Exit != embedded.Exit || !bytes.Equal(withoutProvenance(t, same.Report), withoutProvenance(t, embedded.Report)) {
				t.Fatalf("%s stale database differs from embedded:\n%s\n%s", layout, withoutProvenance(t, same.Report), withoutProvenance(t, embedded.Report))
			}
		})
	}
}

// TestScanStoreWithdrawnRule: a rule the database withdraws is not used,
// exactly as a withdrawn embedded rule: the hop is not decided, no finding.
func TestScanStoreWithdrawnRule(t *testing.T) {
	withdrawn := editPack(t, embeddedPack(t), func(project string, rule map[string]any) bool {
		if rule["id"] == supersedeids.ID("kubernetes.cronjob-v1beta1-removed.1-24-0-to-1-25-0") {
			rule["evidence"].(map[string]any)["state"] = "withdrawn"
		}
		return true
	})
	for _, layout := range storeLayouts {
		fixture := newStoreFixture(t, layout)
		fixture.importPack(withdrawn, "7")
		dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
		inDir(t, dir, func() {
			result := mustScan(t, openAt(t, fixture.store, testNow), storeArgs([]string{"applyset.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3")...)
			if result.Exit != scanreport.ExitUnknown || len(result.Report.Findings) != 0 || !contains(gapReasons(result.Report), "EVIDENCE_EXPIRED 1.24.17->1.25.3") {
				t.Fatalf("%s withdrawn: exit %d gaps %v", layout, result.Exit, gapReasons(result.Report))
			}
		})
	}
}

// TestScanStoreProjectAbsent: a project the selected index has no target
// for is not checked at all: one named gap, the component not covered, no
// path, and nothing from the embedded knowledge.
func TestScanStoreProjectAbsent(t *testing.T) {
	pack := editPack(t, embeddedPackWithoutServedLists(t), func(project string, _ map[string]any) bool { return project != kubernetesSlug })
	// Without the Kubernetes rules no rule has a reviewed range, so the
	// pack takes the exact-only schema.
	// A pack that still carries line attestations (other components attest
	// lines too) stays at the attested schema level, v1alpha4.
	if !bytes.Contains(pack, []byte(`"lineAttestations"`)) {
		pack = bytes.Replace(pack, []byte("cncf-source-rule-pack/v1alpha4"), []byte("cncf-source-rule-pack/v1alpha1"), 1)
	}
	fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject)
	fixture.importPack(pack, "8")
	dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
	inDir(t, dir, func() {
		for _, extra := range [][]string{nil, {"--require-basis", "reviewed"}} {
			result := mustScan(t, openAt(t, fixture.store, testNow), storeArgs([]string{"applyset.yaml"}, append([]string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3"}, extra...)...)...)
			report := result.Report
			if result.Exit != scanreport.ExitUnknown || report.Verdict != scanreport.VerdictUnknown || len(report.Findings) != 0 || len(report.Paths) != 0 || len(report.Passes) != 0 {
				t.Fatalf("exit %d verdict %s report %+v", result.Exit, report.Verdict, report)
			}
			if got := gapReasons(report); len(got) != 1 || got[0] != scanreport.ReasonProjectNotInKnowledge {
				t.Fatalf("gaps %v", got)
			}
			if len(report.Inventory) != 1 || report.Inventory[0].Covered || report.Summary.ComponentsCovered != 0 {
				t.Fatalf("inventory %+v", report.Inventory)
			}
			projects := report.Provenance.KnowledgeStore.Projects
			if len(projects) != 1 || projects[0] != (scanreport.KnowledgeStoreProject{Project: kubernetesSlug, Status: "absent_from_index"}) {
				t.Fatalf("projects %+v", projects)
			}
			human := string(scanreport.Human(report, scanreport.HumanOptions{}))
			if !strings.Contains(human, "the selected knowledge database has no knowledge for kubernetes") || !strings.Contains(human, "knowledge for kubernetes: absent from the selected index") {
				t.Fatalf("human:\n%s", human)
			}
			conformReport(t, "absent project", report)
		}
	})
}

// TestScanStoreRedact: --redact replaces the database path with its digest
// in JSON and human output.
func TestScanStoreRedact(t *testing.T) {
	fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject)
	private := filepath.Join(fixture.dir, "zz-private-store")
	fixture.store = private
	fixture.importPack(nil, "5")
	dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
	inDir(t, dir, func() {
		result := mustScan(t, openAt(t, private, testNow), storeArgs([]string{"applyset.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--redact")...)
		for _, output := range [][]byte{jsonOf(t, result.Report), scanreport.Human(result.Report, scanreport.HumanOptions{Verbose: true, ShowPasses: true})} {
			if bytes.Contains(output, []byte("zz-private-store")) || bytes.Contains(output, []byte(fixture.dir)) {
				t.Fatalf("redacted output names the database:\n%s", output)
			}
		}
		for _, format := range []string{"sarif", "markdown"} {
			out, err := scanreport.Render(result.Report, format, scanreport.RenderOptions{ShowPasses: true, Verbose: true})
			if err != nil || bytes.Contains(out, []byte("zz-private-store")) || !bytes.Contains(out, []byte(scanreport.RedactValue(private))) || !bytes.Contains(out, []byte("knowledge/cncf/projects/kubernetes.v1.json")) {
				t.Fatalf("%s: database provenance not shown redacted (%v):\n%s", format, err, out)
			}
		}
		if got := result.Report.Provenance.KnowledgeStore.Path; got != scanreport.RedactValue(private) {
			t.Fatalf("path %q", got)
		}
		conformReport(t, "redacted database", result.Report)
		plain := mustScan(t, openAt(t, private, testNow), storeArgs([]string{"applyset.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3")...)
		if plain.Report.Provenance.KnowledgeStore.Path != private {
			t.Fatalf("unredacted path %q", plain.Report.Provenance.KnowledgeStore.Path)
		}
	})
}

// TestScanStoreCommandRoute: through ParseArgs and Run alone, --knowledge-db
// opens the database at the verifier's clock and gives the embedded answer
// at that instant. With --now (via a test knowledge) it is refused.
func TestScanStoreCommandRoute(t *testing.T) {
	for _, layout := range storeLayouts {
		fixture := newStoreFixture(t, layout)
		fixture.importPack(nil, "5")
		dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
		inDir(t, dir, func() {
			scanArgs := storeArgs([]string{"applyset.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--to", "etcd=3.5.0")
			before := time.Now().UTC().Truncate(time.Second)
			selected := mustScan(t, nil, append(scanArgs, "--knowledge-db", fixture.store)...)
			at, err := time.Parse(time.RFC3339, selected.Report.Provenance.EvaluatedAt)
			if err != nil || at.Before(before) || at.After(time.Now().UTC()) || selected.Report.Provenance.KnowledgeStore == nil {
				t.Fatalf("evaluated at %s (started %s): %v", selected.Report.Provenance.EvaluatedAt, before, err)
			}
			embedded := mustScan(t, nil, append(scanArgs, "--now", selected.Report.Provenance.EvaluatedAt)...)
			if embedded.Exit != selected.Exit || !bytes.Equal(withoutProvenance(t, embedded.Report), withoutProvenance(t, selected.Report)) {
				t.Fatalf("%s: database and embedded differ at the same instant", layout)
			}
			if layout == cncfknowledge.LayoutPerProject {
				projects := selected.Report.Provenance.KnowledgeStore.Projects
				if len(projects) != 2 || projects[0].Project != "etcd" || projects[1].Project != kubernetesSlug {
					t.Fatalf("projects %+v", projects)
				}
			}
			// A test knowledge cannot be moved off its database clock either.
			request, err := ParseArgs(append(scanArgs, "--now", testNow))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Run(request, Options{Knowledge: openAt(t, fixture.store, testNow), Build: &testBuild}); !isUsage(err) {
				t.Fatalf("--now with a database: %v", err)
			}
		})
	}
}

// TestScanStoreVerificationFailures: every verification failure stops the
// scan with an integrity error. Nothing is evaluated and the embedded
// knowledge is never used instead.
func TestScanStoreVerificationFailures(t *testing.T) {
	admissionFile := func(t *testing.T, store, name string) string {
		t.Helper()
		matches, err := filepath.Glob(filepath.Join(store, "admissions", "*", "*", name))
		if err != nil || len(matches) != 1 {
			t.Fatalf("%s: %v %v", name, matches, err)
		}
		return matches[0]
	}
	rewrite := func(t *testing.T, path string, edit func([]byte) []byte) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, edit(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	flip := func(raw []byte) []byte {
		out := append([]byte(nil), raw...)
		out[len(out)/2] ^= 0x01
		return out
	}
	type failure struct {
		name   string
		layout string
		break_ func(t *testing.T, f *storeFixture)
		reason string
	}
	failures := []failure{
		{"tampered project target", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			rewrite(t, admissionFile(t, f.store, filepath.Join("projects", "kubernetes.json")), flip)
		}, scanreport.KnowledgeDBIntegrity},
		{"missing project target", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			if err := os.Remove(admissionFile(t, f.store, filepath.Join("projects", "kubernetes.json"))); err != nil {
				t.Fatal(err)
			}
		}, scanreport.KnowledgeDBIntegrity},
		{"tampered index", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			rewrite(t, admissionFile(t, f.store, "target.json"), flip)
		}, scanreport.KnowledgeDBIntegrity},
		{"tampered single target", cncfknowledge.LayoutSingleTarget, func(t *testing.T, f *storeFixture) {
			rewrite(t, admissionFile(t, f.store, "target.json"), flip)
		}, scanreport.KnowledgeDBIntegrity},
		{"tampered trust receipt", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			rewrite(t, admissionFile(t, f.store, "trust-receipt.json"), flip)
		}, scanreport.KnowledgeDBIntegrity},
		{"selection rolled back", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			path := filepath.Join(f.store, "selection.json")
			old, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			f.importPack(nil, "6")
			rewrite(t, path, func([]byte) []byte { return old })
		}, scanreport.KnowledgeDBTrustAdvanced},
		{"single-target selection rolled back", cncfknowledge.LayoutSingleTarget, func(t *testing.T, f *storeFixture) {
			path := filepath.Join(f.store, "selection.json")
			old, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			f.importPack(nil, "6")
			rewrite(t, path, func([]byte) []byte { return old })
		}, scanreport.KnowledgeDBTrustAdvanced},
		{"clock rolled back", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			future := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
			rewrite(t, filepath.Join(f.store, "clock-floor.json"), func([]byte) []byte {
				return []byte(`{"apiVersion":"prufyx.io/knowledge-clock-floor/v1","checkedAt":"` + future + "\"}\n")
			})
		}, scanreport.KnowledgeDBRollback},
		{"per-project store marked single-target", cncfknowledge.LayoutPerProject, func(t *testing.T, f *storeFixture) {
			other := newStoreFixture(t, cncfknowledge.LayoutSingleTarget)
			other.importPack(nil, "5")
			marker, err := os.ReadFile(filepath.Join(other.store, "profile.json"))
			if err != nil {
				t.Fatal(err)
			}
			rewrite(t, filepath.Join(f.store, "profile.json"), func([]byte) []byte { return marker })
		}, scanreport.KnowledgeDBIntegrity},
		{"single-target store marked per-project", cncfknowledge.LayoutSingleTarget, func(t *testing.T, f *storeFixture) {
			other := newStoreFixture(t, cncfknowledge.LayoutPerProject)
			other.importPack(nil, "5")
			marker, err := os.ReadFile(filepath.Join(other.store, "profile.json"))
			if err != nil {
				t.Fatal(err)
			}
			rewrite(t, filepath.Join(f.store, "profile.json"), func([]byte) []byte { return marker })
		}, scanreport.KnowledgeDBIntegrity},
	}
	dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
	scanArgs := storeArgs([]string{"applyset.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3")
	check := func(t *testing.T, name, store, reason string) {
		t.Helper()
		inDir(t, dir, func() {
			result, err := scan(t, nil, append(scanArgs, "--knowledge-db", store)...)
			var storeErr *StoreError
			if err == nil || !errors.As(err, &storeErr) || !errors.Is(err, ErrIntegrity) || result.Exit != 0 || result.Report.Schema != "" {
				t.Fatalf("%s: err %v exit %d", name, err, result.Exit)
			}
			if reason != "" && storeErr.Reason != reason {
				t.Fatalf("%s: reason %q, want %q", name, storeErr.Reason, reason)
			}
			if strings.Contains(err.Error(), store) || !strings.Contains(err.Error(), "embedded knowledge was not used") {
				t.Fatalf("%s: message %q", name, err.Error())
			}
		})
	}
	for _, f := range failures {
		fixture := newStoreFixture(t, f.layout)
		fixture.importPack(nil, "5")
		f.break_(t, fixture)
		check(t, f.name, fixture.store, f.reason)
	}
	// A database with nothing imported has no verified selection.
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	check(t, "empty directory", empty, scanreport.KnowledgeDBNotAStore)
	// Refused before any lock: nothing is written into a directory that is
	// not a database.
	if entries, err := os.ReadDir(empty); err != nil || len(entries) != 0 {
		t.Fatalf("scan wrote into a directory that is not a database: %v %v", entries, err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(t, "unrelated directory", other, scanreport.KnowledgeDBNotAStore)
	if _, err := os.Lstat(filepath.Join(other, ".lock")); !os.IsNotExist(err) {
		t.Fatalf("scan created a lock in an unrelated directory: %v", err)
	}
	// A marked database with nothing selected yet.
	marked := newStoreFixture(t, cncfknowledge.LayoutPerProject)
	marked.importPack(nil, "5")
	profile, err := os.ReadFile(filepath.Join(marked.store, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	unselected := filepath.Join(t.TempDir(), "unselected")
	if err := os.Mkdir(unselected, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unselected, "profile.json"), profile, 0o600); err != nil {
		t.Fatal(err)
	}
	check(t, "marked database without a selection", unselected, scanreport.KnowledgeDBNoSelection)
	// Not private, or a symbolic link to a database.
	public := newStoreFixture(t, cncfknowledge.LayoutPerProject)
	public.importPack(nil, "5")
	if err := os.Chmod(public.store, 0o755); err != nil {
		t.Fatal(err)
	}
	check(t, "database readable by others", public.store, scanreport.KnowledgeDBNotPrivate)
	if err := os.Chmod(public.store, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(public.store, link); err != nil {
		t.Fatal(err)
	}
	check(t, "symbolic link to a database", link, scanreport.KnowledgeDBNotPrivate)
	// A path that does not exist is refused and not created.
	missing := filepath.Join(t.TempDir(), "missing")
	check(t, "missing database", missing, scanreport.KnowledgeDBMissing)
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("scan created the database directory: %v", err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check(t, "database path is a file", file, scanreport.KnowledgeDBMissing)
}

func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// TestScanStoreEvaluationIdentity: every evaluation must come from the
// database envelope opened for the project. An evaluation from another
// envelope, or from the embedded knowledge, is an integrity failure.
func TestScanStoreEvaluationIdentity(t *testing.T) {
	fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject)
	fixture.importPack(nil, "5")
	store := openAt(t, fixture.store, testNow)
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
	scanArgs := storeArgs([]string{"applyset.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3")
	inDir(t, dir, func() {
		if result := mustScan(t, store, scanArgs...); result.Exit != scanreport.ExitBlocked {
			t.Fatalf("baseline exit %d", result.Exit)
		}
		otherDigest := *store
		otherDigest.digests = map[string]string{kubernetesSlug: store.digest}
		embeddedSnapshot := *store
		embeddedSnapshot.snapshot = embedded.ScanKnowledge
		embeddedSnapshot.digests = map[string]string{kubernetesSlug: embedded.PackDigest()}
		notOpened := *store
		notOpened.digests = map[string]string{}
		for name, k := range map[string]*Store{"other digest": &otherDigest, "embedded snapshot": &embeddedSnapshot, "project not opened": &notOpened} {
			if _, err := scan(t, k, scanArgs...); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})
}

// TestScanStoreRefusesOtherKnowledge: a caller that asks for a database and
// also supplies knowledge that does not come from one gets an integrity
// error, never an answer from the supplied knowledge.
func TestScanStoreRefusesOtherKnowledge(t *testing.T) {
	fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject)
	fixture.importPack(nil, "5")
	dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
	inDir(t, dir, func() {
		request, err := ParseArgs(storeArgs([]string{"applyset.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--knowledge-db", fixture.store))
		if err != nil {
			t.Fatal(err)
		}
		for name, k := range map[string]Knowledge{"embedded": nil, "test knowledge": newKnowledge(t, knowledgeOptions{})} {
			if name == "embedded" {
				embedded, err := LoadEmbedded()
				if err != nil {
					t.Fatal(err)
				}
				k = embedded
			}
			result, err := Run(request, Options{Knowledge: k, Build: &testBuild})
			if !errors.Is(err, ErrIntegrity) || result.Report.Schema != "" {
				t.Fatalf("%s: err %v exit %d", name, err, result.Exit)
			}
		}
		// Knowledge from a database is accepted with the flag.
		result, err := Run(request, Options{Knowledge: openAt(t, fixture.store, testNow), Build: &testBuild})
		if err != nil || result.Report.Provenance.KnowledgeStore == nil {
			t.Fatalf("store-backed knowledge refused: %v", err)
		}
	})
}

// TestScanStoreCustomResourceProjectAbsent: a custom-resource project the
// selected index has no target for is not checked at all, exactly as for
// Kubernetes: one named gap, the component not covered, no path, and
// nothing from the embedded knowledge.
func TestScanStoreCustomResourceProjectAbsent(t *testing.T) {
	pack := withoutComponentRecords(t, editPack(t, embeddedPackWithoutServedLists(t), func(project string, _ map[string]any) bool { return project != "strimzi" }), "pkg:github/strimzi/strimzi-kafka-operator")
	fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject)
	fixture.importPack(pack, "8")
	opened, err := OpenStore(fixture.store, []string{"strimzi"})
	if err != nil {
		t.Fatal(err)
	}
	if info := opened.Store(); info == nil || !info.Absent["strimzi"] {
		t.Fatal("strimzi not absent from the index")
	}
	dir, _ := files(t, map[string]string{"kafka.yaml": settingsDoc + "---\n" + kafkaV1beta2Doc})
	inDir(t, dir, func() {
		for _, extra := range [][]string{nil, {"--resource-scope-complete"}} {
			result := mustScan(t, opened, append([]string{"kafka.yaml", "--from", "strimzi=0.51.0", "--to", "strimzi=1.0.0"}, extra...)...)
			report := result.Report
			if result.Exit != scanreport.ExitUnknown || report.Verdict != scanreport.VerdictUnknown || len(report.Findings) != 0 || len(report.Paths) != 0 || len(report.Passes) != 0 {
				t.Fatalf("exit %d verdict %s report %+v", result.Exit, report.Verdict, report)
			}
			if got := gapReasons(report); len(got) != 1 || got[0] != scanreport.ReasonProjectNotInKnowledge {
				t.Fatalf("gaps %v", got)
			}
			if !hasComponentGap(report, "strimzi", scanreport.ReasonProjectNotInKnowledge, "") {
				t.Fatalf("gap not on strimzi: %+v", report.Gaps)
			}
			if len(report.Inventory) != 1 || report.Inventory[0].Name != "strimzi" || report.Inventory[0].Covered || report.Summary.ComponentsCovered != 0 {
				t.Fatalf("inventory %+v", report.Inventory)
			}
			conformReport(t, "absent custom-resource project", report)
		}
	})
}

// Preserve legacy scan coverage with the projects declared by each fixture,
// not an ever-growing aggregate of every published project.
func boundedLegacyScanFixture(t *testing.T, pack []byte, revision string, projects []string) []byte {
	t.Helper()
	var targets []cncfcheck.ExternalTarget
	var err error
	if pack == nil {
		_, targets, err = cncfcheck.BuildEmbeddedExternalTargets(revision, nil)
	} else {
		_, targets, err = cncfcheck.BuildExternalTargetsFromPack(pack, revision)
	}
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]json.RawMessage
	merged := map[string][]json.RawMessage{}
	var schema string
	var schemaLevel int
	for _, target := range targets {
		project, _ := cncfcheck.ProjectFromTargetPath(target.Path)
		selected := false
		for _, held := range projects {
			if project == held {
				selected = true
			}
		}
		if !selected {
			continue
		}
		var document map[string]json.RawMessage
		if err := json.Unmarshal(target.Bytes, &document); err != nil {
			t.Fatal(err)
		}
		envelope = document
		var p map[string]json.RawMessage
		if err := json.Unmarshal(document["pack"], &p); err != nil {
			t.Fatal(err)
		}
		var candidate string
		_ = json.Unmarshal(p["schema"], &candidate)
		level, err := strconv.Atoi(strings.TrimPrefix(candidate, "prufyx.io/cncf-source-rule-pack/v1alpha"))
		if err != nil {
			t.Fatal(err)
		}
		if level > schemaLevel {
			schema, schemaLevel = candidate, level
		}
		for _, field := range []string{"entries", "lineAttestations", "pathPolicies", "servedAPIs"} {
			if len(p[field]) == 0 {
				continue
			}
			var values []json.RawMessage
			if err := json.Unmarshal(p[field], &values); err != nil {
				t.Fatal(err)
			}
			merged[field] = append(merged[field], values...)
		}
	}
	if envelope == nil {
		t.Fatal("no bounded scan fixture project")
	}
	var p map[string]json.RawMessage
	_ = json.Unmarshal(envelope["pack"], &p)
	for _, field := range []string{"entries", "lineAttestations", "pathPolicies", "servedAPIs"} {
		delete(p, field)
		if len(merged[field]) > 0 {
			p[field], _ = json.Marshal(merged[field])
		} else if field == "entries" {
			// A project with records but no rules has an empty list, never null
			// (the strict reader refuses null).
			p[field] = json.RawMessage("[]")
		}
	}
	p["schema"], _ = json.Marshal(schema)
	envelope["pack"], _ = json.Marshal(p)
	outer := "prufyx.io/operator-cncf-knowledge/v1alpha1"
	if len(merged["lineAttestations"])+len(merged["pathPolicies"])+len(merged["servedAPIs"]) > 0 {
		outer = "prufyx.io/operator-cncf-knowledge/v1alpha2"
	}
	envelope["schema"], _ = json.Marshal(outer)
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 256<<10 {
		t.Fatalf("legacy scan fixture grew beyond 256 KiB: %d", len(raw))
	}
	if _, err := cncfcheck.ParseExternalBundle(raw); err != nil {
		t.Fatal(err)
	}
	return raw
}
