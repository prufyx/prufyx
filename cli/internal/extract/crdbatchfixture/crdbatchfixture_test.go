// SPDX-License-Identifier: AGPL-3.0-only

package crdbatchfixture

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/extract/crdbatchids"
	"github.com/prufyx/prufyx/cli/internal/extract/extractpack"
)

func data(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "cncfcheck", "data", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func entryIDs(t *testing.T, pack []byte) map[string]string {
	t.Helper()
	var p struct {
		Entries []json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(pack, &p); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, raw := range p.Entries {
		var e struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, raw); err != nil {
			t.Fatal(err)
		}
		out[e.Rule.ID] = compact.String()
	}
	return out
}

// relnotesCrossing counts the release-note removal rules of pack (crossing-only
// set rules) that are neither of the batch nor mechanical rules of other
// projects: Without drops them as another generation's.
func relnotesCrossing(t *testing.T, pack []byte) int {
	t.Helper()
	var p struct {
		Entries []struct {
			Rule struct {
				ID       string          `json:"id"`
				Operator string          `json:"operator"`
				Crossing json.RawMessage `json:"crossing"`
			} `json:"rule"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(pack, &p); err != nil {
		t.Fatal(err)
	}
	other := map[string]bool{}
	for _, id := range crdbatchids.IDs() {
		other[id] = true
	}
	for _, id := range crdbatchids.ForeignIDs(pack) {
		other[id] = true
	}
	n := 0
	for _, e := range p.Entries {
		if !other[e.Rule.ID] && e.Rule.Operator == "forbid_set_member" && len(e.Rule.Crossing) > 0 {
			n++
		}
	}
	return n
}

// Without leaves a pack without the batch unchanged; from the shipped pack
// with the batch it removes exactly the batch and the mechanical
// custom-resource rules of other projects, keeps every other rule as it
// is, and yields a pack the CNCF loader admits.
func TestWithout(t *testing.T) {
	shipped := data(t, "rules.json")
	without, err := Without(shipped)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := crdbatchids.Holds(without); err != nil || held {
		t.Fatalf("the rebuilt pack holds the batch: %v %v", held, err)
	}
	if !crdbatchids.Shipped() {
		if !bytes.Equal(without, shipped) {
			t.Fatal("a pack without the batch changed")
		}
		return
	}
	before, after := entryIDs(t, shipped), entryIDs(t, without)
	relnotes := relnotesCrossing(t, shipped)
	if want := len(crdbatchids.IDs()) + len(crdbatchids.Foreign()) + relnotes; len(before)-len(after) != want {
		t.Fatalf("%d rules removed, the batch has %d, %d are mechanical rules of other projects and %d are release-note removal rules", len(before)-len(after), len(crdbatchids.IDs()), len(crdbatchids.Foreign()), relnotes)
	}
	for id, entry := range after {
		if before[id] != entry {
			t.Fatalf("rule %s changed", id)
		}
	}
	if bytes.Contains(without, []byte(`"factFamily":"`+crdbatchids.FactFamily+`"`)) || bytes.Contains(without, []byte(`"factFamily": "`+crdbatchids.FactFamily+`"`)) {
		t.Fatal("batch line attestations left")
	}
	if _, err := cncfcheck.CheckPackFiles(data(t, "landscape-projects.json"), data(t, "priority-portfolio.json"), without); err != nil {
		t.Fatalf("the rebuilt pack is refused: %v", err)
	}
}

// withCommunityRule is the shipped pack without its community data plus one
// synthetic community rule (never published), under schema.
func withCommunityRule(t *testing.T, schema string) (free, with []byte) {
	t.Helper()
	free, err := WithoutCommunity(data(t, "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	const component = "pkg:github/kubernetes-sigs/cluster-api"
	const fact = "component.cluster_api.custom_resource_versions_set"
	revision := strings.Repeat("a", 40)
	entry := `{"project":"cluster-api","description":"Synthetic community rule.",` +
		`"requiredFacts":[{"side":"proposed","id":"` + fact + `","component":"` + component + `","type":"set","description":"Custom-resource versions."}],` +
		`"rule":{"id":"cluster-api.crd-version-removal.synthetic.1-1-0-to-1-2-0","operator":"forbid_set_member","subject":{"component":"` + component + `","from":"1.1.0","to":"1.2.0"},` +
		`"setCondition":{"side":"proposed","component":"` + component + `","factId":"` + fact + `","members":["cluster.x-k8s.io/v1beta1/Cluster"]},` +
		`"evidence":{"state":"active","reviewedAt":"2026-09-20T00:00:00Z","validUntil":"2026-12-19T00:00:00Z","sources":[{"id":"crd-1-2-0","url":"https://github.com/kubernetes-sigs/cluster-api/blob/` + revision + `/a.yaml","revision":"` + revision + `","contentDigest":"sha256:` + strings.Repeat("0", 64) + `","startLine":1,"endLine":2}]},` +
		`"reasonCode":"CRD_VERSION_NOT_SERVED","nextAction":"change apiVersion"}}`
	p, err := extractpack.ParsePack(free)
	if err != nil {
		t.Fatal(err)
	}
	p.Entries = append(p.Entries, json.RawMessage(entry))
	p.Members["schema"] = json.RawMessage(`"` + schema + `"`)
	if with, err = p.Render(); err != nil {
		t.Fatal(err)
	}
	return free, with
}

func admit(t *testing.T, pack []byte) error {
	t.Helper()
	_, err := cncfcheck.CheckPackFiles(data(t, "landscape-projects.json"), data(t, "priority-portfolio.json"), pack)
	return err
}

// A community rule is admitted at the community level only, and each
// reduction that removes it yields a pack the loader admits.
func TestReductionsOfAPackWithACommunityRule(t *testing.T) {
	free, with := withCommunityRule(t, schemaCommunity)
	if err := admit(t, free); err != nil {
		t.Fatalf("the pack without community data is refused: %v", err)
	}
	if err := admit(t, with); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, schema := range []string{schemaRanged, schemaAttested, schemaServed, schemaCrossing} {
		if _, lower := withCommunityRule(t, schema); admit(t, lower) == nil {
			t.Fatalf("a community rule under %s admitted", schema)
		}
	}
	for name, reduce := range map[string]func([]byte) ([]byte, error){"community": WithoutCommunity, "foreign": WithoutForeign} {
		out, err := reduce(with)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Contains(out, []byte("cluster-api")) || bytes.Contains(out, []byte(schemaCommunity)) {
			t.Fatalf("%s: the community rule or its level is left", name)
		}
		if err := admit(t, out); err != nil {
			t.Fatalf("%s: the reduced pack is refused: %v", name, err)
		}
	}
	// A community level that no rule asks for is not repaired silently.
	p, err := extractpack.ParsePack(free)
	if err != nil {
		t.Fatal(err)
	}
	p.Members["schema"] = json.RawMessage(`"` + schemaCommunity + `"`)
	wrong, err := p.Render()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := WithoutCommunity(wrong); err != nil || !bytes.Equal(out, wrong) || admit(t, out) == nil {
		t.Fatalf("a community level without a community rule: %v", err)
	}
	// Nor by WithoutForeign, which removes other rules of the same pack.
	out, err := WithoutForeign(wrong)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte(schemaCommunity)) || admit(t, out) == nil {
		t.Fatal("WithoutForeign repaired a community level that no community rule was removed from")
	}
}

// Every record section loses the records of community components and keeps the
// others, and records alone never lower the schema.
func TestWithoutCommunityStripsEveryRecordSection(t *testing.T) {
	const community = `{"component":"pkg:github/kubernetes-sigs/cluster-api"}`
	const other = `{"component":"pkg:github/kubernetes/kubernetes"}`
	free, err := WithoutCommunity(data(t, "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"lineAttestations", membersPolicies, membersServed} {
		p, err := extractpack.ParsePack(free)
		if err != nil {
			t.Fatal(err)
		}
		p.Members["schema"] = json.RawMessage(`"` + schemaCommunity + `"`)
		p.Members[member] = json.RawMessage(`[` + community + `,` + other + `]`)
		with, err := p.Render()
		if err != nil {
			t.Fatal(err)
		}
		out, err := WithoutCommunity(with)
		if err != nil {
			t.Fatalf("%s: %v", member, err)
		}
		if bytes.Contains(out, []byte("cluster-api")) || !bytes.Contains(out, []byte("pkg:github/kubernetes/kubernetes")) || !bytes.Contains(out, []byte(schemaCommunity)) {
			t.Fatalf("%s: community record left, other record lost or schema changed", member)
		}
	}
}

// WithoutForeign leaves a pack without mechanical rules of other projects
// unchanged; from the shipped pack it removes exactly those rules, keeps the
// batch and every other rule as it is, and yields a pack the CNCF loader
// admits.
func TestWithoutForeign(t *testing.T) {
	shipped := data(t, "rules.json")
	without, err := WithoutForeign(shipped)
	if err != nil {
		t.Fatal(err)
	}
	if got := crdbatchids.ForeignIDs(without); len(got) != 0 {
		t.Fatalf("foreign rules left: %v", got)
	}
	if held, err := crdbatchids.Holds(without); err != nil || held != crdbatchids.Shipped() {
		t.Fatalf("the batch changed: %v %v", held, err)
	}
	if len(crdbatchids.Foreign()) == 0 {
		if !bytes.Equal(without, shipped) {
			t.Fatal("a pack without foreign rules changed")
		}
		return
	}
	before, after := entryIDs(t, shipped), entryIDs(t, without)
	if len(before)-len(after) != len(crdbatchids.Foreign()) {
		t.Fatalf("%d rules removed, %d are foreign", len(before)-len(after), len(crdbatchids.Foreign()))
	}
	for id, entry := range after {
		if before[id] != entry {
			t.Fatalf("rule %s changed", id)
		}
	}
	if _, err := cncfcheck.CheckPackFiles(data(t, "landscape-projects.json"), data(t, "priority-portfolio.json"), without); err != nil {
		t.Fatalf("the rebuilt pack is refused: %v", err)
	}
}
