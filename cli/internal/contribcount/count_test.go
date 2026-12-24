// SPDX-License-Identifier: AGPL-3.0-only

// Package contribcount_test is a measurement, not a gate: it asks how many
// entries of cli/contrib/rules the repository's own loaders and knowledge gate
// would take if they were added to a pack. It changes no committed file.
package contribcount_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/maintainer/gitread"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
	"github.com/prufyx/prufyx/cli/internal/projectcheck"
)

const (
	root      = "../../.."
	cncfData  = root + "/cli/internal/cncfcheck/data/"
	commData  = root + "/cli/internal/projectcheck/data/"
	cncfRules = "cli/internal/cncfcheck/data/rules.json"
)

type candidate struct {
	file    string
	raw     json.RawMessage
	project string
	id      string
	facts   []constraintengine.FactDefinition
	body    struct {
		ID         string `json:"id"`
		ReasonCode string `json:"reasonCode"`
		Operator   string `json:"operator"`
		Subject    struct {
			Component, From, To string
		} `json:"subject"`
		Evidence struct {
			Basis      string                            `json:"basis"`
			ReviewedAt string                            `json:"reviewedAt"`
			ValidUntil string                            `json:"validUntil"`
			Sources    []constraintengine.SourceEvidence `json:"sources"`
		} `json:"evidence"`
	}
	descLen, factDescLen int
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func load(t *testing.T) []*candidate {
	files, err := filepath.Glob(root + "/cli/contrib/rules/*.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no contrib files", err)
	}
	var out []*candidate
	for _, f := range files {
		var entries []json.RawMessage
		if err := json.Unmarshal(read(t, f), &entries); err != nil {
			t.Fatal(f, err)
		}
		for _, raw := range entries {
			var e struct {
				Project       string `json:"project"`
				Description   string `json:"description"`
				RequiredFacts []struct {
					ID          string                  `json:"id"`
					Component   string                  `json:"component"`
					Type        constraintengine.FactType `json:"type"`
					EnumTokens  []string                `json:"enumTokens"`
					Description string                  `json:"description"`
				} `json:"requiredFacts"`
				Rule json.RawMessage `json:"rule"`
			}
			if err := json.Unmarshal(raw, &e); err != nil {
				t.Fatal(f, err)
			}
			c := &candidate{file: filepath.Base(f), raw: raw, project: e.Project, descLen: len(e.Description)}
			if err := json.Unmarshal(e.Rule, &c.body); err != nil {
				t.Fatal(f, err)
			}
			c.id = c.body.ID
			seen := map[string]bool{}
			for _, x := range e.RequiredFacts {
				c.factDescLen = max(c.factDescLen, len(x.Description))
				if !seen[x.ID] {
					seen[x.ID] = true
					c.facts = append(c.facts, constraintengine.FactDefinition{ID: x.ID, Component: x.Component, Type: x.Type, EnumTokens: x.EnumTokens})
				}
			}
			out = append(out, c)
		}
	}
	return out
}

// packWith returns the pack with the entries added in (project, rule id) order.
// defs, when given, sets registryDigest to the digest of that registry.
func packWith(t *testing.T, packRaw []byte, add []*candidate, defs []constraintengine.FactDefinition, schema bool, dropAttestations bool) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(packRaw, &m); err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(m["entries"], &entries); err != nil {
		t.Fatal(err)
	}
	key := func(raw json.RawMessage) string {
		var e struct {
			Project string
			Rule    struct{ ID string }
		}
		_ = json.Unmarshal(raw, &e)
		return e.Project + "\x00" + e.Rule.ID
	}
	for _, c := range add {
		k := key(c.raw)
		i := 0
		for i < len(entries) && key(entries[i]) < k {
			i++
		}
		entries = slices.Insert(entries, i, c.raw)
	}
	var err error
	if m["entries"], err = json.Marshal(entries); err != nil {
		t.Fatal(err)
	}
	if defs != nil {
		reg, err := constraintengine.NewCompiledRegistry(defs)
		if err != nil {
			t.Log("registry refused:", err)
		} else {
			m["registryDigest"], _ = json.Marshal(reg.Digest())
		}
	}
	if dropAttestations {
		delete(m, "lineAttestations")
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if schema {
		if s, err := cncfcheck.RequiredPackSchema(out); err == nil {
			m["schema"], _ = json.Marshal(s)
			out, _ = json.Marshal(m)
		} else {
			t.Log("no required schema:", err)
		}
	}
	return out
}

// extend returns the compiled registry plus the candidates' new definitions,
// and the ids that are new or differ from a compiled definition.
func extend(add []*candidate) (defs []constraintengine.FactDefinition, added, clash []string) {
	defs = cncfcheck.CompiledFactDefinitions()
	have := map[string]constraintengine.FactDefinition{}
	for _, d := range defs {
		have[d.ID] = d
	}
	for _, c := range add {
		for _, f := range c.facts {
			d, ok := have[f.ID]
			if !ok {
				have[f.ID] = f
				defs = append(defs, f)
				added = append(added, f.ID)
			} else if d.Component != f.Component || d.Type != f.Type || !slices.Equal(d.EnumTokens, f.EnumTokens) {
				clash = append(clash, f.ID)
			}
		}
	}
	return defs, added, clash
}

func TestCount(t *testing.T) {
	now := time.Now().UTC()
	cands := load(t)
	landscape := read(t, cncfData+"landscape-projects.json")
	priority := read(t, cncfData+"priority-portfolio.json")
	pack := read(t, cncfData+"rules.json")
	comm := read(t, commData+"projects.json")
	commPack := read(t, commData+"rules.json")

	// Controls: the re-encoded unchanged packs are admitted, a broken one is not.
	if _, err := cncfcheck.CheckPackFiles(landscape, priority, packWith(t, pack, nil, nil, false, false)); err != nil {
		t.Fatal("control: unchanged CNCF pack refused:", err)
	}
	if _, err := projectcheck.CheckPackFiles(comm, packWith(t, commPack, nil, nil, false, false)); err != nil {
		t.Fatal("control: unchanged community pack refused:", err)
	}
	bad := *cands[0]
	bad.project = "no-such-project"
	bad.raw = json.RawMessage(strings.Replace(string(bad.raw), `"project": "`+cands[0].project+`"`, `"project": "no-such-project"`, 1))
	defs0, _, _ := extend([]*candidate{&bad})
	if _, err := cncfcheck.CheckPackFilesFull(landscape, priority, packWith(t, pack, []*candidate{&bad}, defs0, true, false), defs0, nil); err == nil {
		t.Fatal("control: an unknown project was admitted")
	}

	// The contrib validator, as CI runs it.
	invalid := map[string][]string{}
	files, _ := filepath.Glob(root + "/cli/contrib/rules/*.json")
	for _, f := range files {
		res, err := rulecheck.Validate(read(t, f), rulecheck.Options{ExistingRulesPaths: []string{cncfData + "rules.json", commData + "rules.json"}})
		if err != nil {
			t.Fatal(f, err)
		}
		for _, x := range res.Findings {
			invalid[x.RuleID] = append(invalid[x.RuleID], x.Check)
		}
	}

	// The gate's citation verifier, over anonymous git (no API token).
	remote := &gitread.Remote{Dir: t.TempDir()}
	var rules []json.RawMessage
	for _, c := range cands {
		var e struct{ Rule json.RawMessage }
		_ = json.Unmarshal(c.raw, &e)
		rules = append(rules, e.Rule)
		for _, s := range c.body.Evidence.Sources {
			if p := strings.Split(s.URL, "/"); len(p) > 4 {
				remote.MarkListed(p[3])
			}
		}
	}
	gh := rulecheck.NewGitHubObjects("")
	gh.Git = remote
	verifier := &rulecheck.CitationVerifier{Resolver: gh, Fetcher: rulecheck.HTTPFetcher{}, Concurrency: 4, Timeout: 25 * time.Minute}
	cites, err := verifier.Verify(context.Background(), rules)
	if err != nil {
		t.Fatal("citations did not run:", err)
	}
	citeBad := map[string][]string{}
	for _, f := range cites.Findings {
		citeBad[f.RuleID] = append(citeBad[f.RuleID], f.Check)
		t.Logf("CITE\t%s\t%s\t%s\t%s", f.RuleID, f.SourceID, f.Check, f.Message)
	}
	t.Logf("CITESUM\trules=%d sources=%d revisions=%d failedRules=%d", cites.RulesChecked, cites.SourcesChecked, cites.UniqueRevisions, len(cites.FailedRules))

	var asIs, later []*candidate
	for _, c := range cands {
		one := []*candidate{c}
		defs, added, clash := extend(one)
		try := func(d []constraintengine.FactDefinition, schema, drop bool) bool {
			use := d
			if use == nil {
				use = cncfcheck.CompiledFactDefinitions()
			}
			_, err := cncfcheck.CheckPackFilesFull(landscape, priority, packWith(t, pack, one, d, schema, drop), use, nil)
			return err == nil
		}
		admit := "refused"
		switch _, commErr := projectcheck.CheckPackFiles(comm, packWith(t, commPack, one, nil, false, false)); {
		case commErr == nil:
			admit = "as-is:community"
		case try(nil, false, false):
			admit = "as-is:cncf"
		case try(defs, false, false):
			admit = "needs-facts"
		case try(nil, true, false):
			admit = "needs-schema"
		case try(defs, true, false):
			admit = "needs-facts+schema"
		case try(defs, true, true):
			admit = "attested-line-conflict"
		}
		// rulecheck as the gate runs it over a pack.
		gateCheck := "ok"
		wrapped, _ := json.Marshal([]json.RawMessage{c.raw})
		if res, err := rulecheck.Validate(wrapped, rulecheck.Options{AllowRange: true}); err != nil {
			gateCheck = err.Error()
		} else if !res.Valid {
			gateCheck = strings.Join(rulecheck.SortedChecks(res.Findings), ",")
		}
		reviewed, _ := time.Parse(time.RFC3339, c.body.Evidence.ReviewedAt)
		until, _ := time.Parse(time.RFC3339, c.body.Evidence.ValidUntil)
		paths := map[string]bool{}
		repos := map[string]bool{}
		for _, s := range c.body.Evidence.Sources {
			paths[s.URL] = true
			if p := strings.Split(s.URL, "/"); len(p) > 4 {
				repos[p[3]+"/"+p[4]] = true
			}
		}
		t.Logf("ROW\t%s\t%s\t%s\t%s\t%s\t%s\tnewFacts=%d clash=%d\tbasis=%q\texpired=%t\tleaseDays=%d\tsources=%d files=%d repos=%d\tcontrib=%s\tgateRulecheck=%s\tcite=%s\tdesc=%d/%d\top=%s",
			c.project, c.id, c.body.Subject.From, c.body.Subject.To, c.body.ReasonCode, admit, len(added), len(clash),
			c.body.Evidence.Basis, !until.After(now), int(until.Sub(reviewed).Hours()/24), len(c.body.Evidence.Sources), len(paths), len(repos),
			strings.Join(invalid[c.id], ","), gateCheck, strings.Join(citeBad[c.id], ","), c.descLen, c.factDescLen, c.body.Operator)
		switch {
		case strings.HasPrefix(admit, "as-is"):
			asIs = append(asIs, c)
		case admit == "needs-facts":
			later = append(later, c)
		}
	}

	// All fact-only candidates together: registry capacity, pack limits.
	all := append(slices.Clone(later), asIs...)
	defs, added, clash := extend(all)
	t.Logf("SET\tasIs=%d factsOnly=%d newFacts=%d clash=%d compiled=%d cap=%d", len(asIs), len(later), len(added), len(clash), len(cncfcheck.CompiledFactDefinitions()), constraintengine.MaxCompiledRegistryFacts)
	rep, err := cncfcheck.CheckPackFilesFull(landscape, priority, packWith(t, pack, all, defs, false, false), defs, nil)
	if err != nil {
		t.Log("SET\tcombined pack refused:", err)
	} else {
		largest := 0
		total := 0
		for _, x := range rep.ProjectTargets {
			largest = max(largest, len(x.Bytes))
			total += len(x.Bytes)
		}
		t.Logf("SET\tcombined admitted: entries=%d/%d registry=%d/%d largestTarget=%d total=%d splitErr=%v", rep.Entries, rep.MaxEntries, rep.RegistryFacts, rep.MaxRegistryFacts, largest, total, rep.SplitErr)
	}

	// The whole gate on a head that adds every candidate admissible today, or,
	// when there is none, every fact-only candidate with no registry change.
	gateSet := later
	if len(asIs) > 0 {
		gateSet = asIs
	}
	if len(gateSet) == 0 {
		return
	}
	headRoot := t.TempDir()
	copyTree(t, root, headRoot)
	cncfAdd := gateSet
	var headDefs []constraintengine.FactDefinition
	if len(asIs) == 0 {
		headDefs, _, _ = extend(gateSet)
	}
	if err := os.WriteFile(filepath.Join(headRoot, cncfRules), packWith(t, pack, cncfAdd, headDefs, false, false), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := knowledgegate.Verify(context.Background(), knowledgegate.Options{
		Layout: knowledgegate.DefaultLayout(), Base: knowledgegate.Tree{Root: root}, Head: knowledgegate.Tree{Root: headRoot},
		Now: now, Citations: verifier,
	})
	if err != nil {
		t.Log("GATE\tdid not run:", err)
		return
	}
	t.Logf("GATE\tresult=%s loosening=%d tightening=%d set=%d", report.Result, report.Totals.Loosening, report.Totals.Tightening, len(gateSet))
	for _, k := range report.Checks {
		t.Logf("GATECHECK\t%s\t%t\t%.300s", k.Name, k.OK, k.Detail)
	}
	details := map[string]int{}
	for _, ch := range report.Changes {
		details[fmt.Sprintf("member=%s ok=%t %s", ch.Member, ch.OK, ch.Detail)]++
	}
	var keys []string
	for k := range details {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("GATECHANGE\t%d\t%.400s", details[k], k)
	}
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), raw, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}
