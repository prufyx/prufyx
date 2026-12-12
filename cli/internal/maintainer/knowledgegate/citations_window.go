// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/maintainer/corpusattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// ComponentSourcesPath is the reviewed mapping from a component to the
// further upstream repositories whose pinned files may support a Kubernetes
// window row of it (the docs repository of a project). It is a gate file: a
// change to it needs the owner's gatePaths approval, and the gate reads it
// from the BASE tree only, so a change cannot bring the mapping that admits
// its own source.
const ComponentSourcesPath = "cli/internal/kubernetesknowledge/data/component-sources.json"

// ComponentSourcesSchema is the schema of the mapping.
const ComponentSourcesSchema = "prufyx.io/component-sources/v1"

const maxComponentSources = 512

// componentSources maps a component to its extra "owner/repo" values.
type componentSources map[string][]string

type componentSourcesDocument struct {
	Schema  string `json:"schema"`
	Entries []struct {
		Component    string   `json:"component"`
		Repositories []string `json:"repositories"`
	} `json:"entries"`
}

// githubComponentRepository is "owner/repo" of a pkg:github/<owner>/<repo>
// component, and false for any other identity.
func githubComponentRepository(component string) (string, bool) {
	rest, ok := strings.CutPrefix(component, "pkg:github/")
	if !ok {
		return "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	return rest, true
}

// parseComponentSources reads the mapping strictly. A repository must be in the
// same upstream organisation as its component, entries are sorted and unique.
func parseComponentSources(raw []byte) (componentSources, error) {
	if err := strictjson.Check(raw); err != nil {
		return nil, err
	}
	var doc componentSourcesDocument
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("component sources: %v", err)
	}
	if doc.Schema != ComponentSourcesSchema || len(doc.Entries) > maxComponentSources {
		return nil, errors.New("component sources: schema or size")
	}
	out := componentSources{}
	previous := ""
	for _, entry := range doc.Entries {
		own, ok := githubComponentRepository(entry.Component)
		if !ok || entry.Component <= previous || len(entry.Repositories) == 0 {
			return nil, errors.New("component sources: component identity, order or empty list")
		}
		previous = entry.Component
		owner, _, _ := strings.Cut(own, "/")
		seen := ""
		for _, repository := range entry.Repositories {
			parts := strings.Split(repository, "/")
			if len(parts) != 2 || parts[0] != owner || parts[1] == "" || repository <= seen {
				return nil, errors.New("component sources: a repository must be sorted, unique and of the component's own organisation")
			}
			seen = repository
		}
		out[entry.Component] = append([]string(nil), entry.Repositories...)
	}
	return out, nil
}

// loadComponentSources reads the mapping of a tree. An absent file is the
// empty mapping: only the component's own repository is then admissible.
func loadComponentSources(base Tree) (componentSources, error) {
	if base.Root == "" {
		return componentSources{}, nil
	}
	raw, err := base.ReadOptional(ComponentSourcesPath, MaxFileBytes)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return componentSources{}, nil
	}
	return parseComponentSources(raw)
}

// repositoriesFor are the repositories a source of a component's row may be
// in: its own repository and its reviewed entries.
func (m componentSources) repositoriesFor(component string) []string {
	var out []string
	if own, ok := githubComponentRepository(component); ok {
		out = append(out, own)
	}
	out = append(out, m[component]...)
	sort.Strings(out)
	return out
}

type windowQuoteShape struct {
	SourceID string   `json:"sourceId"`
	Lines    []string `json:"lines"`
}

// windowChange reports whether a change leaves a Kubernetes window row in the
// head.
func windowChange(c *Change) bool {
	return c.Pack == corpusattest.PackKubernetesWindow && c.Section == "" && c.Member == "" && c.head != nil
}

// windowCitationItem is the citation item of a window row: its sources and
// the quotes the verifier compares with the cited file.
func windowCitationItem(c *Change, sources componentSources) (rulecheck.CitationItem, error) {
	var shape struct {
		Rule json.RawMessage `json:"rule"`
	}
	if err := json.Unmarshal(c.head.Raw, &shape); err != nil {
		return rulecheck.CitationItem{}, fmt.Errorf("rule %s: %w", c.RuleID, err)
	}
	items, err := rulecheck.RuleCitationItems([]json.RawMessage{shape.Rule})
	if err != nil {
		return rulecheck.CitationItem{}, fmt.Errorf("rule %s: %w", c.RuleID, err)
	}
	var body struct {
		Subject struct {
			Component string `json:"component"`
		} `json:"subject"`
		Window struct {
			Quote       *windowQuoteShape `json:"quote"`
			HeaderQuote *windowQuoteShape `json:"headerQuote"`
		} `json:"window"`
	}
	if err := json.Unmarshal(shape.Rule, &body); err != nil || len(items) != 1 || body.Window.Quote == nil {
		return rulecheck.CitationItem{}, fmt.Errorf("rule %s: a window row without a quote", c.RuleID)
	}
	window := &rulecheck.WindowCitation{Repositories: sources.repositoriesFor(body.Subject.Component)}
	window.Quotes = append(window.Quotes, rulecheck.WindowQuote{SourceID: body.Window.Quote.SourceID, Lines: body.Window.Quote.Lines})
	if h := body.Window.HeaderQuote; h != nil {
		window.Quotes = append(window.Quotes, rulecheck.WindowQuote{SourceID: h.SourceID, Lines: h.Lines})
	}
	items[0].Window = window
	return items[0], nil
}

// windowTighteningItems are the citation items of the window rows a
// tightening change (a withdrawal, an earlier validUntil) leaves in the head.
func windowTighteningItems(cls *Classification, sources componentSources) ([]rulecheck.CitationItem, error) {
	var items []rulecheck.CitationItem
	for _, c := range cls.Changes {
		if windowChange(c) && c.Class == ClassTightening {
			item, err := windowCitationItem(c, sources)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
	}
	return items, nil
}
