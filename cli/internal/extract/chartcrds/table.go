// SPDX-License-Identifier: AGPL-3.0-only

package chartcrds

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"sync"
)

// The table holds the definitions of recorded chart releases, so that two of
// them can be compared without their archives. It is generated, never edited:
// every input is named with its digest, and the realtags test derives the file
// again from those inputs, byte for byte (see realtags_test.go).

//go:embed data/chart-crds.json
var tableData []byte

// TableSchema is the schema of the table.
const TableSchema = "prufyx.io/chart-crds/v1alpha1"

// maxTableBytes bounds the table.
const maxTableBytes = 8 << 20

// Table is the recorded definitions.
type Table struct {
	Schema string `json:"schema"`
	// Definitions and Sets are keyed by the digest of their content.
	Definitions map[string]Definition `json:"definitions"`
	Sets        map[string][]string   `json:"sets"`
	Charts      []TableChart          `json:"charts"`
}

// TableChart is the recorded releases of one chart of one repository.
type TableChart struct {
	Chart        string             `json:"chart"`
	Repo         string             `json:"repo"`
	Versions     []TableVersion     `json:"versions"`
	Requirements []TableRequirement `json:"requirements,omitempty"`
}

// TableInput is one input that was read: where it is, its digest, the
// definitions it holds and what of it could not be read.
type TableInput struct {
	URL    string   `json:"url"`
	SHA256 string   `json:"sha256"`
	Set    string   `json:"set"`
	Gaps   []string `json:"gaps,omitempty"`
}

// TableVersion is one chart release.
type TableVersion struct {
	Version    string `json:"version"`
	AppVersion string `json:"appVersion"`
	TableInput
}

// TableRequirement is a Requirement with its two manifests read.
type TableRequirement struct {
	Name    string     `json:"name"`
	Cite    string     `json:"cite"`
	AppFrom string     `json:"appFrom"`
	Before  TableInput `json:"before"`
	After   TableInput `json:"after"`
}

// contentKey is the key a definition or a set is stored under.
func contentKey(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", refuse("table content not encodable")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:12]), nil
}

// encodeTable is the one byte form of a table.
func encodeTable(t *Table) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(t); err != nil {
		return nil, refuse("table not encodable")
	}
	return out.Bytes(), nil
}

// parseTable reads a table and refuses one whose content does not match its
// keys, that names what it does not hold, or that is not in the byte form the
// generator writes.
func parseTable(raw []byte) (*Table, error) {
	if len(raw) > maxTableBytes {
		return nil, refuse("table beyond %d bytes", maxTableBytes)
	}
	var t Table
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, refuse("table not read")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, refuse("content after the table")
	}
	if t.Schema != TableSchema {
		return nil, refuse("table schema %q", t.Schema)
	}
	if same, err := encodeTable(&t); err != nil || !bytes.Equal(same, raw) {
		return nil, refuse("table is not in its generated form")
	}
	usedDefs, usedSets := map[string]bool{}, map[string]bool{}
	input := func(in TableInput) error {
		sum, ok := strings.CutPrefix(in.SHA256, "sha256:")
		if _, err := hex.DecodeString(sum); !ok || err != nil || len(sum) != 2*sha256.Size || !strings.HasPrefix(in.URL, "https://") {
			return refuse("input %q is not pinned", in.URL)
		}
		if _, ok := t.Sets[in.Set]; !ok {
			return refuse("input %q names a set the table does not hold", in.URL)
		}
		usedSets[in.Set] = true
		return nil
	}
	charts := map[string]bool{}
	for _, c := range t.Charts {
		if c.Chart == "" || charts[c.Chart] || !strings.HasPrefix(c.Repo, "https://") || len(c.Versions) == 0 {
			return nil, refuse("chart %q", c.Chart)
		}
		charts[c.Chart] = true
		var last [3]int
		for i, v := range c.Versions {
			at, ok := release(v.Version)
			if !ok || i > 0 && !less(last, at) {
				return nil, refuse("chart %q: versions are not ordered releases", c.Chart)
			}
			last = at
			if err := input(v.TableInput); err != nil {
				return nil, err
			}
		}
		for _, q := range c.Requirements {
			if _, ok := release(q.AppFrom); !ok || q.Name == "" || !strings.HasPrefix(q.Cite, "https://") {
				return nil, refuse("chart %q: requirement %q needs a name, a source and a version", c.Chart, q.Name)
			}
			for _, in := range []TableInput{q.Before, q.After} {
				if err := input(in); err != nil {
					return nil, err
				}
			}
		}
	}
	for key, members := range t.Sets {
		if got, err := contentKey(members); err != nil || got != key || !usedSets[key] {
			return nil, refuse("set %s does not match its key or is not used", key)
		}
		for _, m := range members {
			if _, ok := t.Definitions[m]; !ok {
				return nil, refuse("set %s names a definition the table does not hold", key)
			}
			usedDefs[m] = true
		}
	}
	for key, d := range t.Definitions {
		if got, err := contentKey(d); err != nil || got != key || !usedDefs[key] {
			return nil, refuse("definition %s does not match its key or is not used", key)
		}
	}
	return &t, nil
}

// LoadTable is the table built into the program.
var LoadTable = sync.OnceValues(func() (*Table, error) { return parseTable(tableData) })

// Chart returns the recorded releases of the chart of that name.
func (t *Table) Chart(name string) (TableChart, bool) {
	i := slices.IndexFunc(t.Charts, func(c TableChart) bool { return c.Chart == name })
	if i < 0 {
		return TableChart{}, false
	}
	return t.Charts[i], true
}

// read is the recorded definitions of one input.
func (t *Table) read(in TableInput) *set {
	s := &set{defs: map[string]Definition{}, gaps: slices.Clone(in.Gaps)}
	for _, key := range t.Sets[in.Set] {
		d := t.Definitions[key]
		s.defs[d.Name] = d
	}
	return s
}

// Diff lists how the definitions of two recorded releases differ. It is false
// when the chart or one of the two versions is not recorded.
func (t *Table) Diff(chart, from, to string) (*Report, bool, error) {
	c, ok := t.Chart(chart)
	if !ok {
		return nil, false, nil
	}
	find := func(version string) (ChartSide, *set, bool) {
		i := slices.IndexFunc(c.Versions, func(v TableVersion) bool { return v.Version == version })
		if i < 0 {
			return ChartSide{}, nil, false
		}
		v := c.Versions[i]
		s := t.read(v.TableInput)
		return ChartSide{Version: v.Version, AppVersion: v.AppVersion, SHA256: v.SHA256, Definitions: len(s.defs)}, s, true
	}
	a, aSet, aOK := find(from)
	b, bSet, bOK := find(to)
	if !aOK || !bOK {
		return nil, false, nil
	}
	reqs := make([]readRequirement, 0, len(c.Requirements))
	for _, q := range c.Requirements {
		at, _ := release(q.AppFrom)
		reqs = append(reqs, readRequirement{
			Requirement: Requirement{Name: q.Name, Cite: q.Cite, AppFrom: q.AppFrom}, at: at,
			beforeSum: q.Before.SHA256, afterSum: q.After.SHA256, before: t.read(q.Before), after: t.read(q.After),
		})
	}
	return report(chart, a, b, aSet, bSet, reqs), true, nil
}
