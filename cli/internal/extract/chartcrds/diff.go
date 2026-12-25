// SPDX-License-Identifier: AGPL-3.0-only

package chartcrds

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// set is the definitions of one side, by name, and what could not be read.
type set struct {
	defs map[string]Definition
	gaps []string
}

func (s *set) gap(format string, a ...any) { s.gaps = append(s.gaps, fmt.Sprintf(format, a...)) }

// add keeps one definition. The same name twice is fine only when both say the
// same thing.
func (s *set) add(d Definition) error {
	old, ok := s.defs[d.Name]
	if !ok {
		if len(s.defs) >= MaxDefinitions {
			return refuse("more than %d definitions", MaxDefinitions)
		}
		s.defs[d.Name] = d
		return nil
	}
	if !same(old, d) {
		s.gap("%s is defined differently in %s%s and %s%s", d.Name, old.Chart, old.File, d.Chart, d.File)
	}
	return nil
}

func (s *set) file(c *chart, rel, ships string) error {
	defs, err := parseDefinitions(c.files[rel])
	if err != nil {
		s.gap("%s%s: not read", c.dir, rel)
		return nil
	}
	for _, d := range defs {
		d.Chart, d.File, d.Ships, d.Conditional = c.dir, rel, ships, c.conditional
		if err := s.add(d); err != nil {
			return err
		}
	}
	return nil
}

var (
	// a definition written in a template or a helper, at any indentation
	templateDefRE = regexp.MustCompile(`(?m)\bkind["']?[ \t]*:[ \t]*["']?CustomResourceDefinition\b`)
	// a definition as a whole document of a file outside crds/ and templates/
	fileDefRE = regexp.MustCompile(`(?m)^["']?kind["']?[ \t]*:[ \t]*["']?CustomResourceDefinition\b`)
)

func (s *set) chart(c *chart, conditional bool) error {
	c.conditional = c.conditional || conditional
	for _, d := range c.meta.Dependencies {
		if !slices.ContainsFunc(c.subs, func(sc *chart) bool { return sc.meta.Name == d.Name }) {
			s.gap("%sChart.yaml: dependency %q is not in the archive", c.dir, d.Name)
		}
	}
	names := make([]string, 0, len(c.files))
	for rel := range c.files {
		names = append(names, rel)
	}
	sort.Strings(names)
	for _, rel := range names {
		data := c.files[rel]
		switch {
		case strings.HasPrefix(rel, "crds/"):
			if !manifestName(rel) {
				continue
			}
			if err := s.file(c, rel, ShipsCRDs); err != nil {
				return err
			}
		case strings.HasPrefix(rel, "templates/"):
			if strings.HasSuffix(rel, "/NOTES.txt") || !templateDefRE.Match(data) {
				continue
			}
			if strings.Contains(string(data), "{{") || !manifestName(rel) {
				s.gap("%s%s: a templated definition is not read", c.dir, rel)
				continue
			}
			if err := s.file(c, rel, ShipsTemplates); err != nil {
				return err
			}
		case manifestName(rel) && fileDefRE.Match(data):
			s.gap("%s%s: a definition outside crds/ and templates/ is not read", c.dir, rel)
		}
	}
	for _, sc := range c.subs {
		if err := s.chart(sc, c.conditional); err != nil {
			return err
		}
	}
	return nil
}

func readChart(src Source) (ChartSide, string, *set, error) {
	sum, err := verify(src)
	if err != nil {
		return ChartSide{}, "", nil, err
	}
	root, err := readArchive(src.Data, "", 0, &budget{})
	if err != nil {
		return ChartSide{}, "", nil, err
	}
	s := &set{defs: map[string]Definition{}}
	if err := s.chart(root, false); err != nil {
		return ChartSide{}, "", nil, err
	}
	side := ChartSide{Version: root.meta.Version, AppVersion: root.meta.AppVersion, SHA256: sum, Definitions: len(s.defs)}
	return side, root.meta.Name, s, nil
}

func readManifest(src Source) (string, *set, error) {
	sum, err := verify(src)
	if err != nil {
		return "", nil, err
	}
	if len(src.Data) > MaxFileBytes {
		return "", nil, refuse("manifest beyond %d bytes", MaxFileBytes)
	}
	s := &set{defs: map[string]Definition{}}
	defs, err := parseDefinitions(src.Data)
	if err != nil || len(defs) == 0 {
		s.gap("manifest %s: no definition read", sum)
	}
	for _, d := range defs {
		d.Ships = ShipsManifest
		if err := s.add(d); err != nil {
			return "", nil, err
		}
	}
	return sum, s, nil
}

// same compares what two definitions declare, not where they sit.
func same(a, b Definition) bool {
	return a.RestSHA256 == b.RestSHA256 && reflect.DeepEqual(a.Versions, b.Versions)
}

func compare(from, to map[string]Definition) SetDiff {
	var out SetDiff
	names := make([]string, 0, len(from)+len(to))
	for n := range from {
		names = append(names, n)
	}
	for n := range to {
		if _, ok := from[n]; !ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		a, inFrom := from[n]
		b, inTo := to[n]
		switch {
		case !inFrom:
			out.Added = append(out.Added, b)
		case !inTo:
			out.Removed = append(out.Removed, a)
		case same(a, b) && a.Ships == b.Ships:
			out.Unchanged = append(out.Unchanged, n)
		default:
			out.Changed = append(out.Changed, change(a, b))
		}
	}
	return out
}

func change(a, b Definition) Change {
	c := Change{Name: a.Name, From: a, To: b, OtherChanged: a.RestSHA256 != b.RestSHA256, ShipsChanged: a.Ships != b.Ships}
	before := map[string]Version{}
	for _, v := range a.Versions {
		before[v.Name] = v
	}
	after := map[string]bool{}
	for _, v := range b.Versions {
		after[v.Name] = true
		o, ok := before[v.Name]
		if !ok {
			c.VersionsAdded = append(c.VersionsAdded, v.Name)
		} else {
			if o.SchemaSHA256 != v.SchemaSHA256 {
				c.SchemaChanged = append(c.SchemaChanged, v.Name)
			}
			c.StorageChanged = c.StorageChanged || o.Storage != v.Storage
		}
		if v.Served && !o.Served {
			c.ServedAdded = append(c.ServedAdded, v.Name)
		}
		if ok && o.Served && !v.Served {
			c.ServedRemoved = append(c.ServedRemoved, v.Name)
		}
	}
	for _, v := range a.Versions {
		if !after[v.Name] {
			c.VersionsRemoved = append(c.VersionsRemoved, v.Name)
			if v.Served {
				c.ServedRemoved = append(c.ServedRemoved, v.Name)
			}
		}
	}
	sort.Strings(c.ServedRemoved)
	return c
}

var appVersionRE = regexp.MustCompile(`^v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:[-+][0-9A-Za-z.+-]*)?$`)

// release is the x.y.z of an application version. A pre-release counts as its
// release, which can only report a requirement earlier.
func release(v string) ([3]int, bool) {
	var out [3]int
	m := appVersionRE.FindStringSubmatch(v)
	if m == nil {
		return out, false
	}
	for i := range out {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func less(a, b [3]int) bool { return slices.Compare(a[:], b[:]) < 0 }

// requirementSides returns the names a requirement needs and what to compare
// them with: the definitions of those names the old chart ships, when it ships
// any, else the stated earlier manifest. An install from the old chart holds at
// best what that chart carried.
func requirementSides(oldChart, stated, after map[string]Definition) ([]string, map[string]Definition, bool) {
	needed := make([]string, 0, len(after))
	shipped := map[string]Definition{}
	for n := range after {
		needed = append(needed, n)
		if d, ok := oldChart[n]; ok {
			shipped[n] = d
		}
	}
	sort.Strings(needed)
	if len(shipped) == 0 {
		return needed, stated, false
	}
	// where a definition sits is not a difference here
	for n, d := range shipped {
		d.Ships = ShipsManifest
		shipped[n] = d
	}
	return needed, shipped, true
}

// Diff reads both sides of a hop and lists how their definitions differ.
func Diff(h Hop) (*Report, error) {
	from, fromName, a, err := readChart(h.From)
	if err != nil {
		return nil, err
	}
	to, toName, b, err := readChart(h.To)
	if err != nil {
		return nil, err
	}
	if fromName != toName {
		return nil, refuse("the two archives are charts %q and %q", fromName, toName)
	}
	reqs := make([]readRequirement, 0, len(h.Requirements))
	for _, q := range h.Requirements {
		at, ok := release(q.AppFrom)
		if !ok || q.Name == "" || q.Cite == "" {
			return nil, refuse("requirement %q needs a name, a source and a version", q.Name)
		}
		// Inputs are read even when the hop does not cross, so that a wrong pin
		// never passes unnoticed.
		beforeSum, before, err := readManifest(q.Before)
		if err != nil {
			return nil, err
		}
		afterSum, after, err := readManifest(q.After)
		if err != nil {
			return nil, err
		}
		reqs = append(reqs, readRequirement{Requirement: q, at: at, beforeSum: beforeSum, afterSum: afterSum, before: before, after: after})
	}
	return report(fromName, from, to, a, b, reqs), nil
}

// readRequirement is a requirement with its two manifests read.
type readRequirement struct {
	Requirement
	at                  [3]int
	beforeSum, afterSum string
	before, after       *set
}

// report compares two read sides.
func report(chart string, from, to ChartSide, a, b *set, reqs []readRequirement) *Report {
	r := &Report{Chart: chart, From: from, To: to, SetDiff: compare(a.defs, b.defs)}
	for _, g := range a.gaps {
		r.Gaps = append(r.Gaps, "from: "+g)
	}
	for _, g := range b.gaps {
		r.Gaps = append(r.Gaps, "to: "+g)
	}
	sort.SliceStable(reqs, func(i, j int) bool { return reqs[i].Name < reqs[j].Name })
	for _, q := range reqs {
		at, before, after := q.at, q.before, q.after
		av, okA := release(from.AppVersion)
		bv, okB := release(to.AppVersion)
		if !okA || !okB {
			r.Gaps = append(r.Gaps, fmt.Sprintf("%s: application versions %q and %q cannot be ordered", q.Name, from.AppVersion, to.AppVersion))
			continue
		}
		if !less(av, at) || less(bv, at) {
			continue
		}
		for _, g := range append(before.gaps, after.gaps...) {
			r.Gaps = append(r.Gaps, q.Name+": "+g)
		}
		needed, baseline, fromChart := requirementSides(a.defs, before.defs, after.defs)
		r.Required = append(r.Required, RequiredDiff{Name: q.Name, Cite: q.Cite, AppFrom: q.AppFrom,
			BeforeSHA256: q.beforeSum, AfterSHA256: q.afterSum, Needed: needed, BaselineFromChart: fromChart,
			SetDiff: compare(baseline, after.defs)})
	}
	r.Complete = len(r.Gaps) == 0
	return r
}
