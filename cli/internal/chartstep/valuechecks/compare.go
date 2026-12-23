// SPDX-License-Identifier: AGPL-3.0-only

package valuechecks

import (
	"regexp"
	"strings"
)

const (
	sideOld    = "old"
	sideNew    = "new"
	sideValues = "values"
)

// Compare reads the two charts and the user's values.
func Compare(in Input) (Result, error) {
	if len(in.Values) > MaxFileBytes {
		return Result{}, ErrInput
	}
	for _, c := range []Chart{in.Old, in.New} {
		total := 0
		for _, data := range c {
			total += len(data)
			if total > MaxChartBytes {
				return Result{}, ErrInput
			}
		}
	}
	user := readValues(in.Values)
	old, proposed := load(in.Old, user.strings), load(in.New, user.strings)
	subcharts := map[string]bool{}
	for _, p := range []*pkg{old, proposed} {
		for name := range p.subcharts {
			subcharts[name] = true
		}
	}
	var res Result
	dropped(&res, old, proposed, user, subcharts)
	refused(&res, proposed, user, subcharts)
	kubeVersion(&res, old, proposed, in.Kubernetes)
	return res, nil
}

func (r *Result) gap(rule string, reason Reason, path, side string) {
	r.NotChecked = append(r.NotChecked, Gap{Rule: rule, Reason: reason, Path: path, Side: side})
}

func (r *Result) compared(rule, path string) {
	r.Checked = append(r.Checked, Compared{Rule: rule, Path: path})
}

// under reports whether an object above key is among the paths.
func under(key []string, paths map[string]bool) bool {
	for n := 1; n < len(key); n++ {
		if paths[joined(key[:n])] {
			return true
		}
	}
	return false
}

// usable adds the gap that stops a whole rule because of the values.
func usable(res *Result, rule string, user userValues) bool {
	switch {
	case user.unreadable:
		res.gap(rule, ValuesUnreadable, "", sideValues)
	case len(user.keys) == 0:
		res.gap(rule, ValuesEmpty, "", sideValues)
	default:
		return true
	}
	return false
}

// ---- values that are no longer read ----------------------------------------

func dropped(res *Result, old, proposed *pkg, user userValues, subcharts map[string]bool) {
	const rule = RuleDroppedValue
	res.gap(rule, NotRendered, "", "")
	ok := usable(res, rule, user)
	for _, s := range []struct {
		side string
		p    *pkg
	}{{sideOld, old}, {sideNew, proposed}} {
		switch {
		case !s.p.readable:
			res.gap(rule, ChartUnreadable, "", s.side)
		case s.p.badDefaults:
			res.gap(rule, DefaultsUnreadable, "", s.side)
		case s.p.templates == 0:
			res.gap(rule, NoTemplates, "", s.side)
		default:
			continue
		}
		ok = false
	}
	if !ok {
		return
	}
	for _, s := range []struct {
		side string
		p    *pkg
	}{{sideOld, old}, {sideNew, proposed}} {
		if s.p.tooMany {
			res.gap(rule, TooManyReads, "", s.side)
		}
	}
	gone := map[string]bool{}
	for _, k := range user.keys {
		if under(k.path, gone) {
			continue
		}
		name := dotted(k.path)
		if subcharts[k.path[0]] || len(subcharts) > 0 && k.path[0] == "global" {
			res.gap(rule, Subchart, name, "")
			continue
		}
		after := proposed.all.read(k.path)
		notes := proposed.notes.read(k.path)
		switch {
		case after.direct != nil:
			res.compared(rule, name)
		case proposed.tooMany:
			res.gap(rule, TooManyReads, name, sideNew)
		case after.dynamic || proposed.opaque():
			res.gap(rule, TemplatedKey, name, sideNew)
		case after.whole != nil || after.root:
			res.gap(rule, WholeObject, name, sideNew)
		case notes.any():
			res.gap(rule, NotesOnly, name, sideNew)
		case proposed.badTemplate:
			res.gap(rule, TemplateUnreadable, name, sideNew)
		case proposed.missingDependency:
			res.gap(rule, DependencyNotRead, name, sideNew)
		default:
			before := old.top.read(k.path)
			at := before.direct
			if at == nil {
				at = before.whole
			}
			switch {
			case at != nil:
				gone[joined(k.path)] = true
				res.Findings = append(res.Findings, Finding{
					Rule: rule, Path: name,
					Old:    Position{Present: true, File: at.file, Line: at.line},
					Values: Position{Present: true, File: sideValues, Line: k.line},
				})
			case before.root || before.dynamic:
				res.gap(rule, WholeObject, name, sideOld)
			case old.tooMany:
				res.gap(rule, TooManyReads, name, sideOld)
			case old.inStrings.read(k.path).any():
				res.gap(rule, ReadOnlyInString, name, sideOld)
			case old.all.read(k.path).any():
				res.gap(rule, Subchart, name, sideOld)
			case old.badTemplate:
				res.gap(rule, TemplateUnreadable, name, sideOld)
			case old.missingDependency:
				res.gap(rule, DependencyNotRead, name, sideOld)
			default:
				res.gap(rule, NotReadByInstalled, name, sideOld)
			}
		}
	}
}

// ---- the values schema ------------------------------------------------------

func refused(res *Result, proposed *pkg, user userValues, subcharts map[string]bool) {
	const rule = RuleValuesSchema
	if !usable(res, rule, user) {
		return
	}
	switch {
	case !proposed.readable:
		res.gap(rule, ChartUnreadable, "", sideNew)
		return
	case proposed.badDefaults:
		res.gap(rule, DefaultsUnreadable, "", sideNew)
		return
	case !proposed.hasSchema:
		res.gap(rule, SchemaAbsent, "", sideNew)
		return
	}
	schema, ok := readSchema(proposed.schema)
	if !ok {
		res.gap(rule, SchemaUnreadable, "", sideNew)
		return
	}
	res.gap(rule, SchemaValuesNotChecked, "", sideNew)
	if proposed.missingDependency {
		res.gap(rule, DependencyNotRead, "", sideNew)
	}
	found := map[string]bool{}
	compiled := map[string]*regexp.Regexp{}
	for _, k := range user.keys {
		if under(k.path, found) {
			continue
		}
		name := dotted(k.path)
		if subcharts[k.path[0]] || len(subcharts) > 0 && k.path[0] == "global" {
			res.gap(rule, Subchart, name, "")
			continue
		}
		if k.null {
			res.gap(rule, NullValue, name, sideValues)
			continue
		}
		switch schema.verdict(k.path, compiled) {
		case admits:
			res.compared(rule, name)
		case unclear:
			res.gap(rule, SchemaNotFollowed, name, sideNew)
		case refuses:
			if hasPath(proposed.defaults, k.path) {
				res.gap(rule, SchemaRefusesDefault, name, sideNew)
				continue
			}
			found[joined(k.path)] = true
			res.Findings = append(res.Findings, Finding{
				Rule: rule, Path: name,
				New:    Position{Present: true, File: schemaFile},
				Values: Position{Present: true, File: sideValues, Line: k.line},
			})
		}
	}
}

// dotted writes a key path for people; a part with a dot is bracketed.
func dotted(path []string) string {
	var b strings.Builder
	for i, part := range path {
		switch {
		case strings.Contains(part, "."):
			b.WriteString(`["` + part + `"]`)
		case i > 0:
			b.WriteString("." + part)
		default:
			b.WriteString(part)
		}
	}
	return b.String()
}
