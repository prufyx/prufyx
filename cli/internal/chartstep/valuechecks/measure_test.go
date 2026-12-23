// SPDX-License-Identifier: AGPL-3.0-only

package valuechecks

// A measurement, not a test of the package: how often the three rules can
// answer on published chart steps. It does nothing unless PF_VM_DIR is set.
// It reads chart archives and manifests as data; nothing is rendered or run.
//
//	PF_VM_DIR    directory of <step>/{old,new}.tgz
//	PF_VM_USERS  comma list of <step>=<manifest holding the user's chart values>
//	PF_VM_STEPS  optional comma list of steps to run

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"text/template/parse"

	"gopkg.in/yaml.v3"
)

const measureKube = "1.34.0"

func TestMeasure(t *testing.T) {
	dir := os.Getenv("PF_VM_DIR")
	if dir == "" {
		t.Skip("PF_VM_DIR not set")
	}
	users := map[string]string{}
	for _, pair := range strings.Split(os.Getenv("PF_VM_USERS"), ",") {
		if step, file, ok := strings.Cut(pair, "="); ok {
			users[step] = file
		}
	}
	only := os.Getenv("PF_VM_STEPS")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		step := entry.Name()
		if !entry.IsDir() || only != "" && !slices.Contains(strings.Split(only, ","), step) {
			continue
		}
		old, err := readArchive(filepath.Join(dir, step, "old.tgz"))
		if err != nil {
			fmt.Printf("ROW\t%s\tdefault\tNOT_MEASURED\told: %v\n", step, err)
			continue
		}
		proposed, err := readArchive(filepath.Join(dir, step, "new.tgz"))
		if err != nil {
			fmt.Printf("ROW\t%s\tdefault\tNOT_MEASURED\tnew: %v\n", step, err)
			continue
		}
		measure(step, "default", old, proposed, old["values.yaml"])
		if file, ok := users[step]; ok {
			values, err := userManifest(file)
			if err != nil {
				fmt.Printf("ROW\t%s\treal\tNOT_MEASURED\t%v\n", step, err)
				continue
			}
			var keys []string
			for _, k := range readValues(values).keys {
				keys = append(keys, dotted(k.path))
			}
			fmt.Printf("KEYS\t%s\t%s\n", step, strings.Join(keys, " "))
			measure(step, "real", old, proposed, values)
		}
	}
}

func readArchive(name string) (Chart, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, errors.New("no archive")
	}
	defer file.Close()
	unzipped, err := gzip.NewReader(file)
	if err != nil {
		return nil, err
	}
	reader := tar.NewReader(unzipped)
	out, top, total := Chart{}, "", 0
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		first, rest, ok := strings.Cut(strings.TrimPrefix(header.Name, "./"), "/")
		if !ok || first == ".." || top != "" && first != top {
			return nil, errors.New("archive is not one chart directory")
		}
		top = first
		data, err := io.ReadAll(io.LimitReader(reader, MaxFileBytes+1))
		if err != nil {
			return nil, err
		}
		if total += len(data); total > 2*MaxChartBytes {
			return nil, errors.New("archive too large")
		}
		out[rest] = data
	}
}

// userManifest takes the chart values out of a HelmRelease or an Argo CD
// Application.
func userManifest(name string) ([]byte, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, errors.New("manifest not readable")
	}
	type helm struct {
		ValuesObject map[string]any `yaml:"valuesObject"`
		Values       string         `yaml:"values"`
	}
	type source struct {
		Helm *helm `yaml:"helm"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc struct {
			Kind string    `yaml:"kind"`
			Spec yaml.Node `yaml:"spec"`
		}
		if err := decoder.Decode(&doc); err != nil {
			return nil, errors.New("no chart values found in the manifest")
		}
		var spec struct {
			Values  map[string]any `yaml:"values"`
			Source  source         `yaml:"source"`
			Sources []source       `yaml:"sources"`
		}
		if doc.Kind != "HelmRelease" && doc.Kind != "Application" || doc.Spec.Decode(&spec) != nil {
			continue
		}
		if spec.Values != nil {
			return yaml.Marshal(spec.Values)
		}
		for _, s := range append([]source{spec.Source}, spec.Sources...) {
			switch {
			case s.Helm == nil:
			case s.Helm.ValuesObject != nil:
				return yaml.Marshal(s.Helm.ValuesObject)
			case s.Helm.Values != "":
				return []byte(s.Helm.Values), nil
			}
		}
	}
}

func counts(list []string) string {
	n := map[string]int{}
	for _, s := range list {
		n[s]++
	}
	names := make([]string, 0, len(n))
	for name := range n {
		names = append(names, name)
	}
	slices.Sort(names)
	for i, name := range names {
		if n[name] > 1 {
			names[i] = fmt.Sprintf("%s=%d", name, n[name])
		}
	}
	return strings.Join(names, ",")
}

func measure(step, source string, old, proposed Chart, values []byte) {
	res, err := Compare(Input{Old: old, New: proposed, Values: values, Kubernetes: measureKube})
	if err != nil {
		fmt.Printf("ROW\t%s\t%s\tNOT_MEASURED\t%v\n", step, source, err)
		return
	}
	column := func(rule string) string {
		var findings, whole, keys []string
		compared := 0
		for _, f := range res.Findings {
			if f.Rule == rule {
				findings = append(findings, f.Path)
				fmt.Printf("F\t%s\t%s\t%s\t%s\tvalues:%d\told:%s:%d\tnew:%s:%d\n", step, source, rule, f.Path,
					f.Values.Line, f.Old.File, f.Old.Line, f.New.File, f.New.Line)
			}
		}
		for _, g := range res.NotChecked {
			switch {
			case g.Rule != rule:
			case g.Path == "" || rule == RuleKubeVersion:
				reason := string(g.Reason)
				if g.Side != "" {
					reason += "(" + g.Side + ")"
				}
				whole = append(whole, reason)
			default:
				keys = append(keys, string(g.Reason))
			}
		}
		for _, c := range res.Checked {
			if c.Rule == rule {
				compared++
			}
		}
		answer := "unknown"
		switch {
		case len(findings) > 0:
			answer = fmt.Sprintf("finding:%d", len(findings))
		case rule == RuleKubeVersion && compared > 0 && len(whole) == 0:
			answer = "compared-nothing-found"
		}
		return fmt.Sprintf("%s\tcompared=%d\twhole=%s\tkeys=%s", answer, compared, counts(whole), counts(keys))
	}
	d, s, k := column(RuleDroppedValue), column(RuleValuesSchema), column(RuleKubeVersion)

	user := readValues(values)
	before, after := load(old, user.strings), load(proposed, user.strings)
	var stops []string
	if user.unreadable {
		stops = append(stops, "values-unreadable")
	} else if len(user.keys) == 0 {
		stops = append(stops, "values-empty")
	}
	for side, p := range map[string]*pkg{"old": before, "new": after} {
		switch {
		case !p.readable:
			stops = append(stops, "unreadable-"+side)
		case p.badDefaults:
			stops = append(stops, "bad-defaults-"+side)
		case p.templates == 0:
			stops = append(stops, "no-templates-"+side)
		}
	}
	if after.tooMany {
		stops = append(stops, "too-many-reads")
	}
	calls, examples := tplCalls(proposed)
	if after.builtAtRunTime {
		kinds := counts(calls)
		if kinds == "" {
			strung := Chart{}
			for i, s := range chartStrings(proposed, user.strings) {
				strung[fmt.Sprintf("templates/string%06d", i)] = []byte(s)
			}
			inStrings, seen := tplCalls(strung)
			examples = seen
			kinds = "in-a-string:" + counts(inStrings)
			if len(inStrings) == 0 {
				kinds = "not-located"
			}
		}
		stops = append(stops, "tpl["+kinds+"]")
	}
	bad := ""
	if after.badString {
		stops = append(stops, "bad-string")
		bad = firstBadString(proposed, user.strings)
	}
	if after.setsText && after.usesTpl {
		stops = append(stops, "sets-text")
	}
	slices.Sort(stops)
	kube := ""
	for minor := 33; minor >= 16; minor-- {
		version := fmt.Sprintf("1.%d.0", minor)
		r, err := Compare(Input{Old: old, New: proposed, Values: values, Kubernetes: version})
		if err == nil && slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Rule == RuleKubeVersion }) {
			kube = version
			break
		}
	}
	fmt.Printf("ROW\t%s\t%s\tD\t%s\tS\t%s\tK\t%s\tkube-finding-up-to=%s\tkeys=%d\tstops=%s\ttpl-example=%s\tbad-example=%s\n",
		step, source, d, s, k, kube, len(user.keys), strings.Join(stops, ";"), strings.Join(examples, " "), bad)
}

// firstBadString quotes a string that is not a template, and counts them.
func firstBadString(c Chart, userStrings []text) string {
	bad, first := 0, "not-located"
	for _, body := range chartStrings(c, userStrings) {
		tree := parse.New("string")
		tree.Mode = parse.SkipFuncCheck
		if _, err := tree.Parse(body, "{{", "}}", map[string]*parse.Tree{}); err != nil {
			if bad == 0 {
				first = fmt.Sprintf("%.60q %.60q", body, err.Error())
			}
			bad++
		}
	}
	return fmt.Sprintf("%d %s", bad, first)
}

// chartStrings are the strings with template syntax of the chart's values, of
// the user's values and of the literals in its templates.
func chartStrings(c Chart, userStrings []text) []string {
	var all []string
	for name, data := range c {
		if _, rest := split(name); rest == "values.yaml" {
			var node yaml.Node
			if yaml.Unmarshal(data, &node) == nil {
				var found []text
				(&pkg{}).templateStrings(&node, 0, &found)
				for _, s := range found {
					all = append(all, s.body)
				}
			}
		}
	}
	for _, s := range userStrings {
		all = append(all, s.body)
	}
	for name, data := range c {
		if _, rest := split(name); strings.HasPrefix(rest, "templates/") {
			var out refs
			literals, err := (&pkg{}).scan(name, string(data), 0, &out)
			if err == nil {
				for _, s := range literals {
					all = append(all, s.body)
				}
			}
		}
	}
	slices.Sort(all)
	return slices.Compact(all)
}

// tplCalls sorts the "tpl" calls of a chart's templates whose text the package
// does not take as written. It follows the package's rule closely but not
// exactly: it is used to say why a chart is opaque, not whether it is.
func tplCalls(c Chart) ([]string, []string) {
	var kinds, examples []string
	names := make([]string, 0, len(c))
	for name := range c {
		if _, rest := split(name); strings.HasPrefix(rest, "templates/") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		tree := parse.New(name)
		tree.Mode = parse.SkipFuncCheck
		trees := map[string]*parse.Tree{}
		if _, err := tree.Parse(string(c[name]), "{{", "}}", trees); err != nil {
			continue
		}
		treeNames := make([]string, 0, len(trees))
		for n := range trees {
			treeNames = append(treeNames, n)
		}
		slices.Sort(treeNames)
		for _, n := range treeNames {
			defined := n != name
			walkTpl(trees[n].Root, other, map[string]int{}, func(args []parse.Node, position, dot int, vars map[string]int) {
				if len(args) == 2 && position == 0 && takenAsWritten(args[0], dot, vars, false) {
					return
				}
				has := map[string]bool{}
				if len(args) > 0 {
					sources(args[0], has)
				}
				fromParameter := has["parameter"]
				for name := range has {
					fromParameter = fromParameter || vars["from-parameter "+name] > 0
				}
				kind := "other"
				switch {
				case has["files"]:
					kind = "chart-file"
				// Written but for being a field of an element of a list or map
				// of the values.
				case len(args) == 2 && position == 0 && takenAsWritten(args[0], dot, vars, true):
					kind = "field-of-values-item"
				case defined && fromParameter:
					kind = "helper-parameter"
				case has["variable"]:
					kind = "local-variable"
				}
				kinds = append(kinds, kind)
				if len(args) > 0 && !slices.ContainsFunc(examples, func(e string) bool { return strings.HasPrefix(e, kind+" ") }) {
					examples = append(examples, fmt.Sprintf("%s %s:%.60q", kind, name, "tpl "+args[0].String()))
				}
			})
		}
	}
	return kinds, examples
}

// sources says what a value is made of, the values apart.
func sources(node parse.Node, out map[string]bool) {
	switch n := node.(type) {
	case *parse.DotNode:
		out["parameter"] = true
	case *parse.FieldNode:
		switch {
		case slices.Contains(n.Ident, "Files"):
			out["files"] = true
		case !slices.Contains(n.Ident, "Values"):
			out["parameter"] = true
		}
	case *parse.VariableNode:
		switch {
		case slices.Contains(n.Ident, "Files"):
			out["files"] = true
		case !slices.Contains(n.Ident, "Values"):
			out["variable"] = true
			out[n.Ident[0]] = true
		}
	case *parse.ChainNode:
		if slices.Contains(n.Field, "Files") {
			out["files"] = true
		}
		sources(n.Node, out)
	case *parse.PipeNode:
		for _, cmd := range n.Cmds {
			for _, arg := range cmd.Args {
				sources(arg, out)
			}
		}
	}
}

// What "." or a variable stands for, as the package tells them apart.
const (
	other = iota
	underValues
	valuesItem
)

// oneValue is what a pipeline that is one reference under the values and nothing
// else stands for, the only form after which "." or a variable is values.
func oneValue(pipe *parse.PipeNode, dot int, vars map[string]int) int {
	if pipe == nil || len(pipe.Cmds) != 1 || len(pipe.Cmds[0].Args) != 1 {
		return other
	}
	switch n := pipe.Cmds[0].Args[0].(type) {
	case *parse.DotNode:
		return dot
	case *parse.FieldNode:
		if slices.Contains(n.Ident, "Values") || dot == underValues {
			return underValues
		}
	case *parse.VariableNode:
		if slices.Contains(n.Ident, "Values") {
			return underValues
		}
		if base := vars[n.Ident[0]]; len(n.Ident) == 1 || base == underValues {
			return base
		}
	}
	return other
}

// takenAsWritten follows the package; with items it also takes the fields of an
// element of the values as values.
func takenAsWritten(node parse.Node, dot int, vars map[string]int, items bool) bool {
	field := func(base int) bool { return base == underValues || items && base == valuesItem }
	switch n := node.(type) {
	case *parse.StringNode, *parse.BoolNode, *parse.NumberNode, *parse.NilNode:
		return true
	case *parse.IdentifierNode:
		return keepsText[n.Ident]
	case *parse.DotNode:
		return dot != other
	case *parse.FieldNode:
		return slices.Contains(n.Ident, "Values") || field(dot)
	case *parse.VariableNode:
		base := vars[n.Ident[0]]
		return slices.Contains(n.Ident, "Values") || len(n.Ident) == 1 && base != other || field(base)
	case *parse.PipeNode:
		for _, cmd := range n.Cmds {
			for _, arg := range cmd.Args {
				if !takenAsWritten(arg, dot, vars, items) {
					return false
				}
			}
		}
		return true
	}
	return false
}

type tplVisit func(args []parse.Node, position, dot int, vars map[string]int)

func walkTpl(node parse.Node, dot int, vars map[string]int, visit tplVisit) {
	list := func(l *parse.ListNode, dot int) {
		if l != nil {
			walkTpl(l, dot, vars, visit)
		}
	}
	branch := func(b *parse.BranchNode, moves, ranges bool) {
		walkTpl(b.Pipe, dot, vars, visit)
		inner := dot
		if moves {
			inner = oneValue(b.Pipe, dot, vars)
		}
		if ranges && inner != other {
			inner = valuesItem
			for _, v := range b.Pipe.Decl {
				vars[v.Ident[0]] = valuesItem
			}
		}
		list(b.List, inner)
		list(b.ElseList, dot)
	}
	switch n := node.(type) {
	case *parse.ListNode:
		for _, child := range n.Nodes {
			walkTpl(child, dot, vars, visit)
		}
	case *parse.ActionNode:
		walkTpl(n.Pipe, dot, vars, visit)
	case *parse.TemplateNode:
		if n.Pipe != nil {
			walkTpl(n.Pipe, dot, vars, visit)
		}
	case *parse.IfNode:
		branch(&n.BranchNode, false, false)
	case *parse.RangeNode:
		branch(&n.BranchNode, true, true)
	case *parse.WithNode:
		branch(&n.BranchNode, true, false)
	case *parse.PipeNode:
		for i, cmd := range n.Cmds {
			if function(cmd) == "tpl" {
				visit(cmd.Args[1:], i, dot, vars)
			}
			for _, arg := range cmd.Args {
				walkTpl(arg, dot, vars, visit)
			}
		}
		if len(n.Decl) > 0 {
			has := map[string]bool{}
			sources(n, has)
			fromParameter := has["parameter"]
			for name := range has {
				fromParameter = fromParameter || vars["from-parameter "+name] > 0
			}
			for _, v := range n.Decl {
				vars[v.Ident[0]] = oneValue(n, dot, vars)
				vars["from-parameter "+v.Ident[0]] = 0
				if fromParameter {
					vars["from-parameter "+v.Ident[0]] = 1
				}
			}
		}
	case *parse.ChainNode:
		walkTpl(n.Node, dot, vars, visit)
	}
}
