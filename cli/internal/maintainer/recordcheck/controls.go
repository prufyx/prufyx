// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"bytes"
	"encoding/json"
	"sort"
)

// expectedControl is one reviewed control as a run of the given lines and claim
// kinds must have executed it.
type expectedControl struct {
	ID    string
	Kind  string
	Line  string // group line; empty for the custom-resource kinds
	Truth bool   // control "true" (expected confirmed) or "false" (expected refuted)
}

// ExpectedGroup is one control group a run must report, with the number of
// true and false controls in it.
type ExpectedGroup struct {
	Kind        string
	Line        string
	True, False int
}

type controlFile struct {
	Schema   string         `json:"schema"`
	Controls []controlEntry `json:"controls"`
}

type controlEntry struct {
	ID      string         `json:"id"`
	Kind    string         `json:"kind"`
	Control string         `json:"control"`
	Subject controlSubject `json:"subject"`
	Lines   *controlLines  `json:"lines"`
}

type controlLines struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type controlSubject struct {
	Line string          `json:"line"`
	From json.RawMessage `json:"from"`
	To   json.RawMessage `json:"to"`
}

func (l controlLines) has(line string) bool {
	return (l.From == "" || !lineLess(line, l.From)) && (l.To == "" || !lineLess(l.To, line))
}

func previousLine(l string) string {
	maj, min := splitLine(l)
	if maj < 0 || min <= 0 {
		return ""
	}
	return itoa(maj) + "." + itoa(min-1)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func rawLine(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

// expectedControls expands the reviewed controls file for the lines of a run
// and the claim kinds of its pinned claim list: every entry of those kinds
// whose lines the matrix holds. A removal claim also needs the served-API
// controls, because it is decided on the served APIs of both its lines.
func expectedControls(controlsJSON []byte, lines []string, kinds map[string]bool) ([]expectedControl, error) {
	if len(controlsJSON) == 0 || len(controlsJSON) > maxControlBytes {
		return nil, refuse(ReasonPins)
	}
	if err := scanStrict(controlsJSON); err != nil {
		return nil, refuse(ReasonPins)
	}
	var f controlFile
	if err := json.NewDecoder(bytes.NewReader(controlsJSON)).Decode(&f); err != nil || f.Schema != ControlsSchema {
		return nil, refuse(ReasonPins)
	}
	want := map[string]bool{}
	for k, v := range kinds {
		want[k] = v
	}
	if want["k8s-removal"] {
		want["k8s-served-api"] = true
	}
	have := map[string]bool{}
	for _, l := range lines {
		have[l] = true
	}
	sorted := append([]string(nil), lines...)
	sort.Slice(sorted, func(i, j int) bool { return lineLess(sorted[i], sorted[j]) })
	var out []expectedControl
	ids := map[string]bool{}
	for _, e := range f.Controls {
		if e.ID == "" || ids[e.ID] || (e.Control != "true" && e.Control != "false") {
			return nil, refuse(ReasonPins)
		}
		ids[e.ID] = true
		if !want[e.Kind] {
			continue
		}
		truth := e.Control == "true"
		add := func(id, line string) {
			out = append(out, expectedControl{ID: id, Kind: e.Kind, Line: line, Truth: truth})
		}
		switch {
		case e.Lines != nil && e.Kind == "k8s-served-api":
			for _, l := range sorted {
				if e.Lines.has(l) {
					add(e.ID+"."+l, l)
				}
			}
		case e.Lines != nil && e.Kind == "k8s-removal":
			for _, l := range sorted {
				prev := previousLine(l)
				if prev != "" && e.Lines.has(l) && have[prev] {
					add(e.ID+"."+prev+"-to-"+l, l)
				}
			}
		case e.Kind == "k8s-served-api":
			if have[e.Subject.Line] {
				add(e.ID, e.Subject.Line)
			}
		case e.Kind == "k8s-removal":
			from, to := rawLine(e.Subject.From), rawLine(e.Subject.To)
			if have[from] && have[to] && from != "" && to != "" {
				add(e.ID, to)
			}
		default:
			add(e.ID, "")
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ExpectedGroups returns the control groups, sorted by kind then line, that a
// run of the lines and claim kinds must report, taken from the reviewed
// controls file bytes the caller pins.
func ExpectedGroups(controlsJSON []byte, lines []string, kinds map[string]bool) ([]ExpectedGroup, error) {
	ctls, err := expectedControls(controlsJSON, lines, kinds)
	if err != nil {
		return nil, err
	}
	idx := map[[2]string]*ExpectedGroup{}
	for _, c := range ctls {
		k := [2]string{c.Kind, c.Line}
		g := idx[k]
		if g == nil {
			g = &ExpectedGroup{Kind: c.Kind, Line: c.Line}
			idx[k] = g
		}
		if c.Truth {
			g.True++
		} else {
			g.False++
		}
	}
	out := make([]ExpectedGroup, 0, len(idx))
	for _, g := range idx {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return lineLess(out[i].Line, out[j].Line)
	})
	return out, nil
}

// checkControlSet compares what a run reported with the reviewed set: the same
// control ids, every one ok; the same groups with the same true and false
// counts, every group ok and without a failed id. Anything missing, added or
// failed is a refusal.
func checkControlSet(p parsedRun, controlsJSON []byte, lines []string, kinds map[string]bool) error {
	ctls, err := expectedControls(controlsJSON, lines, kinds)
	if err != nil {
		return err
	}
	if len(ctls) == 0 || len(p.controls) != len(ctls) {
		return refuse(ReasonControlSet)
	}
	for i, c := range ctls {
		got := p.controls[i]
		if got.ID != c.ID || got.Kind != c.Kind || got.Line != c.Line {
			return refuse(ReasonControlSet)
		}
		if !got.OK {
			return refuse(ReasonControls)
		}
	}
	groups, err := ExpectedGroups(controlsJSON, lines, kinds)
	if err != nil {
		return err
	}
	if len(p.groups) != len(groups) {
		return refuse(ReasonControlSet)
	}
	for i, g := range groups {
		got := p.groups[i]
		if got.Kind != g.Kind || got.Line != g.Line || got.True != g.True || got.False != g.False {
			return refuse(ReasonControlSet)
		}
		if got.State != ControlOK || len(got.Failed) != 0 || g.True == 0 || g.False == 0 {
			return refuse(ReasonControls)
		}
	}
	return nil
}

// groupStates is the (kind, line, state) list a record must carry for the
// expected groups.
func groupStates(groups []ExpectedGroup) []ControlState {
	out := make([]ControlState, 0, len(groups))
	for _, g := range groups {
		out = append(out, ControlState{Kind: g.Kind, Line: g.Line, State: ControlOK})
	}
	return out
}
