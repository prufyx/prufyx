// SPDX-License-Identifier: AGPL-3.0-only

package upgradeplan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/providerfacts"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Formats are the plan output formats.
func Formats() []string { return []string{"human", "json", "markdown"} }

// Render renders the plan in one of Formats. The format changes only the
// bytes: the plan, its verdict and the exit code are the same for all.
func Render(plan Plan, format string) ([]byte, error) {
	switch format {
	case "json":
		raw, err := json.Marshal(plan)
		if err != nil {
			return nil, err
		}
		return append(raw, '\n'), nil
	case "markdown":
		return render(plan, true), nil
	}
	return render(plan, false), nil
}

func render(plan Plan, md bool) []byte {
	var out bytes.Buffer
	line := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", clean(args)...) }
	head := func(text string) {
		if md {
			line("")
			line("### %s", text)
			line("")
		} else {
			line("")
			line("%s", text)
		}
	}
	line("%s", plan.Headline)
	if plan.Undecided > 0 {
		line("Not decided: %d of %d stages. Prufyx never reports PASS for a stage it cannot prove.", plan.Undecided, len(plan.Stages))
	}
	for _, n := range plan.Notes {
		line("Note: %s", n)
	}
	head("Routes")
	for _, r := range plan.Routes {
		policy := r.Policy
		if policy == "" {
			policy = "no reviewed path policy"
		}
		if r.Gap != "" {
			line("  %s  %s -> %s  not planned (%s)", r.Component, r.From, r.To, r.Gap)
			continue
		}
		line("  %s  %s -> %s  (%s; %d hops)", r.Component, r.From, r.To, policy, r.Hops)
		if r.Jump != nil {
			for _, text := range scanreport.JumpLines(r.Component, r.From, r.To, *r.Jump) {
				line("  %s", text)
			}
			continue
		}
		for _, h := range r.HopTable {
			text := fmt.Sprintf("    hop %d %s -> %s: %s", h.Index, h.From, h.To, h.Status)
			switch {
			case len(h.RuleIDs) > 0:
				text += " " + strings.Join(h.RuleIDs, ", ")
			case len(h.Reasons) > 0:
				text += " (" + strings.Join(h.Reasons, ", ") + ")"
			}
			line("%s", text)
		}
	}
	head("Stages")
	for _, s := range plan.Stages {
		line("Stage %d  %s %s -> %s  %s  [%s order: %s]", s.Index, s.Component, s.From, s.To, s.Verdict, s.Order.Kind, s.Order.Reason)
		line("         hop status: %s", s.HopStatus)
		for _, f := range s.Findings {
			line("         BLOCKED %s: %s", f.RuleID, f.Title)
			if f.Fix != "" {
				line("           fix: %s", f.Fix)
			}
		}
		for _, f := range s.Unsupported {
			line("         UNSUPPORTED %s: %s", f.RuleID, f.Title)
		}
		for _, n := range s.Notices {
			line("         one-way change %s", n)
		}
		for _, g := range s.Gaps {
			line("         gap %s: %s", g.Reason, g.Detail)
		}
		for _, f := range s.Provider {
			providerLine(line, "         ", f)
		}
		if len(s.Reasons) > 0 {
			line("         not PASS because: %s", strings.Join(s.Reasons, ", "))
		}
	}
	if len(plan.Explanations) > 0 {
		head("Partial evidence")
		line("%s", partialEvidenceNote)
		for _, e := range plan.Explanations {
			line("  %s %s -> %s: %s (evidence status: %s)", e.Component, e.From, e.To, e.Verdict, e.HopStatus)
			line("    scope: %s", e.Scope)
			for _, f := range e.Findings {
				line("    BLOCKED %s: %s", f.RuleID, f.Title)
				if f.Fix != "" {
					line("      fix: %s", f.Fix)
				}
				citations(line, f.Evidence.Citations)
			}
			for _, f := range e.Unsupported {
				line("    UNSUPPORTED %s: %s", f.RuleID, f.Title)
				if f.Fix != "" {
					line("      fix: %s", f.Fix)
				}
				citations(line, f.Evidence.Citations)
			}
			for _, n := range e.Notices {
				line("    one-way change %s", n)
			}
			for _, n := range e.NoticeEvidence {
				citations(line, n.Citations)
			}
			for _, g := range e.Gaps {
				line("    gap %s: %s", g.Reason, g.Detail)
				if g.Action != "" {
					line("      action: %s", g.Action)
				}
			}
			for _, f := range e.Provider {
				providerLine(line, "    ", f)
			}
			if len(e.Reasons) > 0 {
				line("    not PASS because: %s", strings.Join(e.Reasons, ", "))
			}
		}
	}
	if p := plan.Provider; p != nil {
		head(fmt.Sprintf("Provider: %s (declared), evaluated at %s, knowledge revision %s", p.Provider, p.Now, p.KnowledgeRevision))
		for _, f := range p.Target {
			providerLine(line, "  Target  ", f)
		}
		for _, f := range p.Other {
			providerLine(line, "  ", f)
		}
		for _, n := range p.Notes {
			line("  %s", n)
		}
	}
	if len(plan.Gaps) > 0 {
		head("Not planned")
		for _, g := range plan.Gaps {
			line("  %s %s: %s", g.Component, g.Reason, g.Detail)
			if g.Action != "" {
				line("    action: %s", g.Action)
			}
		}
	}
	return out.Bytes()
}

func citations(line func(string, ...any), sources []constraintengine.SourceEvidence) {
	for _, s := range sources {
		line("      source: %s lines %d-%d at %s sha256 %s", s.URL, s.StartLine, s.EndLine, s.Revision, s.ContentDigest)
	}
}

func providerLine(line func(string, ...any), indent string, f providerfacts.Finding) {
	line("%s%s %s: %s", indent, f.Severity, f.Rule, f.Text)
	if f.Next != "" {
		line("%s  Next: %s", indent, f.Next)
	}
	for _, s := range f.Sources {
		line("%s  source: %s lines %d-%d at %s sha256 %s", indent, s.URL, s.StartLine, s.EndLine, s.Revision, s.ContentDigest)
	}
}

// clean strips control characters from rendered strings, so knowledge text
// cannot forge extra lines.
func clean(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		if s, ok := a.(string); ok {
			out[i] = strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f {
					return ' '
				}
				return r
			}, s)
			continue
		}
		out[i] = a
	}
	return out
}
