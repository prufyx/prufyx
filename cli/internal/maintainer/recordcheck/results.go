// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"sort"
	"strings"
)

// Run is one result file of the kind-val tool as the gate holds it. Runner is
// the identity of the box that produced it; it is compared and never written
// anywhere.
type Run struct {
	Runner  string
	Results []byte
}

type runLine struct {
	Line, ServerVersion, Digest string
}

type runClaim struct {
	ID, Kind, Verdict, Reason, NodeImageDigest string
}

type runControl struct {
	ID, Kind, Line string
	OK             bool
}

type runGroup struct {
	Kind, Line, State string
	True, False       int
	Failed            []string
}

// parsedRun is the closed subset of a v2 result file that the checker reads.
// Free server text (detail, evidence, install_error, apply_ladder, finding
// messages) is never read into a field, so it cannot reach a record.
type parsedRun struct {
	runner      string
	sha         string
	generatedAt string
	prufyxSHA   string
	lines       []runLine
	claims      []runClaim
	controls    []runControl
	groups      []runGroup
	high        int
	medium      int
	findingsHM  bool
}

var closedReasons = setOf("not-evaluated", "no-snapshot", "no-run", "no-corpus-case", "not-probed", "release-unavailable",
	"release-not-installed", "server-no-answer", "scan-no-report", "install-failed", "install-rejected", "crd-missing",
	"version-not-declared", "disagreement", "image-digest-mismatch", "canary-failed", "controls-absent", "schema-permissive",
	"path-not-in-from", "value-missing", "object-not-buildable", "from-rejected", "other-rejection", "claim-mismatch",
	"run-digest-mismatch", "run-stale", "run-in-future", "repository-refused", "tool-failed", "unclassified-failure",
	"image-pull-failed", "unschedulable", "oom-killed", "chart-digest-mismatch", "chart-appversion-mismatch",
	"cleanup-failed", "from-not-installed", "from-not-ready", "from-seed-rejected", "from-probe-failed", "unverified-clean",
	"possible-timing", "lines-disagree", "repeated", "other-blocker", "no-to-probe", "helm-rejected", "apply-rejected",
	"crash-loop", "probe-rejected")

var verdictSet = setOf(VerdictConfirmed, VerdictRefuted, VerdictUndetermined, VerdictError)
var controlStateSet = setOf("ok", "failed", "incomplete", "absent")

func parseRun(r Run) (parsedRun, error) {
	if len(r.Results) == 0 || len(r.Results) > maxResultsBytes {
		return parsedRun{}, refuse(ReasonBadResults)
	}
	root, err := decodeGeneric(r.Results)
	if err != nil {
		return parsedRun{}, refuse(ReasonBadResults)
	}
	var rd reader
	doc := rd.object(root)
	if rd.bad {
		return parsedRun{}, refuse(ReasonBadResults)
	}
	if rd.str(doc, "schema", true) != ResultsSchemaV2 {
		if rd.bad {
			return parsedRun{}, refuse(ReasonBadResults)
		}
		return parsedRun{}, refuse(ReasonSchemaNotV2)
	}
	p := parsedRun{runner: r.Runner, sha: sha(r.Results), generatedAt: rd.str(doc, "generatedAt", true)}
	prufyx := rd.object(orNil(rd.field(doc, "prufyx", true)))
	if !rd.bad {
		p.prufyxSHA = strings.TrimPrefix(rd.str(prufyx, "sha256", true), "sha256:")
	}
	for _, e := range rd.array(doc, "lines", true) {
		m := rd.object(e)
		if rd.bad {
			break
		}
		l := runLine{Line: rd.str(m, "line", true), ServerVersion: rd.str(m, "serverVersion", true)}
		mt := reKindTag.FindStringSubmatch(rd.str(m, "image", true))
		if mt == nil {
			return parsedRun{}, refuse(ReasonBadResults)
		}
		l.Digest = mt[1]
		p.lines = append(p.lines, l)
	}
	for _, e := range rd.array(doc, "claims", true) {
		m := rd.object(e)
		if rd.bad {
			break
		}
		p.claims = append(p.claims, runClaim{
			ID: rd.str(m, "id", true), Kind: rd.str(m, "kind", true), Verdict: rd.str(m, "verdict", true),
			Reason: rd.str(m, "reason", false), NodeImageDigest: rd.str(m, "nodeImageDigest", false),
		})
	}
	for _, e := range rd.array(doc, "controls", true) {
		m := rd.object(e)
		if rd.bad {
			break
		}
		p.controls = append(p.controls, runControl{
			ID: rd.str(m, "id", true), Kind: rd.str(m, "kind", true), Line: rd.str(m, "line", false), OK: rd.boolean(m, "ok", true),
		})
	}
	for _, e := range rd.array(doc, "findings", true) {
		m := rd.object(e)
		if rd.bad {
			break
		}
		switch rd.str(m, "severity", true) {
		case "HIGH", "MEDIUM":
			p.findingsHM = true
		case "INFO":
		default:
			return parsedRun{}, refuse(ReasonBadResults)
		}
	}
	totals := rd.object(orNil(rd.field(doc, "totals", true)))
	if !rd.bad {
		p.high, p.medium = rd.integer(totals, "high", true), rd.integer(totals, "medium", true)
		for _, e := range rd.array(totals, "controls", true) {
			m := rd.object(e)
			if rd.bad {
				break
			}
			p.groups = append(p.groups, runGroup{
				Kind: rd.str(m, "kind", true), Line: rd.str(m, "line", false), State: rd.str(m, "state", true),
				True: rd.integer(m, "true", true), False: rd.integer(m, "false", true), Failed: rd.strings(m, "failed"),
			})
		}
	}
	if rd.bad {
		return parsedRun{}, refuse(ReasonBadResults)
	}
	if err := p.checkFormat(); err != nil {
		return parsedRun{}, err
	}
	sort.Slice(p.lines, func(i, j int) bool { return lineLess(p.lines[i].Line, p.lines[j].Line) })
	sort.Slice(p.claims, func(i, j int) bool { return p.claims[i].ID < p.claims[j].ID })
	sort.Slice(p.controls, func(i, j int) bool { return p.controls[i].ID < p.controls[j].ID })
	sort.Slice(p.groups, func(i, j int) bool {
		if p.groups[i].Kind != p.groups[j].Kind {
			return p.groups[i].Kind < p.groups[j].Kind
		}
		return lineLess(p.groups[i].Line, p.groups[j].Line)
	})
	for i := range p.groups {
		sort.Strings(p.groups[i].Failed)
	}
	return p, nil
}

func orNil(v any, _ bool) any { return v }

// checkFormat refuses a run that is malformed on its own. It looks at formats
// and vocabularies, not at verdict content. It runs before the refuted scan, so
// a run that is malformed (for example a refuting claim with a reason outside
// the closed list) ends as a refusal, not as a HOLD.
func (p parsedRun) checkFormat() error {
	if !reRunner.MatchString(p.runner) || !validTime(p.generatedAt) || !reHex64.MatchString(p.prufyxSHA) {
		return refuse(ReasonBadResults)
	}
	if len(p.lines) == 0 {
		return refuse(ReasonBadResults)
	}
	seen := map[string]bool{}
	for _, l := range p.lines {
		if !reLine.MatchString(l.Line) || !reServerVer.MatchString(l.ServerVersion) || seen[l.Line] {
			return refuse(ReasonBadResults)
		}
		seen[l.Line] = true
	}
	if len(p.claims) == 0 {
		return refuse(ReasonNoClaims)
	}
	if len(p.claims) > maxClaims {
		return refuse(ReasonBadResults)
	}
	ids := map[string]bool{}
	for _, c := range p.claims {
		if !reRealID.MatchString(c.ID) || !claimKinds[c.Kind] || ids[c.ID] || !verdictSet[c.Verdict] {
			return refuse(ReasonBadResults)
		}
		ids[c.ID] = true
		if c.Verdict == VerdictConfirmed && c.Reason != "" {
			return refuse(ReasonBadResults)
		}
		if c.Verdict != VerdictConfirmed && !closedReasons[c.Reason] {
			return refuse(ReasonBadResults)
		}
		if (c.NodeImageDigest != "" || c.Verdict == VerdictConfirmed) && !reDigest.MatchString(c.NodeImageDigest) {
			return refuse(ReasonBadResults)
		}
	}
	for _, c := range p.controls {
		if c.ID == "" || !reProject.MatchString(c.Kind) || (c.Line != "" && !reLine.MatchString(c.Line)) {
			return refuse(ReasonBadResults)
		}
	}
	for _, g := range p.groups {
		if !reProject.MatchString(g.Kind) || (g.Line != "" && !reLine.MatchString(g.Line)) || !controlStateSet[g.State] {
			return refuse(ReasonBadResults)
		}
	}
	return nil
}

// projection is what two honest runs must agree on. generatedAt, the log
// digest, the runner and the results digest differ between honest runs and are
// left out on purpose.
type projection struct {
	Version  string      `json:"version"`
	Prufyx   string      `json:"prufyxSha256"`
	Lines    []projLine  `json:"lines"`
	Claims   []projClaim `json:"claims"`
	Controls []projCtl   `json:"controls"`
	Groups   []projGroup `json:"groups"`
	Totals   [2]int      `json:"totals"`
	Findings bool        `json:"findingsHighOrMedium"`
}

type projLine struct {
	Line          string `json:"line"`
	ServerVersion string `json:"serverVersion"`
	Digest        string `json:"nodeImageDigest"`
}

type projClaim struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	Digest  string `json:"nodeImageDigest"`
}

type projCtl struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Line string `json:"line"`
	OK   bool   `json:"ok"`
}

type projGroup struct {
	Kind   string   `json:"kind"`
	Line   string   `json:"line"`
	State  string   `json:"state"`
	True   int      `json:"true"`
	False  int      `json:"false"`
	Failed []string `json:"failed"`
}

// projectionBytes is the canonical bytes of the projection of one run.
func (p parsedRun) projectionBytes() ([]byte, error) {
	pr := projection{Version: ProjectionVersion, Prufyx: p.prufyxSHA, Totals: [2]int{p.high, p.medium}, Findings: p.findingsHM,
		Lines: []projLine{}, Claims: []projClaim{}, Controls: []projCtl{}, Groups: []projGroup{}}
	for _, l := range p.lines {
		pr.Lines = append(pr.Lines, projLine{l.Line, l.ServerVersion, l.Digest})
	}
	for _, c := range p.claims {
		pr.Claims = append(pr.Claims, projClaim{c.ID, c.Kind, c.Verdict, c.Reason, c.NodeImageDigest})
	}
	for _, c := range p.controls {
		pr.Controls = append(pr.Controls, projCtl{c.ID, c.Kind, c.Line, c.OK})
	}
	for _, g := range p.groups {
		f := g.Failed
		if f == nil {
			f = []string{}
		}
		pr.Groups = append(pr.Groups, projGroup{g.Kind, g.Line, g.State, g.True, g.False, f})
	}
	return canonicalJSON(pr)
}
