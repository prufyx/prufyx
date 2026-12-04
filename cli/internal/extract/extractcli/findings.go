// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

// "extract findings" reads the manifest.json of a crd.version-removal run and
// lists what its full-tree scans found, once per distinct finding. It reads
// that one file, derives nothing and writes only to stdout. Anything it does
// not understand is an error: a report is never partial or empty because the
// input could not be read.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

const (
	findingsSchema = "prufyx.io/extractor-scan-findings/v1"
	// maxManifestBytes bounds the manifest that is read.
	maxManifestBytes = 64 << 20
)

// findingClasses are the classes a scan gives a finding.
var findingClasses = map[string]bool{
	crdversions.ClassAntreaModePatch: true, crdversions.ClassCRDPatch: true, crdversions.ClassConflict: true,
	crdversions.ClassCopy: true, crdversions.ClassExcluded: true, crdversions.ClassExcludedUnread: true,
	crdversions.ClassExternal: true, crdversions.ClassExtra: true, crdversions.ClassGoDefined: true,
	crdversions.ClassKustomizeConfig: true, crdversions.ClassLegacyCopy: true, crdversions.ClassNoDefinition: true,
	crdversions.ClassPrePatch: true, crdversions.ClassPrePatchCopy: true, crdversions.ClassReference: true,
	crdversions.ClassSchemaPatch: true, crdversions.ClassTemplatedCopy: true, crdversions.ClassUnread: true,
	crdversions.ClassUnsupported: true, crdversions.ClassVoided: true,
}

type findingsReport struct {
	Schema         string            `json:"schema"`
	Extractor      any               `json:"extractor"`
	Repo           string            `json:"repo"`
	DerivedAt      string            `json:"derivedAt"`
	Findings       []uniqueFinding   `json:"findings"`
	Unscanned      []unscannedTag    `json:"unscanned"`
	UnscannedLines []unscannedLine   `json:"unscannedLines"`
	Pairs          []findingsPairRow `json:"pairs"`
}

// uniqueFinding is one (class, location, path) with every release it was found
// at. Count is the number of those releases. The lists are the unions over the
// releases; Variants keeps apart what differs between them.
type uniqueFinding struct {
	Class    string           `json:"class"`
	Location string           `json:"location"`
	Path     string           `json:"path"`
	Reasons  []string         `json:"reasons"`
	Details  []string         `json:"details"`
	CRDs     []string         `json:"crds"`
	Served   []string         `json:"served"`
	Foreign  []string         `json:"foreign"`
	Reserved []string         `json:"reserved"`
	Variants []findingVariant `json:"variants"`
	Lines    []string         `json:"lines"`
	Tags     []string         `json:"tags"`
	Count    int              `json:"count"`
}

// findingContent is what one scan recorded about a finding.
type findingContent struct {
	SHA256   string   `json:"sha256"`
	Reason   string   `json:"reason"`
	Detail   string   `json:"detail"`
	CRDs     []string `json:"crds"`
	Served   []string `json:"served"`
	Foreign  []string `json:"foreign"`
	Reserved []string `json:"reserved"`
}

type findingVariant struct {
	findingContent
	Tags []string `json:"tags"`
}

// unscannedTag is a release whose findings are not complete: it was not read,
// or its inventory or its scan did not finish.
type unscannedTag struct {
	Tag     string `json:"tag"`
	Line    string `json:"line"`
	Problem string `json:"problem"`
}

// unscannedLine is a line of a pair that stopped before it recorded the line's
// releases. The manifest does not name them.
type unscannedLine struct {
	Line    string `json:"line"`
	FromTag string `json:"fromTag"`
	ToTag   string `json:"toTag"`
	Problem string `json:"problem"`
}

type findingsPairRow struct {
	FromLine            string   `json:"fromLine"`
	ToLine              string   `json:"toLine"`
	FromTag             string   `json:"fromTag"`
	ToTag               string   `json:"toTag"`
	Status              string   `json:"status"`
	WithheldReason      string   `json:"withheldReason"`
	LinesRecorded       bool     `json:"linesRecorded"`
	Attested            bool     `json:"attested"`
	AttestationReason   string   `json:"attestationReason"`
	Families            []string `json:"families"`
	CompletenessReasons []string `json:"completenessReasons"`
}

// manifestInput is extract.Manifest with the proof of each pair kept as bytes,
// so that it too is decoded strictly.
type manifestInput struct {
	extract.Manifest
	Pairs []manifestPair `json:"pairs"`
}

type manifestPair struct {
	extract.PairRecord
	Proof json.RawMessage `json:"proof"`
}

type findingKey struct{ class, location, path string }

type findingSeen struct {
	lines    map[string]bool
	variants map[string]*variantSeen // by the encoded content
}

type variantSeen struct {
	content findingContent
	tags    map[string]bool
}

type collector struct {
	findings  map[findingKey]*findingSeen
	unscanned map[unscannedTag]bool
	// notRead are releases a withheld pair did not read; each is unscanned
	// unless another record scanned the tag (scanned).
	notRead        map[unscannedTag]bool
	scanned        map[string]bool
	unscannedLines map[unscannedLine]bool
	commits        map[string]string // tag -> commit
}

func (c *collector) tag(tag, commit string) error {
	if tag == "" || commit == "" {
		return errors.New("a release without a tag or a commit")
	}
	if prev, ok := c.commits[tag]; ok && prev != commit {
		return fmt.Errorf("tag %s is recorded at two commits", tag)
	}
	c.commits[tag] = commit
	return nil
}

// isScanBound reports the entry the extractor puts in a line record for a scan
// that did not finish: class unread, no path, and at most a detail.
func isScanBound(f crdversions.Finding) bool {
	return f.Class == crdversions.ClassUnread && f.Path == "" && f.Location == "" && f.SHA256 == "" && f.Reason == "" &&
		len(f.CRDs)+len(f.Served)+len(f.Foreign)+len(f.Reserved) == 0
}

// add takes the findings of one scan. In a line record (lineRecord) the scan
// bound entry marks the release as unscanned and is not a finding; add returns
// whether it saw one.
func (c *collector) add(tag, line string, findings []crdversions.Finding, lineRecord bool) (bool, error) {
	if findings == nil {
		return false, fmt.Errorf("%s: the findings list is missing", tag)
	}
	bound := false
	for _, f := range findings {
		if !findingClasses[f.Class] {
			return false, fmt.Errorf("%s: unknown finding class %q", tag, f.Class)
		}
		if lineRecord && isScanBound(f) {
			c.unscanned[unscannedTag{tag, line, cmp.Or(f.Detail, "the scan is not complete")}] = true
			bound = true
			continue
		}
		if f.Path == "" {
			return false, fmt.Errorf("%s: a finding of class %s without a path", tag, f.Class)
		}
		k := findingKey{f.Class, f.Location, f.Path}
		s := c.findings[k]
		if s == nil {
			s = &findingSeen{lines: map[string]bool{}, variants: map[string]*variantSeen{}}
			c.findings[k] = s
		}
		s.lines[line] = true
		content := findingContent{SHA256: f.SHA256, Reason: f.Reason, Detail: f.Detail, CRDs: sortedSet(f.CRDs), Served: sortedSet(f.Served), Foreign: sortedSet(f.Foreign), Reserved: sortedSet(f.Reserved)}
		id, err := json.Marshal(content)
		if err != nil {
			return false, err
		}
		v := s.variants[string(id)]
		if v == nil {
			v = &variantSeen{content: content, tags: map[string]bool{}}
			s.variants[string(id)] = v
		}
		v.tags[tag] = true
	}
	return bound, nil
}

// inventory takes the scan of one anchor release of a pair.
func (c *collector) inventory(inv *crdversions.Inventory, p manifestPair, tag, commit, line string) error {
	if inv.Tag != tag || inv.Commit != commit {
		return fmt.Errorf("the inventory of %s is recorded for %q", tag, inv.Tag)
	}
	if err := c.tag(tag, commit); err != nil {
		return err
	}
	switch {
	case !inv.Complete:
		c.unscanned[unscannedTag{tag, line, cmp.Or(inv.Problem, "the inventory is not complete")}] = true
		if inv.Scan == nil {
			return nil
		}
	case inv.Scan == nil && p.Status == extract.PairWithheld:
		// The extractor can withhold a pair after it read a release and
		// before it attached the scan.
		c.unscanned[unscannedTag{tag, line, "the inventory records no scan: " + p.Reason}] = true
		return nil
	case inv.Scan == nil:
		return fmt.Errorf("%s: a complete inventory without a scan", tag)
	}
	if !inv.Scan.Complete {
		c.unscanned[unscannedTag{tag, line, cmp.Or(inv.Scan.Problem, "the scan is not complete")}] = true
	} else if inv.Complete {
		c.scanned[tag] = true
	}
	_, err := c.add(tag, line, inv.Scan.Findings, false)
	return err
}

// lineTags takes the scan of every release of one line.
func (c *collector) lineTags(l crdversions.LineRecord) error {
	if !lineattest.ValidLine(l.Line) || len(l.Tags) == 0 {
		return fmt.Errorf("a line record %q without a valid line and releases", l.Line)
	}
	for _, t := range l.Tags {
		if err := c.tag(t.Tag, t.Commit); err != nil {
			return err
		}
		bound, err := c.add(t.Tag, l.Line, t.ScanFindings, true)
		if err != nil {
			return err
		}
		switch {
		case !t.Complete:
			c.unscanned[unscannedTag{t.Tag, l.Line, cmp.Or(t.Problem, "the inventory is not complete")}] = true
		case !t.ScanClean && len(t.ScanFindings) == 0:
			c.unscanned[unscannedTag{t.Tag, l.Line, "the scan is not clean and lists no finding"}] = true
		case !bound:
			c.scanned[t.Tag] = true
		}
	}
	return nil
}

// pair checks one pair, takes its findings and returns its row.
func (c *collector) pair(p manifestPair, project string) (findingsPairRow, error) {
	var none findingsPairRow
	fromLine, fromOK := lineattest.LineOf(p.From)
	toLine, toOK := lineattest.LineOf(p.To)
	if !fromOK || !toOK {
		return none, fmt.Errorf("pair %q -> %q: not two release versions", p.From, p.To)
	}
	if p.FromTag == "" || p.ToTag == "" || p.FromCommit == "" || p.ToCommit == "" {
		return none, fmt.Errorf("pair %s -> %s: a tag or a commit is missing", p.From, p.To)
	}
	name := p.FromTag + " -> " + p.ToTag
	switch p.Status {
	case extract.PairDerived:
	case extract.PairWithheld:
		if p.Reason == "" {
			return none, fmt.Errorf("pair %s: withheld without a reason", name)
		}
	default:
		return none, fmt.Errorf("pair %s: unknown status %q", name, p.Status)
	}
	if len(p.Proof) == 0 || bytes.Equal(p.Proof, []byte("null")) {
		return none, fmt.Errorf("pair %s: no proof", name)
	}
	var proof crdversions.PairProof
	if err := strictjson.Decode(p.Proof, &proof); err != nil {
		return none, fmt.Errorf("pair %s: proof: %w", name, err)
	}
	if proof.Target != project {
		return none, fmt.Errorf("pair %s: the proof is of target %q", name, proof.Target)
	}
	if p.Status == extract.PairDerived && (proof.From == nil || proof.To == nil || proof.Lines == nil) {
		return none, fmt.Errorf("pair %s: derived without both inventories and lines", name)
	}
	row := findingsPairRow{FromLine: fromLine, ToLine: toLine, FromTag: p.FromTag, ToTag: p.ToTag, Status: p.Status, WithheldReason: p.Reason, LinesRecorded: proof.Lines != nil, Families: []string{}, CompletenessReasons: []string{}}
	for _, a := range []struct {
		inv               *crdversions.Inventory
		tag, commit, line string
	}{{proof.From, p.FromTag, p.FromCommit, fromLine}, {proof.To, p.ToTag, p.ToCommit, toLine}} {
		if a.inv != nil {
			if err := c.inventory(a.inv, p, a.tag, a.commit, a.line); err != nil {
				return none, fmt.Errorf("pair %s: %w", name, err)
			}
			continue
		}
		// Only a withheld pair gets here: it stopped before this release.
		if err := c.tag(a.tag, a.commit); err != nil {
			return none, fmt.Errorf("pair %s: %w", name, err)
		}
		c.notRead[unscannedTag{a.tag, a.line, "not read: " + p.Reason}] = true
	}
	if proof.Lines == nil {
		for _, line := range []string{fromLine, toLine} {
			c.unscannedLines[unscannedLine{line, p.FromTag, p.ToTag, "the pair does not record the releases of this line: " + p.Reason}] = true
		}
	} else {
		for _, l := range []crdversions.LineRecord{proof.Lines.From, proof.Lines.To} {
			if err := c.lineTags(l); err != nil {
				return none, fmt.Errorf("pair %s: %w", name, err)
			}
		}
	}
	if proof.Completeness != nil {
		row.CompletenessReasons = append(row.CompletenessReasons, proof.Completeness.Reasons...)
		slices.Sort(row.CompletenessReasons)
	}
	a := p.Attestation
	if a == nil {
		row.AttestationReason = "the manifest records no attestation for this pair"
		return row, nil
	}
	if a.Line != toLine {
		return none, fmt.Errorf("pair %s: an attestation of line %q", name, a.Line)
	}
	switch {
	case a.Status == extract.PairAttested && p.Status == extract.PairDerived && len(a.Families) > 0 && a.Reason == "":
		row.Attested = true
	case a.Status == extract.PairNotAttested && len(a.Families) == 0 && a.Reason != "":
	default:
		return none, fmt.Errorf("pair %s: inconsistent attestation %q", name, a.Status)
	}
	row.AttestationReason = a.Reason
	row.Families = append(row.Families, a.Families...)
	slices.Sort(row.Families)
	return row, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// sortedSet is the distinct values of list, sorted; never nil.
func sortedSet(list []string) []string {
	out := append([]string{}, list...)
	slices.Sort(out)
	return slices.Compact(out)
}

// unique builds the report entry of one finding.
func (s *findingSeen) unique(k findingKey) uniqueFinding {
	var reasons, details, crds, served, foreign, reserved []string
	tags := map[string]bool{}
	ids := make([]string, 0, len(s.variants))
	for id := range s.variants {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	variants := make([]findingVariant, 0, len(ids))
	for _, id := range ids {
		v := s.variants[id]
		if v.content.Reason != "" {
			reasons = append(reasons, v.content.Reason)
		}
		if v.content.Detail != "" {
			details = append(details, v.content.Detail)
		}
		crds = append(crds, v.content.CRDs...)
		served = append(served, v.content.Served...)
		foreign = append(foreign, v.content.Foreign...)
		reserved = append(reserved, v.content.Reserved...)
		for t := range v.tags {
			tags[t] = true
		}
		variants = append(variants, findingVariant{findingContent: v.content, Tags: sortedKeys(v.tags)})
	}
	return uniqueFinding{Class: k.class, Location: k.location, Path: k.path, Reasons: sortedSet(reasons), Details: sortedSet(details),
		CRDs: sortedSet(crds), Served: sortedSet(served), Foreign: sortedSet(foreign), Reserved: sortedSet(reserved),
		Variants: variants, Lines: sortedKeys(s.lines), Tags: sortedKeys(tags), Count: len(tags)}
}

// findingsOf builds the report of one manifest.
func findingsOf(raw []byte) (*findingsReport, error) {
	if err := strictjson.Check(raw); err != nil {
		return nil, err
	}
	// The schema is read first, so that another version is named as such.
	var head struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, err
	}
	if head.Schema != extract.ManifestSchema {
		return nil, fmt.Errorf("unknown manifest schema %q", head.Schema)
	}
	var m manifestInput
	if err := strictjson.Decode(raw, &m); err != nil {
		return nil, err
	}
	project, ok := strings.CutPrefix(m.Extractor.ID, crdversions.IDPrefix)
	if !ok || project == "" {
		return nil, fmt.Errorf("not a %s<project> run: extractor %q", crdversions.IDPrefix, m.Extractor.ID)
	}
	derived := 0
	for _, p := range m.Pairs {
		if p.Status == extract.PairDerived {
			derived++
		}
	}
	if len(m.Pairs) == 0 || len(m.Pairs) != m.Totals.Pairs || derived != m.Totals.Derived || len(m.Pairs)-derived != m.Totals.Withheld {
		return nil, fmt.Errorf("the manifest holds %d pairs (%d derived), its totals say %d (%d derived, %d withheld)", len(m.Pairs), derived, m.Totals.Pairs, m.Totals.Derived, m.Totals.Withheld)
	}
	c := &collector{findings: map[findingKey]*findingSeen{}, unscanned: map[unscannedTag]bool{}, notRead: map[unscannedTag]bool{}, scanned: map[string]bool{}, unscannedLines: map[unscannedLine]bool{}, commits: map[string]string{}}
	rep := &findingsReport{Schema: findingsSchema, Extractor: m.Extractor, Repo: m.Repo, DerivedAt: m.DerivedAt, Findings: []uniqueFinding{}, Unscanned: []unscannedTag{}, UnscannedLines: []unscannedLine{}, Pairs: []findingsPairRow{}}
	seen := map[[2]string]bool{}
	for _, p := range m.Pairs {
		key := [2]string{p.FromTag, p.ToTag}
		if seen[key] {
			return nil, fmt.Errorf("pair %s -> %s is listed twice", p.FromTag, p.ToTag)
		}
		seen[key] = true
		row, err := c.pair(p, project)
		if err != nil {
			return nil, err
		}
		rep.Pairs = append(rep.Pairs, row)
	}
	for k, s := range c.findings {
		rep.Findings = append(rep.Findings, s.unique(k))
	}
	for u := range c.notRead {
		if !c.scanned[u.Tag] {
			c.unscanned[u] = true
		}
	}
	for u := range c.unscannedLines {
		rep.UnscannedLines = append(rep.UnscannedLines, u)
	}
	slices.SortFunc(rep.UnscannedLines, func(a, b unscannedLine) int {
		return cmp.Or(cmp.Compare(a.FromTag, b.FromTag), cmp.Compare(a.ToTag, b.ToTag), cmp.Compare(a.Line, b.Line))
	})
	slices.SortFunc(rep.Findings, func(a, b uniqueFinding) int {
		return cmp.Or(cmp.Compare(a.Class, b.Class), cmp.Compare(a.Location, b.Location), cmp.Compare(a.Path, b.Path))
	})
	for u := range c.unscanned {
		rep.Unscanned = append(rep.Unscanned, u)
	}
	slices.SortFunc(rep.Unscanned, func(a, b unscannedTag) int {
		return cmp.Or(cmp.Compare(a.Tag, b.Tag), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Problem, b.Problem))
	})
	slices.SortFunc(rep.Pairs, func(a, b findingsPairRow) int {
		return cmp.Or(cmp.Compare(a.FromTag, b.FromTag), cmp.Compare(a.ToTag, b.ToTag))
	})
	return rep, nil
}

// readManifestBounded reads dir/manifest.json: a regular file of at most
// maxManifestBytes.
func readManifestBounded(dir string) ([]byte, error) {
	path := filepath.Join(dir, extract.FileManifest)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxManifestBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxManifestBytes)
	}
	return raw, nil
}

func cmdFindings(args []string, stdout io.Writer) (int, error) {
	f := flag.NewFlagSet("extract findings", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var runDir string
	f.StringVar(&runDir, "out", "", "run output directory (from extract run)")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || runDir == "" {
		return 2, errors.New("command rejected\n" + usage)
	}
	raw, err := readManifestBounded(runDir)
	if err != nil {
		return 2, err
	}
	rep, err := findingsOf(raw)
	if err != nil {
		return 2, fmt.Errorf("findings: %w", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return 2, err
	}
	if _, err := stdout.Write(buf.Bytes()); err != nil {
		return 2, err
	}
	return 0, nil
}
