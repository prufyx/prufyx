// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// Schema names the JSON output.
const Schema = "prufyx.io/expiry-ledger/v1"

// Item states.
const (
	StateOK                = "ok"
	StateDueSoon           = "due-soon"
	StateExpired           = "expired"
	StateNoEndDate         = "no-end-date-found"
	StateUnreadable        = "unreadable"
	StateNotReadable       = "not-readable-from-checkout"
	StateNotYetBuilt       = "not-yet-built"
	maxSourceBytes   int64 = 256 << 20
)

// Item kinds.
const (
	KindRuleEvidence    = "rule-evidence"
	KindLineAttestation = "line-attestation"
	KindServedAPI       = "served-api-evidence"
	KindPathPolicy      = "path-policy-evidence"
	KindApprovalKey     = "approval-key"
	KindTUFRoot         = "tuf-root"
	KindTUFRole         = "tuf-role"
	KindPolicyBundle    = "policy-bundle"
	KindToken           = "token"
)

// Relative source paths inside a checkout (the cli directory is the root's
// child).
const (
	cncfRulesFile    = "cli/internal/cncfcheck/data/rules.json"
	projectRulesFile = "cli/internal/projectcheck/data/rules.json"
	approvalKeysFile = "cli/knowledge/trust/web-approval-keys.json"
	tufRootFile      = "cli/internal/knowledgepin/root.json"
)

// Item is one ledger row. Evidence rows are grouped per ISO week of the end
// date: Count is the number of records, ID the week, EarliestID the record
// that ends first.
type Item struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	Ends       string `json:"ends,omitempty"`
	DaysLeft   *int   `json:"daysLeft,omitempty"`
	Source     string `json:"source"`
	State      string `json:"state"`
	Count      int    `json:"count,omitempty"`
	EarliestID string `json:"earliestId,omitempty"`
}

// Summary counts rows (table lines) and records (rules, attestations, keys,
// tokens; a week group of 40 rules is 1 row and 40 records). ByKind and
// ByState count records, each by its own state. Map keys are sorted by the
// JSON encoder, so the bytes are stable.
type Summary struct {
	Rows    int            `json:"rows"`
	Records int            `json:"records"`
	ByKind  map[string]int `json:"byKind"`
	ByState map[string]int `json:"byState"`
}

// Ledger is the JSON document.
type Ledger struct {
	Schema      string  `json:"schema"`
	RunAt       string  `json:"runAt"`
	HorizonDays int     `json:"horizonDays"`
	Items       []Item  `json:"items"`
	Summary     Summary `json:"summary"`
}

// Token is a token with a known end date, configured by the caller.
type Token struct {
	Name string
	End  string
}

// Options configure one run.
type Options struct {
	Root        string
	Now         time.Time
	HorizonDays int
	Tokens      []Token
}

// Build reads the sources under opts.Root and returns the ledger. It opens
// files for reading only and never fails on a bad record: the record becomes
// an unreadable row.
func Build(opts Options) Ledger {
	now := opts.Now.UTC()
	b := &builder{now: now, horizon: opts.HorizonDays}
	root := opts.Root

	b.rulesFile(root, cncfRulesFile, true)
	b.rulesFile(root, projectRulesFile, false)
	b.approvalKeys(root)
	b.tufRoot(root)
	for _, role := range []string{"timestamp", "snapshot", "targets"} {
		b.count(KindTUFRole, StateNotReadable)
		b.items = append(b.items, Item{
			Kind: KindTUFRole, ID: role,
			Source: "published feed metadata (" + role + " expires), generated at publish time",
			State:  StateNotReadable,
		})
	}
	b.count(KindPolicyBundle, StateNotYetBuilt)
	b.items = append(b.items, Item{
		Kind: KindPolicyBundle, ID: "policy-bundle",
		Source: "signed policy bundle (not built yet)", State: StateNotYetBuilt,
	})
	for _, t := range opts.Tokens {
		b.token(t)
	}

	items := b.finish()
	led := Ledger{
		Schema:      Schema,
		RunAt:       now.Format(time.RFC3339),
		HorizonDays: opts.HorizonDays,
		Items:       items,
		Summary:     Summary{Rows: len(items), Records: b.records, ByKind: b.recKind, ByState: b.recState},
	}
	return led
}

type group struct {
	kind, source string
	week         string
	count        int
	earliest     time.Time
	earliestID   string
	state        string
}

type builder struct {
	now     time.Time
	horizon int
	items   []Item
	groups  map[string]*group

	records  int
	recKind  map[string]int
	recState map[string]int
}

// count records one record of a kind in a state.
func (b *builder) count(kind, state string) {
	if b.recKind == nil {
		b.recKind, b.recState = map[string]int{}, map[string]int{}
	}
	b.records++
	b.recKind[kind]++
	b.recState[state]++
}

func (b *builder) unreadable(kind, id, source string) {
	b.count(kind, StateUnreadable)
	b.items = append(b.items, Item{Kind: kind, ID: id, Source: source, State: StateUnreadable})
}

func (b *builder) noEnd(kind, id, source string) {
	b.count(kind, StateNoEndDate)
	b.items = append(b.items, Item{Kind: kind, ID: id, Source: source, State: StateNoEndDate})
}

// classify returns the calendar days left (UTC dates) and the state of an
// end instant. An item is expired at or after its end instant, as the
// engine treats validUntil.
func (b *builder) classify(end time.Time) (int, string) {
	days := int(dayStart(end).Sub(dayStart(b.now)) / (24 * time.Hour))
	switch {
	case !b.now.Before(end):
		return days, StateExpired
	case days <= b.horizon:
		return days, StateDueSoon
	}
	return days, StateOK
}

func dayStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// single adds one ungrouped row.
func (b *builder) single(kind, id, source string, end time.Time) {
	days, state := b.classify(end)
	d := days
	b.count(kind, state)
	b.items = append(b.items, Item{
		Kind: kind, ID: id, Ends: end.UTC().Format("2006-01-02"), DaysLeft: &d,
		Source: source, State: state, Count: 1,
	})
}

// grouped adds one record to the per-ISO-week row of its kind and source. The
// state of the row is the state of its earliest record; a record that ends
// at the same instant keeps the lexically smaller id.
func (b *builder) grouped(kind, source, id string, end time.Time, forcedExpired bool) {
	end = end.UTC()
	year, week := end.ISOWeek()
	wk := fmt.Sprintf("%04d-W%02d", year, week)
	key := kind + "\x00" + source + "\x00" + wk
	if b.groups == nil {
		b.groups = map[string]*group{}
	}
	g, ok := b.groups[key]
	if !ok {
		g = &group{kind: kind, source: source, week: wk}
		b.groups[key] = g
	}
	g.count++
	_, own := b.classify(end)
	if forcedExpired {
		own = StateExpired
	}
	b.count(kind, own)
	if g.count == 1 || end.Before(g.earliest) || (end.Equal(g.earliest) && id < g.earliestID) {
		g.earliest = end
		g.earliestID = id
		_, g.state = b.classify(end)
		if forcedExpired {
			g.state = StateExpired
		}
	}
}

func (b *builder) finish() []Item {
	for _, g := range b.groups {
		days, _ := b.classify(g.earliest)
		d := days
		b.items = append(b.items, Item{
			Kind: g.kind, ID: g.week, Ends: g.earliest.Format("2006-01-02"), DaysLeft: &d,
			Source: g.source, State: g.state, Count: g.count, EarliestID: g.earliestID,
		})
	}
	b.groups = nil
	sort.SliceStable(b.items, func(i, j int) bool {
		a, c := b.items[i], b.items[j]
		if (a.Ends == "") != (c.Ends == "") {
			return a.Ends != ""
		}
		if a.Ends != c.Ends {
			return a.Ends < c.Ends
		}
		if a.Kind != c.Kind {
			return a.Kind < c.Kind
		}
		if a.ID != c.ID {
			return a.ID < c.ID
		}
		return a.Source < c.Source
	})
	return b.items
}

func readSource(root, rel string) ([]byte, error) {
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSourceBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSourceBytes {
		return nil, fmt.Errorf("source larger than %d bytes", maxSourceBytes)
	}
	return data, nil
}

type validBox struct {
	ValidUntil json.RawMessage `json:"validUntil"`
}

// endOf extracts a strict UTC end time from raw evidence JSON.
// ok=false with err=nil means no end date.
func endOf(evidence json.RawMessage) (end time.Time, ok bool, err error) {
	if len(evidence) == 0 || string(evidence) == "null" {
		return time.Time{}, false, nil
	}
	var v validBox
	if err := json.Unmarshal(evidence, &v); err != nil {
		return time.Time{}, false, err
	}
	if len(v.ValidUntil) == 0 || string(v.ValidUntil) == "null" {
		return time.Time{}, false, nil
	}
	var s string
	if err := json.Unmarshal(v.ValidUntil, &s); err != nil {
		return time.Time{}, false, err
	}
	end, err = constraintengine.ParseUTC(s)
	if err != nil {
		return time.Time{}, false, err
	}
	return end, true, nil
}

func (b *builder) rulesFile(root, rel string, cncf bool) {
	data, err := readSource(root, rel)
	if err != nil {
		b.unreadable(KindRuleEvidence, rel, rel)
		return
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		b.unreadable(KindRuleEvidence, rel, rel)
		return
	}
	b.entries(doc["entries"], rel)
	if cncf {
		b.lineAttestations(doc["lineAttestations"], rel)
		b.evidenceList(doc["servedAPIs"], rel, "servedAPIs", KindServedAPI)
		b.evidenceList(doc["pathPolicies"], rel, "pathPolicies", KindPathPolicy)
	}
}

func rawList(raw json.RawMessage) ([]json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (b *builder) entries(raw json.RawMessage, rel string) {
	src := rel + "#entries[].rule.evidence.validUntil"
	list, err := rawList(raw)
	if err != nil {
		b.unreadable(KindRuleEvidence, rel+"#entries", src)
		return
	}
	for i, e := range list {
		idx := fmt.Sprintf("%s#entries[%d]", rel, i)
		var entry struct {
			Rule struct {
				ID       string          `json:"id"`
				Evidence json.RawMessage `json:"evidence"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(e, &entry); err != nil {
			b.unreadable(KindRuleEvidence, idx, src)
			continue
		}
		id := entry.Rule.ID
		if id == "" {
			b.unreadable(KindRuleEvidence, idx, src)
			continue
		}
		end, ok, err := endOf(entry.Rule.Evidence)
		switch {
		case err != nil:
			b.unreadable(KindRuleEvidence, id, src)
		case !ok:
			b.noEnd(KindRuleEvidence, id, src)
		default:
			b.grouped(KindRuleEvidence, src, id, end, false)
		}
	}
}

func (b *builder) lineAttestations(raw json.RawMessage, rel string) {
	src := rel + "#lineAttestations[].evidence.validUntil"
	list, err := rawList(raw)
	if err != nil {
		b.unreadable(KindLineAttestation, rel+"#lineAttestations", src)
		return
	}
	for i, e := range list {
		idx := fmt.Sprintf("%s#lineAttestations[%d]", rel, i)
		var att lineattest.LineAttestation
		if err := json.Unmarshal(e, &att); err != nil {
			b.unreadable(KindLineAttestation, idx, src)
			continue
		}
		id := att.Key().String()
		if strings.TrimSpace(id) == "" {
			id = idx
		}
		if att.Evidence.ValidUntil == "" {
			b.noEnd(KindLineAttestation, id, src)
			continue
		}
		end, err := constraintengine.ParseUTC(att.Evidence.ValidUntil)
		if err != nil {
			b.unreadable(KindLineAttestation, id, src)
			continue
		}
		reviewed, err := constraintengine.ParseUTC(att.Evidence.ReviewedAt)
		if err != nil {
			b.unreadable(KindLineAttestation, id, src)
			continue
		}
		// A window the line attestation rules refuse (end not after the
		// review, or longer than MaxWindow) is a record the engine would not
		// accept: list it as unreadable. A review dated after the run clock
		// (clock_before_review) is not flagged in v1; its end date is listed
		// as read.
		if !end.After(reviewed) || end.Sub(reviewed) > lineattest.MaxWindow {
			b.unreadable(KindLineAttestation, id, src)
			continue
		}
		stale := att.Freshness(b.now) == lineattest.FreshnessStale
		b.grouped(KindLineAttestation, src, id, end, stale)
	}
}

// evidenceList reads a list of records whose evidence carries validUntil
// (served API lists, path policies).
func (b *builder) evidenceList(raw json.RawMessage, rel, field, kind string) {
	src := rel + "#" + field + "[].evidence.validUntil"
	list, err := rawList(raw)
	if err != nil {
		b.unreadable(kind, rel+"#"+field, src)
		return
	}
	for i, e := range list {
		idx := fmt.Sprintf("%s#%s[%d]", rel, field, i)
		var rec struct {
			Component string          `json:"component"`
			Line      string          `json:"line"`
			Policy    string          `json:"policy"`
			Evidence  json.RawMessage `json:"evidence"`
		}
		if err := json.Unmarshal(e, &rec); err != nil {
			b.unreadable(kind, idx, src)
			continue
		}
		id := strings.TrimSpace(rec.Component + " " + rec.Line + " " + rec.Policy)
		if id == "" {
			id = idx
		}
		end, ok, err := endOf(rec.Evidence)
		switch {
		case err != nil:
			b.unreadable(kind, id, src)
		case !ok:
			b.noEnd(kind, id, src)
		default:
			b.grouped(kind, src, id, end, false)
		}
	}
}

// parseRFC3339 reads the caller-given times (--now, --token), which may carry
// an offset. Times read from files use the strict UTC parser of the engine.
func parseRFC3339(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func (b *builder) approvalKeys(root string) {
	src := approvalKeysFile + "#keys[].notAfter"
	data, err := readSource(root, approvalKeysFile)
	if err != nil {
		b.unreadable(KindApprovalKey, approvalKeysFile, src)
		return
	}
	var doc struct {
		Keys json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		b.unreadable(KindApprovalKey, approvalKeysFile, src)
		return
	}
	list, err := rawList(doc.Keys)
	if err != nil {
		b.unreadable(KindApprovalKey, approvalKeysFile, src)
		return
	}
	for i, k := range list {
		idx := fmt.Sprintf("%s#keys[%d]", approvalKeysFile, i)
		var key struct {
			KeyID    string          `json:"keyId"`
			NotAfter json.RawMessage `json:"notAfter"`
		}
		if err := json.Unmarshal(k, &key); err != nil || key.KeyID == "" {
			b.unreadable(KindApprovalKey, idx, src)
			continue
		}
		if len(key.NotAfter) == 0 || string(key.NotAfter) == "null" {
			b.noEnd(KindApprovalKey, key.KeyID, src)
			continue
		}
		var s string
		if err := json.Unmarshal(key.NotAfter, &s); err != nil {
			b.unreadable(KindApprovalKey, key.KeyID, src)
			continue
		}
		end, err := constraintengine.ParseUTC(s)
		if err != nil {
			b.unreadable(KindApprovalKey, key.KeyID, src)
			continue
		}
		b.single(KindApprovalKey, key.KeyID, src, end)
	}
}

func (b *builder) tufRoot(root string) {
	src := tufRootFile + "#signed.expires"
	data, err := readSource(root, tufRootFile)
	if err != nil {
		b.unreadable(KindTUFRoot, "root", src)
		return
	}
	var doc struct {
		Signed struct {
			Expires json.RawMessage `json:"expires"`
		} `json:"signed"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		b.unreadable(KindTUFRoot, "root", src)
		return
	}
	if len(doc.Signed.Expires) == 0 || string(doc.Signed.Expires) == "null" {
		b.noEnd(KindTUFRoot, "root", src)
		return
	}
	var s string
	if err := json.Unmarshal(doc.Signed.Expires, &s); err != nil {
		b.unreadable(KindTUFRoot, "root", src)
		return
	}
	end, err := constraintengine.ParseUTC(s)
	if err != nil {
		b.unreadable(KindTUFRoot, "root", src)
		return
	}
	b.single(KindTUFRoot, "root", src, end)
}

func (b *builder) token(t Token) {
	src := "--token " + t.Name
	end, err := parseRFC3339(t.End)
	if err != nil {
		b.unreadable(KindToken, t.Name, src)
		return
	}
	b.single(KindToken, t.Name, src, end)
}
