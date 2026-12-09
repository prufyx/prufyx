// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// A project no registered family covers; the fixtures declare its pairs.
const noFam = "nofam-demo"

var declBatch = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

func classRow(project, class string) string {
	return fmt.Sprintf(`{"project":%q,"class":%q,"evidence":{"linkClass":"upstream-docs","url":"https://example.org/%s/docs"}}`, project, class, project)
}

func classJSON(rows ...string) []byte {
	return []byte(`{"schema":"` + ProjectClassSchema + `","rows":[` + strings.Join(rows, ",") + `]}`)
}

func noFamLines(t *testing.T) []byte {
	t.Helper()
	raw, err := MarshalLines(LinesFile{Schema: LinesSchema, CapturedOn: allCaptured, Projects: map[string]ProjectLines{
		noFam:        {Lines: []string{"1.0", "1.1", "1.2", "1.3", "1.4", "1.5"}},
		"kubernetes": {Lines: []string{"1.25", "1.26", "1.27"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func regen(t *testing.T, class, linesRaw []byte) []byte {
	t.Helper()
	out, err := RegenerateDeclared(class, linesRaw, nil, declBatch)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func computeWith(t *testing.T, linesRaw, class, declared []byte, now time.Time, all bool) Report {
	t.Helper()
	r, err := Compute(Input{Pack: pack(nil, nil), Lines: linesRaw, Now: now, All: all, ProjectClass: class, Declared: declared})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func rowForms(t *testing.T, r Report, project string) FormsRow {
	t.Helper()
	tab, err := FormsOf(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkFormsSum(tab); err != nil {
		t.Fatal(err)
	}
	for _, row := range tab.Rows {
		if row.Project == project {
			return row
		}
	}
	t.Fatalf("no forms row for %s", project)
	return FormsRow{}
}

// The U form: a declaration derived from a committed class row makes each
// pair of a no-family project U, in both windows, and never touches its
// status. Removing the source, editing the record, letting it lapse or
// dating it after the clock makes the pair G again.
func TestDeclaredUnknownForm(t *testing.T) {
	linesRaw := noFamLines(t)
	class := classJSON(classRow(noFam, ClassSpecification))
	declared := regen(t, class, linesRaw)
	now := declBatch.Add(7 * 24 * time.Hour)

	for _, all := range []bool{false, true} {
		r := computeWith(t, linesRaw, class, declared, now, all)
		row := rowForms(t, r, noFam)
		if row.U != 5 || row.G != 0 || row.Pairs != 5 {
			t.Fatalf("all=%v: row %+v, want U 5 of 5", all, row)
		}
		if row.UReason != ReasonNoFamilySpecification+" (next: "+ActionChangelogRow+")" {
			t.Fatalf("U reason %q", row.UReason)
		}
		for _, p := range r.Projects {
			for _, pr := range p.Pairs {
				if pr.Declared != nil && pr.Status != StatusG {
					t.Fatalf("a declared pair has status %s", pr.Status)
				}
			}
		}
		if r.Fleet.A+r.Fleet.B != 0 {
			t.Fatal("a declaration decided something")
		}
		if all && (r.Declared == nil || r.Declared.Records != 5 || r.Declared.Unverified != 0) {
			t.Fatalf("declared info %+v", r.Declared)
		}
	}

	// The source removed: the regeneration differs (the check fails) and
	// every pair is G.
	empty := classJSON()
	if bytes.Equal(regen(t, empty, linesRaw), declared) {
		t.Fatal("removing the class row left the regeneration unchanged")
	}
	for _, all := range []bool{false, true} {
		r := computeWith(t, linesRaw, empty, declared, now, all)
		if row := rowForms(t, r, noFam); row.U != 0 || row.G != 5 {
			t.Fatalf("all=%v: without its source: %+v", all, row)
		}
		if all && r.Declared.Unverified != 5 {
			t.Fatalf("unverified = %d, want 5", r.Declared.Unverified)
		}
	}

	// Another class for the project: the digest and the reason no longer
	// match the records.
	other := classJSON(classRow(noFam, ClassCLIOrLibrary))
	if row := rowForms(t, computeWith(t, linesRaw, other, declared, now, false), noFam); row.U != 0 {
		t.Fatalf("records of another class row counted: %+v", row)
	}

	// A dangling digest on one record: that pair is G, the regeneration
	// differs.
	var f DeclaredFile
	if err := json.Unmarshal(declared, &f); err != nil {
		t.Fatal(err)
	}
	dangling := bytes.Replace(declared, []byte(f.Declarations[0].Source.Digest), []byte("sha256:"+strings.Repeat("a", 64)), 1)
	if row := rowForms(t, computeWith(t, linesRaw, class, dangling, now, false), noFam); row.U != 4 || row.G != 1 {
		t.Fatalf("dangling digest: %+v", row)
	}

	// A hand edit to another allowed action: it decodes, but it is not what
	// the source derives.
	edited := bytes.Replace(declared, []byte(`"nextAction": "changelog-row"`), []byte(`"nextAction": "customer-runner"`), 1)
	if _, err := ParseDeclared(edited); err != nil {
		t.Fatalf("the edited file does not decode: %v", err)
	}
	if row := rowForms(t, computeWith(t, linesRaw, class, edited, now, false), noFam); row.U != 4 || row.G != 1 {
		t.Fatalf("hand-edited action: %+v", row)
	}
	if bytes.Equal(regen(t, class, linesRaw), edited) {
		t.Fatal("the hand edit matches the regeneration")
	}

	// Expiry on an injected clock: records lapse 90, 83, 76, 69, 62 days
	// after the batch (a batch this small spreads over 55 to 90 days). At
	// +70 days only the first is beyond the horizon.
	late := declBatch.Add(70 * 24 * time.Hour)
	if row := rowForms(t, computeWith(t, linesRaw, class, declared, late, false), noFam); row.U != 1 || row.G != 4 {
		t.Fatalf("at +70 days: %+v, want U 1 G 4", row)
	}
	if row := rowForms(t, computeWith(t, linesRaw, class, declared, declBatch.Add(91*24*time.Hour), false), noFam); row.U != 0 {
		t.Fatalf("after every validUntil: %+v", row)
	}
	// A declaration dated after the evaluation clock is not in force.
	if row := rowForms(t, computeWith(t, linesRaw, class, declared, declBatch.Add(-time.Hour), false), noFam); row.U != 0 {
		t.Fatalf("before declaredAt: %+v", row)
	}
}

// The generated validUntil spread: never beyond 90 days, never inside 41
// days, 55 to 90 days for a batch of up to 60, and no ISO week over the
// week cap, for any batch size and any batch weekday.
func TestDeclaredStagger(t *testing.T) {
	for n := 1; n <= 3000; n++ {
		k := staggerSteps(n)
		if n <= 60 && k != minStaggerSteps {
			t.Fatalf("n=%d: %d steps, want %d (55 to 90 days)", n, k, minStaggerSteps)
		}
		if low := 90 - 7*(k-1); low < 41 || low <= 14 {
			t.Fatalf("n=%d: earliest lapse %d days", n, low)
		}
		for wd := 0; wd < 7; wd++ {
			at := declBatch.Add(time.Duration(wd) * 24 * time.Hour)
			perWeek := map[string]int{}
			for i := 0; i < n; i++ {
				y, w := at.Add(time.Duration(90-7*(i%k)) * 24 * time.Hour).ISOWeek()
				perWeek[fmt.Sprint(y, w)]++
			}
			for wk, c := range perWeek {
				if c > weekCap(n) {
					t.Fatalf("n=%d: %d lapses in week %s, cap %d", n, c, wk, weekCap(n))
				}
			}
		}
	}
	// The generator uses it: a six-line project lapses 90 down to 62 days.
	linesRaw := noFamLines(t)
	var f DeclaredFile
	if err := json.Unmarshal(regen(t, classJSON(classRow(noFam, ClassSpecification)), linesRaw), &f); err != nil {
		t.Fatal(err)
	}
	for i, d := range f.Declarations {
		until, err := time.Parse(time.RFC3339, d.ValidUntil)
		if err != nil {
			t.Fatal(err)
		}
		if days := int(until.Sub(declBatch).Hours() / 24); days != 90-7*i || days < 55 {
			t.Fatalf("record %d lapses after %d days", i, days)
		}
	}
}

// A v1 record has no machine source: it decodes, but its pair stays G in
// both windows.
func TestDeclaredV1RecordIsNoStatement(t *testing.T) {
	file, err := MarshalLines(LinesFile{Schema: LinesSchema, CapturedOn: allCaptured, Projects: map[string]ProjectLines{"kubernetes": {Lines: []string{"1.19", "1.20", "1.21"}}}})
	if err != nil {
		t.Fatal(err)
	}
	v1 := declJSON(declRecord("kubernetes", lineattest.FamilyKubernetesRemovedServedGVK, "1.20", "1.21", ReasonScanNotClean, "2026-12-15T00:00:00Z"))
	if _, err := ParseDeclared([]byte(v1)); err != nil {
		t.Fatalf("a v1 file no longer reads: %v", err)
	}
	for _, all := range []bool{false, true} {
		r := computeWith(t, file, nil, []byte(v1), allNow, all)
		if row := rowForms(t, r, "kubernetes"); row.U != 0 || row.G != 2 {
			t.Fatalf("all=%v: v1 record: %+v", all, row)
		}
	}
}

func v2File(records ...string) string {
	return `{"schema":"` + DeclaredSchemaV2 + `","generatedAt":"2026-10-01T00:00:00Z","declarations":[` + strings.Join(records, ",") + `]}`
}

func v2Record(project, family, from, to, reason, action, kind, digest, declaredAt, until string) string {
	return fmt.Sprintf(`{"project":%q,"family":%q,"from":%q,"to":%q,"reason":%q,"nextAction":%q,"source":{"kind":%q,"digest":%q},"declaredAt":%q,"validUntil":%q}`,
		project, family, from, to, reason, action, kind, digest, declaredAt, until)
}

func TestParseDeclaredV2(t *testing.T) {
	dig := "sha256:" + strings.Repeat("b", 64)
	at, until := "2026-10-01T00:00:00Z", "2026-12-15T00:00:00Z"
	rec := func(mut func(m map[string]string)) string {
		m := map[string]string{"project": noFam, "family": "", "from": "1.0", "to": "1.1", "reason": ReasonNoFamilySpecification, "action": ActionChangelogRow, "kind": SourceKindProjectClass, "digest": dig, "at": at, "until": until}
		if mut != nil {
			mut(m)
		}
		return v2Record(m["project"], m["family"], m["from"], m["to"], m["reason"], m["action"], m["kind"], m["digest"], m["at"], m["until"])
	}
	if _, err := ParseDeclared([]byte(v2File(rec(nil)))); err != nil {
		t.Fatalf("valid v2 record refused: %v", err)
	}
	bad := map[string]string{
		"note member":                       strings.Replace(v2File(rec(nil)), `"declaredAt"`, `"note":"x","declaredAt"`, 1),
		"no generatedAt":                    strings.Replace(v2File(rec(nil)), `"generatedAt":"2026-10-01T00:00:00Z",`, "", 1),
		"unknown source kind":               v2File(rec(func(m map[string]string) { m["kind"] = "factory-stop-code" })),
		"private source kind":               v2File(rec(func(m map[string]string) { m["kind"] = "ledger-row" })),
		"action not allowed for the reason": v2File(rec(func(m map[string]string) { m["action"] = ActionOnboardCRDTarget })),
		"frozen action without tag-deleted": v2File(rec(func(m map[string]string) { m["action"] = ActionNoneUpstreamFrozen })),
		"reason outside the closed list":    v2File(rec(func(m map[string]string) { m["reason"] = "no-family:other" })),
		"reason the kind cannot carry": v2File(rec(func(m map[string]string) {
			m["reason"], m["action"], m["family"], m["project"] = ReasonScanNotClean, ActionExtractorWorkItem, lineattest.FamilyKubernetesRemovedServedGVK, "kubernetes"
		})),
		"no-family reason on a family project": v2File(rec(func(m map[string]string) { m["project"] = "kubernetes"; m["from"], m["to"] = "1.20", "1.21" })),
		"no-family reason naming a family":     v2File(rec(func(m map[string]string) { m["family"] = lineattest.FamilyKubernetesRemovedServedGVK })),
		"bad digest":                           v2File(rec(func(m map[string]string) { m["digest"] = "sha256:abc" })),
		"declaredAt after generatedAt":         v2File(rec(func(m map[string]string) { m["at"] = "2026-10-02T00:00:00Z" })),
		"window over 90 days":                  v2File(rec(func(m map[string]string) { m["until"] = "2027-01-15T00:00:00Z" })),
		"duplicate":                            v2File(rec(nil), rec(nil)),
		"v1 schema with v2 members":            strings.Replace(v2File(rec(nil)), DeclaredSchemaV2, DeclaredSchema, 1),
		"unknown schema":                       strings.Replace(v2File(rec(nil)), DeclaredSchemaV2, "prufyx.io/coverage-declared-unknown/v3", 1),
	}
	for name, raw := range bad {
		if _, err := ParseDeclared([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// The week cap: at most max(10, 15%) records lapse in one ISO week.
	var recs []string
	for i := 0; i < 11; i++ {
		from, to := fmt.Sprintf("1.%d", i), fmt.Sprintf("1.%d", i+1)
		recs = append(recs, rec(func(m map[string]string) { m["from"], m["to"] = from, to }))
	}
	if _, err := ParseDeclared([]byte(v2File(recs[:10]...))); err != nil {
		t.Fatalf("10 records in one week refused: %v", err)
	}
	if _, err := ParseDeclared([]byte(v2File(recs...))); err == nil {
		t.Fatal("11 records lapsing in one week accepted")
	}
}

func TestParseProjectClass(t *testing.T) {
	if f, err := ParseProjectClass(EmbeddedProjectClass()); err != nil || len(f.Rows) != 0 {
		t.Fatalf("the shipped class table: %v (rows %d); rows arrive in a reviewed data change", err, len(f.Rows))
	}
	if _, err := ParseProjectClass(classJSON(classRow(noFam, ClassNodeRuntime))); err != nil {
		t.Fatalf("valid row refused: %v", err)
	}
	withURL := func(u string) []byte {
		return classJSON(fmt.Sprintf(`{"project":%q,"class":"specification","evidence":{"linkClass":"upstream-docs","url":%q}}`, noFam, u))
	}
	bad := map[string][]byte{
		"unknown class":      classJSON(classRow(noFam, "operator")),
		"unknown link class": bytes.Replace(classJSON(classRow(noFam, ClassNodeRuntime)), []byte("upstream-docs"), []byte("blog"), 1),
		"http":               withURL("http://example.org/a"),
		"ip host":            withURL("https://10.0.0.1/a"),
		"credentials":        withURL("https://user:pw@example.org/a"),
		"query":              withURL("https://example.org/a?x=1"),
		"fragment":           withURL("https://example.org/a#b"),
		"port":               withURL("https://example.org:8443/a"),
		"single label host":  withURL("https://intranet/a"),
		"family project":     classJSON(classRow("kubernetes", ClassNodeRuntime)),
		"unsorted":           classJSON(classRow("zz-demo", ClassNodeRuntime), classRow(noFam, ClassNodeRuntime)),
		"duplicate":          classJSON(classRow(noFam, ClassNodeRuntime), classRow(noFam, ClassNodeRuntime)),
		"unknown member":     bytes.Replace(classJSON(classRow(noFam, ClassNodeRuntime)), []byte(`"class"`), []byte(`"note":"x","class"`), 1),
		"null rows":          []byte(`{"schema":"` + ProjectClassSchema + `"}`),
		"unknown schema":     []byte(`{"schema":"x","rows":[]}`),
	}
	for name, raw := range bad {
		if _, err := ParseProjectClass(raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A class row for a project without lines cannot be regenerated.
	if _, err := RegenerateDeclared(classJSON(classRow("not-in-snapshot", ClassNodeRuntime)), noFamLines(t), nil, declBatch); err == nil {
		t.Fatal("a class row without lines regenerated")
	}
}

// A declared mark only ever sits on a plain G pair.
func TestDeclaredMarkFailsClosed(t *testing.T) {
	m := &DeclaredMark{Reason: ReasonNoFamilySpecification, NextAction: ActionChangelogRow}
	for name, p := range map[string]Pair{
		"on A":                  {From: "1", To: "2", Status: StatusA, Declared: m},
		"on B":                  {From: "1", To: "2", Status: StatusB, Declared: m},
		"on S":                  {From: "1", To: "2", Status: StatusS, Declared: m},
		"with a changelog mark": {From: "1", To: "2", Status: StatusG, Changelog: true, Declared: m},
		"without a reason":      {From: "1", To: "2", Status: StatusG, Declared: &DeclaredMark{NextAction: ActionChangelogRow}},
	} {
		if f, err := FormOf(p); err == nil {
			t.Errorf("%s: classified as %q", name, f)
		}
	}
	if f, err := FormOf(Pair{From: "1", To: "2", Status: StatusG, Declared: m}); err != nil || f != "u" {
		t.Fatalf("plain declared pair: %q %v", f, err)
	}
	bad := FormsTable{Rows: []FormsRow{{Project: "x", Pairs: 3, Forms: Forms{AB: 1, U: 1}}}}
	if err := checkFormsSum(bad); err == nil {
		t.Fatal("a row that does not add up passed")
	}
	if err := checkFormsSum(FormsTable{Fleet: FormsGroup{Pairs: 2, Forms: Forms{G: 1}}}); err == nil {
		t.Fatal("a group that does not add up passed")
	}
}

// A verified declaration never lowers evidence: on a no-family project whose
// first pair is listed (L) and whose second pair has an exact-pair rule (S),
// the pairs stay L and S and carry no declared mark. Without the rule and the
// list the same declarations make both pairs U, so they are verified.
func TestVerifiedDeclarationKeepsSAndL(t *testing.T) {
	linesRaw := []byte(fmt.Sprintf(`{"schema":%q,"projects":{%q:{"lines":["1.8","1.9","1.10"],"releases":{"1.8":["1.8.0"],"1.9":["1.9.0","1.9.1"],"1.10":["1.10.0"]}}}}`, LinesSchema, noFam))
	if len(registrations(noFam)) != 0 {
		t.Fatal("setup: the project has a family registration")
	}
	class := classJSON(classRow(noFam, ClassSpecification))
	declared := regen(t, class, linesRaw)
	rule := strings.Replace(relnotesSetRule("n.r", "1.9.0", "1.10.0", ""), `"project":"prometheus"`, fmt.Sprintf(`"project":%q`, noFam), 1)
	members := map[string]string{noFam: listedComp}
	now := declBatch.Add(7 * 24 * time.Hour)
	run := func(rules, atts []string) Report {
		t.Helper()
		r, err := Compute(Input{Pack: pack(rules, atts), Lines: linesRaw, Now: now, ProjectClass: class, Declared: declared, ChangelogTargetComponents: members})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	if row := rowForms(t, run(nil, nil), noFam); row.U != 2 || row.Pairs != 2 {
		t.Fatalf("setup: without evidence the declarations give %+v, want U 2", row)
	}
	r := run([]string{rule}, []string{listedAttJSON(listedComp, "1.9.0", "1.9.1")})
	var pairs []Pair
	for _, p := range r.Projects {
		if p.Project == noFam {
			pairs = p.Pairs
		}
	}
	if len(pairs) != 2 {
		t.Fatalf("pairs %+v", pairs)
	}
	if p := pairs[0]; p.Status != StatusG || !p.Changelog || p.Declared != nil {
		t.Fatalf("listed pair: %+v", p)
	}
	if p := pairs[1]; p.Status != StatusS || p.Declared != nil {
		t.Fatalf("exact-pair pair: %+v", p)
	}
	if row := rowForms(t, r, noFam); row.L != 1 || row.S != 1 || row.U != 0 || row.G != 0 {
		t.Fatalf("row %+v, want L 1 S 1 U 0", row)
	}
}

// The regeneration check of the shipped file: it equals the regeneration
// from the committed public sources (the class table and the pinned
// snapshot with its additions) at its own generatedAt, and no record falls
// inside the expiry horizon at the report time recorded in the generated
// counts file.
func TestEmbeddedDeclaredMatchesRegeneration(t *testing.T) {
	const pkg = "cli/internal/maintainer/coveragereport/"
	for path, embedded := range map[string][]byte{DeclaredPath: EmbeddedDeclared(), ProjectClassPath: EmbeddedProjectClass(), CohortPath: embeddedCohort} {
		if !bytes.Equal(read(t, strings.TrimPrefix(path, pkg)), embedded) {
			t.Fatalf("%s is not the embedded file", path)
		}
	}
	f, err := ParseDeclared(EmbeddedDeclared())
	if err != nil {
		t.Fatal(err)
	}
	if f.Schema != DeclaredSchemaV2 {
		t.Fatal("the shipped declared file must be v2: a v1 record is no statement")
	}
	at, err := time.Parse(time.RFC3339, f.GeneratedAt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RegenerateDeclared(EmbeddedProjectClass(), read(t, strings.TrimPrefix(PinnedLinesPath, pkg)), read(t, strings.TrimPrefix(PinnedAdditionsPath, pkg)), at)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, EmbeddedDeclared()) {
		t.Fatalf("%s differs from its regeneration from the committed sources; regenerate it, never edit it by hand", DeclaredPath)
	}
	var counts struct {
		Report struct {
			Now string `json:"now"`
		} `json:"report"`
	}
	if err := json.Unmarshal(read(t, "../../../docs/generated/coverage-counts.json"), &counts); err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.RFC3339, counts.Report.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Declarations {
		until, _ := time.Parse(time.RFC3339, d.ValidUntil)
		if until.Sub(now) <= ExpiryHorizon {
			t.Errorf("%s %s->%s lapses within the expiry horizon of the report time %s without a replacement", d.Project, d.From, d.To, counts.Report.Now)
		}
	}
}

// Public wording of the generated block: the decided number leads, U and G
// are named as not decided and as no statement, and no phrase that sums or
// closes a gap appears. The committed README block is held to the same.
var readmeDeny = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\buntyped\b`),
	regexp.MustCompile(`(?i)\bgap closed\b`),
	regexp.MustCompile(`(?i)\bzero gap\b`),
	regexp.MustCompile(`(?i)\bdecision record\b`),
	regexp.MustCompile(`(?i)\bcovered\b`),
	regexp.MustCompile(`\bG 0\b`),
	regexp.MustCompile(`(?:^|[^0-9.])0%`),
}

func checkReadmeWording(t *testing.T, name, block string) {
	t.Helper()
	for _, re := range readmeDeny {
		if loc := re.FindStringIndex(block); loc != nil {
			t.Errorf("%s: %q is not allowed in the coverage block", name, block[loc[0]:loc[1]])
		}
	}
	order := []string{"Decided A/B: ", "Listed only (L, not decided): ", "Declared unknown (U, not decided): ", "No statement (G): "}
	last := -1
	for _, s := range order {
		i := strings.Index(block, s)
		if i < 0 || i < last {
			t.Errorf("%s: %q missing or out of order", name, s)
		}
		last = i
	}
	if strings.Index(block, "Decided A/B: ") > strings.Index(block, "Version-coverage by form") {
		t.Errorf("%s: the decided number does not lead the by-form section", name)
	}
}

func TestReadmeWordingAndCohortHeadline(t *testing.T) {
	raw, err := MarshalLines(LinesFile{Schema: LinesSchema, CapturedOn: allCaptured, Projects: map[string]ProjectLines{
		"kubernetes": {Lines: []string{"1.25", "1.26", "1.27", "1.28", "1.29", "1.30"}},
		"alpha-demo": {Lines: []string{"1.0", "1.1", "1.2", "1.3", "1.4", "1.5"}},
		"beta-demo":  {Lines: []string{"2.0", "2.1", "2.2", "2.3", "2.4", "2.5"}},
		"gamma-demo": {Lines: []string{"3.0", "3.1"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	cohort := []byte(fmt.Sprintf(`{"schema":%q,"window":6,"pairs":15,"projects":[%s,%s,%s],"catalogueOnly":[{"project":"beta-demo","class":%q}]}`, CohortSchema,
		cohortProject("alpha-demo", "1.0", "1.1", "1.2", "1.3", "1.4", "1.5"),
		cohortProject("beta-demo", "2.0", "2.1", "2.2", "2.3", "2.4", "2.5"),
		cohortProject("kubernetes", "1.25", "1.26", "1.27", "1.28", "1.29", "1.30"), ClassCatalogueOnly))
	r, err := Compute(Input{Pack: pack(nil, nil), Lines: raw, Now: baselineNow, Cohort: cohort})
	if err != nil {
		t.Fatal(err)
	}
	block, err := readmeFixture(r)
	if err != nil {
		t.Fatal(err)
	}
	checkReadmeWording(t, "fixture", block)
	for _, want := range []string{
		"Decided A/B: 0 of 10 upgrades of the fixed cohort.",
		"Fixed cohort: 15 upgrades; 5 upgrades of 1 catalogue-only projects (libraries, specifications or tools with no install upgrade surface: beta-demo) are listed separately and are not among the 10.",
		"1 projects added after the cohort was fixed (1 upgrades) are shown as the expanded cohort",
		"| beta-demo (catalogue-only) | catalogue-only, no install upgrade surface |",
		"| gamma-demo (expanded cohort) | expanded cohort, outside the fixed cohort |",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("block lacks %q", want)
		}
	}
	readme := string(read(t, "../../../../README.md"))
	begin, end := strings.Index(readme, READMEBegin), strings.Index(readme, READMEEnd)
	if begin < 0 || end < begin {
		t.Fatal("README coverage markers not found")
	}
	checkReadmeWording(t, "README.md", readme[begin:end])
	// The committed block is over the fixed cohort: a cohort that silently
	// stops applying fails here, not only by a changed number.
	for _, want := range []string{"upgrades of the fixed cohort.", "Fixed cohort: 395 upgrades; 25 upgrades of 5 catalogue-only projects", "of 74 in the fixed cohort"} {
		if !strings.Contains(readme[begin:end], want) {
			t.Errorf("README.md coverage block lacks %q", want)
		}
	}
	if strings.Contains(readme[begin:end], "in the fleet") {
		t.Error("README.md coverage block counts projects \"in the fleet\" instead of the fixed cohort")
	}
}

// The fixed cohort of the pinned snapshot: 79 projects, 395 upgrades; the
// five catalogue-only projects leave the denominator (25 upgrades), so the
// headline counts 370; nothing is in the expanded cohort.
func TestFixedCohortOfThePinnedSnapshot(t *testing.T) {
	const pkg = "cli/internal/maintainer/coveragereport/"
	f, err := ParseCohort(embeddedCohort)
	if err != nil {
		t.Fatal(err)
	}
	var only []string
	for _, c := range f.CatalogueOnly {
		only = append(only, c.Project)
	}
	if len(f.Projects) != 79 || f.Pairs != 395 || strings.Join(only, ",") != "buildpacks,cloud-custodian,container-network-interface-cni,in-toto,the-update-framework-tuf" {
		t.Fatalf("cohort: %d projects, %d pairs, catalogue-only %v", len(f.Projects), f.Pairs, only)
	}
	r, err := Compute(Input{Pack: pack(nil, nil), Lines: read(t, strings.TrimPrefix(PinnedLinesPath, pkg)), Additions: read(t, strings.TrimPrefix(PinnedAdditionsPath, pkg)), Now: baselineNow})
	if err != nil {
		t.Fatal(err)
	}
	if r.Cohort == nil || r.Fleet.Projects != 74 || r.Fleet.Pairs != 370 || r.CatalogueOnly == nil || r.CatalogueOnly.Projects != 5 || r.Cohort.CatalogueOnlyPairs != 25 || r.ExpandedCohort != nil {
		t.Fatalf("cohort %+v fleet %+v catalogue-only %+v expanded %+v", r.Cohort, r.Fleet, r.CatalogueOnly, r.ExpandedCohort)
	}
}

func cohortProject(project string, lines ...string) string {
	quoted := make([]string, len(lines))
	for i, l := range lines {
		quoted[i] = fmt.Sprintf("%q", l)
	}
	return fmt.Sprintf(`{"project":%q,"lines":[%s]}`, project, strings.Join(quoted, ","))
}

func TestCohortFailsClosed(t *testing.T) {
	raw, err := MarshalLines(LinesFile{Schema: LinesSchema, CapturedOn: allCaptured, Projects: map[string]ProjectLines{
		"alpha-demo": {Lines: []string{"1.0", "1.1", "1.2", "1.3", "1.4", "1.5"}},
		"beta-demo":  {Lines: []string{"2.0", "2.1", "2.2"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	alpha := cohortProject("alpha-demo", "1.0", "1.1", "1.2", "1.3", "1.4", "1.5")
	cohortOf := func(projects, only string, pairs int) []byte {
		return []byte(fmt.Sprintf(`{"schema":%q,"window":6,"pairs":%d,"projects":[%s],"catalogueOnly":[%s]}`, CohortSchema, pairs, projects, only))
	}
	compute := func(c []byte) (Report, error) {
		return Compute(Input{Pack: pack(nil, nil), Lines: raw, Now: baselineNow, Cohort: c})
	}
	// A cohort counted on other lines does not apply: no cohort sentence,
	// no group; the repository's own cohort is held by the test of the
	// pinned snapshot above.
	for name, c := range map[string][]byte{
		"other lines":          cohortOf(cohortProject("alpha-demo", "0.9", "1.0", "1.1", "1.2", "1.3", "1.4"), "", 5),
		"fewer snapshot lines": cohortOf(alpha+","+cohortProject("beta-demo", "1.9", "2.0", "2.1", "2.2", "2.3", "2.4"), "", 10),
		"missing project":      cohortOf(alpha+","+cohortProject("zeta-demo", "1.0", "1.1", "1.2", "1.3", "1.4", "1.5"), "", 10),
	} {
		r, err := compute(c)
		if err != nil || r.Cohort != nil || r.CatalogueOnly != nil || r.ExpandedCohort != nil || r.Fleet.Projects != 2 {
			t.Fatalf("%s: %v cohort %+v fleet %+v", name, err, r.Cohort, r.Fleet)
		}
	}
	good := cohortOf(alpha, "", 5)
	bad := map[string][]byte{
		"unknown member":           bytes.Replace(good, []byte(`"window"`), []byte(`"extra":1,"window"`), 1),
		"pairs not window pairs":   cohortOf(alpha, "", 6),
		"unsorted":                 cohortOf(cohortProject("beta-demo", "2.0", "2.1", "2.2", "2.3", "2.4", "2.5")+","+alpha, "", 10),
		"short window":             cohortOf(cohortProject("alpha-demo", "1.1", "1.2", "1.3", "1.4", "1.5"), "", 5),
		"descending lines":         cohortOf(cohortProject("alpha-demo", "1.5", "1.4", "1.3", "1.2", "1.1", "1.0"), "", 5),
		"catalogue-only outside":   cohortOf(alpha, `{"project":"beta-demo","class":"`+ClassCatalogueOnly+`"}`, 5),
		"catalogue-only bad class": cohortOf(alpha, `{"project":"alpha-demo","class":"other"}`, 5),
		"other window":             bytes.Replace(good, []byte(`"window":6`), []byte(`"window":7`), 1),
	}
	for name, c := range bad {
		if _, err := ParseCohort(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// beta-demo outside the cohort is the expanded cohort, never the fleet.
	r, err := compute(good)
	if err != nil || r.Cohort == nil || r.Fleet.Projects != 1 || r.ExpandedCohort == nil || r.ExpandedCohort.Projects != 1 {
		t.Fatalf("expanded: %v fleet %+v expanded %+v", err, r.Fleet, r.ExpandedCohort)
	}
}
