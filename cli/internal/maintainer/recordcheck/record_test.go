// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestDecodeRecordAcceptsCanonicalBytes(t *testing.T) {
	f := newFixture(t)
	rec, err := DecodeRecord(f.bytes)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Schema != SchemaID || rec.Family != "tested-in-kind" || rec.Backend != "kind" || rec.Scope != "crd-definitions-only" {
		t.Fatalf("unexpected fixed fields %+v", rec)
	}
}

func TestDecodeRecordNegatives(t *testing.T) {
	f := newFixture(t)
	good := string(f.bytes)
	if !strings.HasPrefix(good, `{"attempts":2,`) || !strings.HasSuffix(good, "}\n") {
		t.Fatalf("canonical form changed: %.40s", good)
	}
	insert := func(frag string) string { return "{" + frag + "," + good[1:] }
	cases := []struct {
		name   string
		in     string
		reason Reason
	}{
		{"empty", "", ReasonInvalidRecord},
		{"not json", "nope", ReasonInvalidRecord},
		{"trailing value", good + "{}", ReasonInvalidRecord},
		{"trailing garbage", strings.TrimSuffix(good, "\n") + " x", ReasonInvalidRecord},
		{"duplicate key", strings.Replace(good, `{"attempts":2,`, `{"attempts":2,"attempts":2,`, 1), ReasonInvalidRecord},
		{"duplicate key with other value", strings.Replace(good, `{"attempts":2,`, `{"attempts":4,"attempts":2,`, 1), ReasonInvalidRecord},
		{"case-variant duplicate key", strings.Replace(good, `{"attempts":2,`, `{"attempts":2,"ATTEMPTS":4,`, 1), ReasonInvalidRecord},
		{"case-variant only", strings.Replace(good, `"attempts":2`, `"Attempts":2`, 1), ReasonNotCanonical},
		{"case-variant nested", strings.Replace(good, `"project":`, `"Project":`, 1), ReasonNotCanonical},
		{"extra top-level field", insert(`"extra":1`), ReasonInvalidRecord},
		{"extra nested field", strings.Replace(good, `"pair":{`, `"pair":{"note":"x",`, 1), ReasonInvalidRecord},
		{"planted free text field", insert(`"detail":"PLANTED"`), ReasonInvalidRecord},
		{"planted free text in a claim", strings.Replace(good, `"verdicts":[{`, `"verdicts":[{"detail":"PLANTED",`, 1), ReasonInvalidRecord},
		{"planted free text as claim id", strings.Replace(good, `"claim-`, `"claim-PLANTED TEXT `, 1), ReasonInvalidRecord},
		{"leading space", " " + good, ReasonNotCanonical},
		{"no trailing newline", strings.TrimSuffix(good, "\n"), ReasonNotCanonical},
		{"two trailing newlines", good + "\n", ReasonNotCanonical},
		{"crlf", strings.TrimSuffix(good, "\n") + "\r\n", ReasonNotCanonical},
		{"byte order mark", "\xef\xbb\xbf" + good, ReasonInvalidRecord},
		{"indented", strings.Replace(good, `{"attempts":2,`, "{\n  \"attempts\": 2,", 1), ReasonNotCanonical},
		{"escaped key", strings.Replace(good, `"attempts"`, `"attem\u0070ts"`, 1), ReasonNotCanonical},
		{"null for an empty list", strings.Replace(good, `"stubbed":[]`, `"stubbed":null`, 1), ReasonFidelity},
		{"invalid utf-8", strings.Replace(good, `"demo"`, "\"d\xffemo\"", 1), ReasonInvalidRecord},
		{"deep nesting", strings.Repeat("[", 5000), ReasonInvalidRecord},
		{"too large", strings.Repeat(" ", maxRecordBytes+1), ReasonInvalidRecord},
		{"number as string", strings.Replace(good, `"attempts":2`, `"attempts":"2"`, 1), ReasonInvalidRecord},
		{"float number", strings.Replace(good, `"attempts":2`, `"attempts":2.0`, 1), ReasonInvalidRecord},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeRecord([]byte(tc.in))
			if err == nil {
				t.Fatal("decoded")
			}
			if got := ReasonOf(err); got != tc.reason {
				t.Fatalf("got %q, want %q", got, tc.reason)
			}
			if strings.Contains(err.Error(), "PLANTED") {
				t.Fatal("error echoes input")
			}
			if v := Verify([]byte(tc.in), f.runs[0], f.runs[1], f.pins); v.Outcome != Refuse || v.Admitted() {
				t.Fatalf("verify admitted or held: %v", v.Outcome)
			}
		})
	}
}

func TestDecodeRecordRefusesEveryDecisionCarryingField(t *testing.T) {
	f := newFixture(t)
	good := string(f.bytes)
	keys := []string{"blocker", "blockers", "grade", "exitCode", "exit_code", "exit", "testsRequired", "TestsRequired", "tests_required",
		"testRecords", "decision", "rule", "rules", "basis", "capability", "capabilities", "requiredCapabilities", "safe", "severity",
		"status", "result", "headline", "summary"}
	for _, k := range keys {
		for _, where := range []string{"top", "nested", "in-claim"} {
			frag := fmt.Sprintf("%q:true", k)
			var in string
			switch where {
			case "top":
				in = "{" + frag + "," + good[1:]
			case "nested":
				in = strings.Replace(good, `"pair":{`, `"pair":{`+frag+",", 1)
			default:
				in = strings.Replace(good, `"verdicts":[{`, `"verdicts":[{`+frag+",", 1)
			}
			_, err := DecodeRecord([]byte(in))
			if ReasonOf(err) != ReasonForbiddenField {
				t.Fatalf("%s/%s: got %v", k, where, err)
			}
		}
	}
	// A claim that carries a verdict word other than the fixed one, a SAFE
	// verdict, or a grade, cannot be expressed.
	for _, in := range []string{
		strings.Replace(good, `"verdict":"confirmed-by-execution"`, `"verdict":"SAFE"`, 1),
		strings.Replace(good, `"state":"confirmed"`, `"state":"safe"`, 1),
	} {
		if _, err := DecodeRecord([]byte(in)); err == nil {
			t.Fatal("decoded")
		}
	}
}

func TestAdmitSetCaps(t *testing.T) {
	mk := func(project, from, to string) Verdict {
		return Verdict{Outcome: Admit, rec: &Record{Pair: Pair{Project: project, From: from, To: to}}}
	}
	n := func(i int) Verdict { return mk(fmt.Sprintf("p%d", i), "v1.0.0", "v1.1.0") }
	var many []Verdict
	for i := 0; i < MaxRecordsPerPR; i++ {
		many = append(many, n(i))
	}
	cases := []struct {
		name     string
		existing []PairKey
		batch    []Verdict
		blockers int
		outcome  Outcome
		reason   Reason
	}{
		{"empty", nil, nil, 0, Admit, ""},
		{"one", nil, []Verdict{mk("a", "v1.0.0", "v1.1.0")}, 0, Admit, ""},
		{"25 records", nil, many, 0, Admit, ""},
		{"26 records", nil, append(append([]Verdict{}, many...), n(99)), 0, Hold, HoldCapPR},
		{"second active for a pair in the batch", nil, []Verdict{mk("a", "v1.0.0", "v1.1.0"), mk("a", "v1.0.0", "v1.1.0")}, 0, Hold, HoldCapPair},
		{"leading v is normalised", nil, []Verdict{mk("a", "v1.0.0", "v1.1.0"), mk("a", "1.0.0", "1.1.0")}, 0, Hold, HoldCapPair},
		{"pair already active", []PairKey{{"a", "1.0.0", "1.1.0"}}, []Verdict{mk("a", "v1.0.0", "v1.1.0")}, 0, Hold, HoldCapPair},
		{"other pair of the same project is fine", []PairKey{{"a", "1.0.0", "1.1.0"}}, []Verdict{mk("a", "v1.1.0", "v1.2.0")}, 0, Admit, ""},
		{"a blocker", nil, []Verdict{mk("a", "v1.0.0", "v1.1.0")}, 1, Hold, HoldBlocker},
		{"a blocker with an empty batch", nil, nil, 1, Hold, HoldBlocker},
		{"negative blockers", nil, nil, -1, Hold, HoldBlocker},
		{"a member refused", nil, []Verdict{mk("a", "v1.0.0", "v1.1.0"), {Outcome: Refuse, Reason: ReasonDigest}}, 0, Refuse, ReasonDigest},
		{"a member held", nil, []Verdict{mk("a", "v1.0.0", "v1.1.0"), {Outcome: Hold, Reason: HoldRefuted}}, 0, Hold, HoldRefuted},
		{"refuse wins over hold", nil, []Verdict{{Outcome: Hold, Reason: HoldRefuted}, {Outcome: Refuse, Reason: ReasonDigest}}, 0, Refuse, ReasonDigest},
		{"zero verdict member", nil, []Verdict{{}}, 0, Refuse, ""},
		{"admit without a record", nil, []Verdict{{Outcome: Admit}}, 0, Refuse, ReasonInvalidRecord},
		{"unknown outcome value", nil, []Verdict{{Outcome: Outcome(7)}}, 0, Refuse, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := AdmitSet(tc.existing, tc.batch, tc.blockers)
			if v.Outcome != tc.outcome || v.Reason != tc.reason {
				t.Fatalf("got %v %q, want %v %q", v.Outcome, v.Reason, tc.outcome, tc.reason)
			}
		})
	}
	if MaxActivePerPair != 1 || MaxRecordsPerPR != 25 || MaxBlockers != 0 {
		t.Fatal("caps are constants of the format")
	}
}

func TestAdmitSetWithRealVerdicts(t *testing.T) {
	f := newFixture(t)
	v := f.verify()
	if !v.Admitted() {
		t.Fatal("not admitted")
	}
	if got := AdmitSet(nil, []Verdict{v}, 0); got.Outcome != Admit {
		t.Fatalf("got %v %q", got.Outcome, got.Reason)
	}
	if got := AdmitSet(nil, []Verdict{v, v}, 0); got.Outcome != Hold || got.Reason != HoldCapPair {
		t.Fatalf("got %v %q", got.Outcome, got.Reason)
	}
}

func TestWordingIsFixedAndSaysKind(t *testing.T) {
	const want = "API-server check in kind (definitions only; no controllers, webhooks, workloads): %s, %s -> %s; not production fidelity"
	if WordingTemplate != want {
		t.Fatalf("template changed: %q", WordingTemplate)
	}
	for _, must := range []string{"in kind", "definitions only", "no controllers, webhooks, workloads", "not production fidelity"} {
		if !strings.Contains(WordingTemplate, must) {
			t.Fatalf("template lacks %q", must)
		}
	}
	for _, mustNot := range []string{"safe", "SAFE", "tested upgrade", "passes", "verified upgrade", "production-ready", "guarantee"} {
		if strings.Contains(WordingTemplate, mustNot) {
			t.Fatalf("template contains %q", mustNot)
		}
	}
	f := newFixture(t)
	rec, err := DecodeRecord(f.bytes)
	if err != nil {
		t.Fatal(err)
	}
	id := rec.Verdicts[0].ID
	s, err := Wording(rec, id)
	if err != nil {
		t.Fatal(err)
	}
	exact := fmt.Sprintf(want, id, "v1.2.0", "v1.3.0")
	if s != exact {
		t.Fatalf("got %q", s)
	}
	if err := CheckWording(rec, id, exact); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		exact + " ", " " + exact, strings.ToUpper(exact), strings.Replace(exact, "in kind", "in production", 1),
		strings.Replace(exact, "; not production fidelity", "", 1), strings.Replace(exact, "->", "to", 1),
		strings.Replace(exact, "definitions only; ", "", 1), strings.Replace(exact, "v1.3.0", "v9.9.9", 1),
		"tested in kind: " + id, "", strings.Replace(exact, id, rec.Verdicts[1].ID, 1),
	} {
		if err := CheckWording(rec, id, bad); ReasonOf(err) != ReasonWording {
			t.Fatalf("accepted %q (%v)", bad, err)
		}
	}
	if _, err := Wording(rec, "claim-"+rep("0", 32)); err == nil {
		t.Fatal("wording for a claim that is not in the record")
	}
	rec.Fidelity.Omitted = nil
	if _, err := Wording(rec, id); err == nil {
		t.Fatal("wording for an invalid record")
	}
}

func TestFixedBudgetIsTheKindBudget(t *testing.T) {
	b := FixedBudget()
	if !eqStrings(b.Reproduced, []string{"crd-definitions-installed"}) || !eqStrings(b.Approximated, []string{"kind-node-kubernetes-version"}) ||
		len(b.Stubbed) != 0 || b.Stubbed == nil {
		t.Fatalf("budget changed: %+v", b)
	}
	want := []string{"controllers", "conversion-webhooks", "dataplane", "provider-infrastructure", "stored-objects", "webhooks", "workloads"}
	if !eqStrings(b.Omitted, want) {
		t.Fatalf("omitted changed: %v", b.Omitted)
	}
	// A caller can not widen the shared value through a returned copy.
	b.Omitted[0] = "x"
	if FixedBudget().Omitted[0] != "controllers" {
		t.Fatal("the fixed budget is shared")
	}
	for _, s := range append(append([]string{}, b.Reproduced...), b.Approximated...) {
		if strings.Contains(s, "production") {
			t.Fatal("budget names production")
		}
	}
}

func TestDisplayIDGolden(t *testing.T) {
	// sha256("a") = ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb
	if got := DisplayID("a"); got != "claim-ca978112ca1bbdcafac231b39a23dc4d" {
		t.Fatal(got)
	}
	if !reDisplayID.MatchString(DisplayID("crd.Some_Real-id:1")) {
		t.Fatal("display id format")
	}
}

func TestClaimListSHAGolden(t *testing.T) {
	claims := []ClaimEntry{
		{ID: "b", Kind: "crd-pair", Subject: []byte(`{"z":1,"a":{"y":2,"x":3}}`)},
		{ID: "a", Kind: "crd-version", Subject: []byte(`{"k":"v"}`), Expect: "served"},
	}
	want := "prufyx.io/claim-list/v2\n" +
		`{"expect":"served","id":"a","kind":"crd-version","subject":{"k":"v"}}` + "\n" +
		`{"expect":"","id":"b","kind":"crd-pair","subject":{"a":{"x":3,"y":2},"z":1}}` + "\n"
	sum := sha256.Sum256([]byte(want))
	got, err := ClaimListSHA(claims)
	if err != nil || got != hex.EncodeToString(sum[:]) {
		t.Fatalf("got %q %v", got, err)
	}
	// Order of the input does not matter; one changed byte of a subject does.
	rev := []ClaimEntry{claims[1], claims[0]}
	if g2, _ := ClaimListSHA(rev); g2 != got {
		t.Fatal("order matters")
	}
	claims[0].Subject = []byte(`{"z":1,"a":{"y":2,"x":4}}`)
	if g3, _ := ClaimListSHA(claims); g3 == got {
		t.Fatal("subject change not seen")
	}
	for _, bad := range [][]ClaimEntry{
		{{ID: "a", Kind: "addon-hop", Subject: []byte(`{}`)}},
		{{ID: "a b", Kind: "crd-pair", Subject: []byte(`{}`)}},
		{{ID: "a", Kind: "crd-pair", Subject: []byte(`[]`)}},
		{{ID: "a", Kind: "crd-pair", Subject: nil}},
		{{ID: "a", Kind: "crd-pair", Subject: []byte(`{}`), Expect: "Served!"}},
		{{ID: "a", Kind: "crd-pair", Subject: []byte(`{}`)}, {ID: "a", Kind: "crd-pair", Subject: []byte(`{}`)}},
		{{ID: "a", Kind: "crd-pair", Subject: []byte(`{"a":1,"A":2}`)}},
	} {
		if _, err := ClaimListSHA(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestHarnessSHAGolden(t *testing.T) {
	files := map[string][]byte{"b/two": []byte("2"), "a/one": []byte("1")}
	h1, h2 := sha256.Sum256([]byte("1")), sha256.Sum256([]byte("2"))
	want := "prufyx.io/harness/v1\n" + "a/one\x00" + hex.EncodeToString(h1[:]) + "\n" + "b/two\x00" + hex.EncodeToString(h2[:]) + "\n"
	sum := sha256.Sum256([]byte(want))
	if got := HarnessSHA(files); got != hex.EncodeToString(sum[:]) {
		t.Fatal(got)
	}
	files["a/one"] = []byte("1 ")
	if HarnessSHA(files) == hex.EncodeToString(sum[:]) {
		t.Fatal("one changed byte not seen")
	}
}

func TestExpectedGroupsFromTheRepositoryControls(t *testing.T) {
	b, err := os.ReadFile("../../tools/kindval/controls.json")
	if err != nil {
		t.Fatal(err)
	}
	g, err := ExpectedGroups(b, []string{"1.31", "1.32"}, setOf("crd-version", "crd-removal", "crd-pair"))
	if err != nil {
		t.Fatal(err)
	}
	want := []ExpectedGroup{{"crd-pair", "", 2, 2}, {"crd-removal", "", 2, 2}, {"crd-version", "", 2, 2}}
	if fmt.Sprint(g) != fmt.Sprint(want) {
		t.Fatalf("got %v", g)
	}
	// Kubernetes kinds: a removal claim also needs the served-API controls of both lines.
	g, err = ExpectedGroups(b, []string{"1.31", "1.32"}, setOf("k8s-removal"))
	if err != nil {
		t.Fatal(err)
	}
	want = []ExpectedGroup{{"k8s-removal", "1.32", 2, 2}, {"k8s-served-api", "1.31", 2, 2}, {"k8s-served-api", "1.32", 3, 3}}
	if fmt.Sprint(g) != fmt.Sprint(want) {
		t.Fatalf("got %v", g)
	}
	// A line missing from the matrix drops its controls.
	g, err = ExpectedGroups(b, []string{"1.31"}, setOf("k8s-removal"))
	if err != nil || fmt.Sprint(g) != fmt.Sprint([]ExpectedGroup{{"k8s-served-api", "1.31", 2, 2}}) {
		t.Fatalf("got %v %v", g, err)
	}
	// A kind without a claim has no group.
	g, err = ExpectedGroups(b, []string{"1.31"}, setOf("crd-pair"))
	if err != nil || len(g) != 1 || g[0].Kind != "crd-pair" {
		t.Fatalf("got %v %v", g, err)
	}
}

func TestExpectedControlsRefusesABrokenFile(t *testing.T) {
	for _, in := range []string{
		"", "{", `{"schema":"x","controls":[]}`,
		`{"schema":"prufyx.io/kind-val-controls/v1","controls":[{"id":"a","kind":"crd-pair","control":"maybe"}]}`,
		`{"schema":"prufyx.io/kind-val-controls/v1","controls":[{"id":"a","kind":"crd-pair","control":"true"},{"id":"a","kind":"crd-pair","control":"false"}]}`,
		`{"schema":"prufyx.io/kind-val-controls/v1","schema":"prufyx.io/kind-val-controls/v1","controls":[]}`,
	} {
		if _, err := expectedControls([]byte(in), []string{"1.31"}, setOf("crd-pair")); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}

func TestLineOrderIsNumeric(t *testing.T) {
	if !lineLess("1.9", "1.10") || lineLess("1.10", "1.9") || !lineLess("1.31", "2.0") || lineLess("1.31", "1.31") {
		t.Fatal("line order")
	}
	if previousLine("1.32") != "1.31" || previousLine("1.0") != "" || previousLine("2.10") != "2.9" || previousLine("bad") != "" {
		t.Fatal("previous line")
	}
}

func TestLineFormatAndGroupOrderAreNumeric(t *testing.T) {
	for _, bad := range []string{"", "1", "1.", ".1", "01.2", "1.05", "1.1000", "1000.1", "a.b", "1.2.3", "-1.2", "1.2 ", "1.+2"} {
		if reLine.MatchString(bad) {
			t.Fatalf("accepted line %q", bad)
		}
	}
	for _, ok := range []string{"0.0", "1.9", "1.10", "1.999", "10.0"} {
		if !reLine.MatchString(ok) {
			t.Fatalf("refused line %q", ok)
		}
	}
	// A malformed line sorts before every valid one; it never equals "1.5".
	if !lineLess("1.05", "1.5") || lineLess("1.5", "1.05") {
		t.Fatal("malformed lines must not compare as equal numbers")
	}
	if !lineLess("", "0.0") || lineLess("0.0", "") || lineLess("", "") {
		t.Fatal("an empty line sorts first")
	}
	ctl := `{"schema":"prufyx.io/kind-val-controls/v1","controls":[
	 {"id":"c.t","kind":"k8s-served-api","subject":{},"control":"true","lines":{}},
	 {"id":"c.f","kind":"k8s-served-api","subject":{},"control":"false","lines":{}},
	 {"id":"p.t","kind":"crd-pair","subject":{},"control":"true"}]}`
	g, err := ExpectedGroups([]byte(ctl), []string{"1.10", "1.9", "1.2"}, setOf("k8s-served-api", "crd-pair"))
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, e := range g {
		order = append(order, e.Kind+"/"+e.Line)
	}
	if got, want := strings.Join(order, " "), "crd-pair/ k8s-served-api/1.2 k8s-served-api/1.9 k8s-served-api/1.10"; got != want {
		t.Fatalf("got %v", got)
	}
	// A record whose control groups are in string order is refused.
	rec, err := DecodeRecord(newFixture(t).bytes)
	if err != nil {
		t.Fatal(err)
	}
	rec.Controls = []ControlState{{"k8s-served-api", "1.10", ControlOK}, {"k8s-served-api", "1.9", ControlOK}}
	if validateRecord(rec) == nil {
		t.Fatal("string-ordered control groups accepted")
	}
}
