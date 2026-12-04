// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

func findingsFixture(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "findings", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func runFindings(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Main(append([]string{"findings"}, args...), nil, time.Now, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func findingsDir(t *testing.T, manifest []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFindingsReportsUniqueFindingsAndPairs(t *testing.T) {
	dir := findingsDir(t, findingsFixture(t))
	code, out, stderr := runFindings("--out", dir)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := json.Unmarshal([]byte(`{
	  "schema": "prufyx.io/extractor-scan-findings/v1",
	  "extractor": {"id": "crd.version-removal.argo-cd", "version": "9.9.9", "codeDigest": "sha256:fixture"},
	  "repo": "github.com/argoproj/argo-cd",
	  "derivedAt": "2026-10-04T00:00:00Z",
	  "findings": [
	    {"class": "extra", "location": "default: examples", "path": "examples/a.yaml", "reasons": ["v1-extra"], "details": [],
	     "crds": [], "served": [], "foreign": [], "reserved": [],
	     "variants": [{"sha256": "", "reason": "v1-extra", "detail": "", "crds": [], "served": [], "foreign": [], "reserved": [], "tags": ["v1.1.0"]}],
	     "lines": ["1.1"], "tags": ["v1.1.0"], "count": 1},
	    {"class": "unread", "location": "", "path": "hack/b.yaml", "reasons": ["undecodable"], "details": ["not YAML"],
	     "crds": [], "served": [], "foreign": [], "reserved": [],
	     "variants": [{"sha256": "", "reason": "undecodable", "detail": "not YAML", "crds": [], "served": [], "foreign": [], "reserved": [], "tags": ["v1.0.0", "v1.0.1", "v1.1.0"]}],
	     "lines": ["1.0", "1.1"], "tags": ["v1.0.0", "v1.0.1", "v1.1.0"], "count": 3},
	    {"class": "unread", "location": "void: hack/", "path": "hack/b.yaml", "reasons": ["undecodable"], "details": ["not YAML"],
	     "crds": [], "served": [], "foreign": [], "reserved": [],
	     "variants": [{"sha256": "", "reason": "undecodable", "detail": "not YAML", "crds": [], "served": [], "foreign": [], "reserved": [], "tags": ["v1.0.1"]}],
	     "lines": ["1.0"], "tags": ["v1.0.1"], "count": 1}
	  ],
	  "unscanned": [
	    {"tag": "v1.0.2", "line": "1.0", "problem": "a listed file is missing"},
	    {"tag": "v1.2.0", "line": "1.2", "problem": "listed directory manifests/crds does not exist"}
	  ],
	  "unscannedLines": [
	    {"line": "1.1", "fromTag": "v1.1.0", "toTag": "v1.2.0", "problem": "the pair does not record the releases of this line: at v1.2.0: the tree is not read"},
	    {"line": "1.2", "fromTag": "v1.1.0", "toTag": "v1.2.0", "problem": "the pair does not record the releases of this line: at v1.2.0: the tree is not read"}
	  ],
	  "pairs": [
	    {"fromLine": "1.0", "toLine": "1.1", "fromTag": "v1.0.0", "toTag": "v1.1.0", "status": "derived", "withheldReason": "",
	     "linesRecorded": true, "attested": false, "attestationReason": "the scan is not clean", "families": [],
	     "completenessReasons": ["the scan is not clean at v1.0.0"]},
	    {"fromLine": "1.1", "toLine": "1.2", "fromTag": "v1.1.0", "toTag": "v1.2.0", "status": "withheld",
	     "withheldReason": "at v1.2.0: the tree is not read",
	     "linesRecorded": false, "attested": false, "attestationReason": "the pair is withheld", "families": [], "completenessReasons": []}
	  ]
	}`), &want); err != nil {
		t.Fatal(err)
	}
	// The fixture's withheld pair names v1.1.0 and examples/a.yaml at its
	// "from" inventory too: the same tag is counted once.
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s", out)
	}
}

// editFindings decodes the fixture, applies f and encodes it again.
func editFindings(t *testing.T, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(findingsFixture(t), &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// at walks maps (string steps) and slices (int steps).
func at(v any, steps ...any) map[string]any {
	for _, s := range steps {
		switch k := s.(type) {
		case string:
			v = v.(map[string]any)[k]
		case int:
			v = v.([]any)[k]
		}
	}
	return v.(map[string]any)
}

// The fixture's pairs: the withheld one first, the derived one second.
func withheldPair(m map[string]any) map[string]any { return at(m, "pairs", 0) }
func derivedPair(m map[string]any) map[string]any  { return at(m, "pairs", 1) }

// fromLineTag is a release of the derived pair's from line; 1 is v1.0.1, which
// is not an anchor of any pair.
func fromLineTag(m map[string]any, i int) map[string]any {
	return at(derivedPair(m), "proof", "lines", "from", "tags", i)
}

type gotReport struct {
	Findings []struct {
		Class, Location, Path                             string
		Reasons, Details, CRDs, Served, Foreign, Reserved []string
		Variants                                          []struct {
			SHA256, Reason, Detail string
			CRDs, Served, Tags     []string
		}
		Tags  []string
		Count int
	}
	Unscanned      []struct{ Tag, Line, Problem string }
	UnscannedLines []struct{ Line, FromTag, ToTag, Problem string }
	Pairs          []struct {
		FromTag, ToTag, Status string
		LinesRecorded          bool
	}
}

func (r gotReport) unscanned() []string {
	out := []string{}
	for _, u := range r.Unscanned {
		out = append(out, u.Tag+" "+u.Line+" "+u.Problem)
	}
	return out
}

func reportOf(t *testing.T, dir string) gotReport {
	t.Helper()
	code, out, stderr := runFindings("--out", dir)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	var r gotReport
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// The extractor records a scan that hit a bound as a finding of class unread
// with no path, in the line records only. It is an unfinished scan, not a
// finding.
func TestFindingsListsUnfinishedLineScans(t *testing.T) {
	marker := map[string]any{"path": "", "class": "unread", "detail": "more than 50000 directories"}
	void := map[string]any{"path": "Makefile", "class": "exclusion-void", "location": "hack/"}
	for name, list := range map[string][]any{"alone": {marker}, "next to findings": {marker, void}} {
		r := reportOf(t, findingsDir(t, editFindings(t, func(m map[string]any) { fromLineTag(m, 1)["scanFindings"] = list })))
		if !slices.Contains(r.unscanned(), "v1.0.1 1.0 more than 50000 directories") {
			t.Errorf("%s: unscanned %q", name, r.unscanned())
		}
		voids := 0
		for _, f := range r.Findings {
			if f.Path == "" {
				t.Errorf("%s: the marker is reported as a finding: %+v", name, f)
			}
			if f.Class == "exclusion-void" {
				voids++
			}
		}
		if voids != len(list)-1 {
			t.Errorf("%s: %d findings next to the marker", name, voids)
		}
	}
	r := reportOf(t, findingsDir(t, editFindings(t, func(m map[string]any) {
		fromLineTag(m, 1)["scanFindings"] = []any{map[string]any{"path": "", "class": "unread"}}
	})))
	if !slices.Contains(r.unscanned(), "v1.0.1 1.0 the scan is not complete") {
		t.Errorf("a marker without a detail: %q", r.unscanned())
	}
}

func TestFindingsListsScansThatDidNotFinish(t *testing.T) {
	r := reportOf(t, findingsDir(t, editFindings(t, func(m map[string]any) {
		scan := at(derivedPair(m), "proof", "from", "scan")
		scan["complete"], scan["problem"] = false, "a bound at the anchor"
		fromLineTag(m, 1)["scanFindings"] = []any{}
	})))
	for _, want := range []string{"v1.0.0 1.0 a bound at the anchor", "v1.0.1 1.0 the scan is not clean and lists no finding"} {
		if !slices.Contains(r.unscanned(), want) {
			t.Errorf("%q not in %q", want, r.unscanned())
		}
	}
}

// A withheld pair may stop before it reads a release: the release must not
// vanish from the report.
func TestFindingsListsReleasesAWithheldPairDidNotRead(t *testing.T) {
	const reason = "at v1.2.0: the tree is not read"
	// A pair of releases no other record names.
	newest := func(drop ...string) []byte {
		return editFindings(t, func(m map[string]any) {
			p := withheldPair(m)
			p["from"], p["fromTag"], p["fromCommit"] = "1.2.0", "v1.2.0", "0000000000000000000000000000000000000120"
			p["to"], p["toTag"], p["toCommit"] = "1.3.0", "v1.3.0", "0000000000000000000000000000000000000130"
			at(p, "attestation")["line"] = "1.3"
			proof := at(p, "proof")
			from := at(proof, "from")
			from["tag"], from["commit"] = p["fromTag"], p["fromCommit"]
			delete(proof, "to")
			for _, k := range drop {
				delete(proof, k)
			}
		})
	}
	for name, tc := range map[string]struct {
		raw  []byte
		want []string
		not  string
	}{
		"to not read":    {newest(), []string{"v1.3.0 1.3 not read: " + reason}, "v1.2.0 1.2 not read: "},
		"neither read":   {newest("from"), []string{"v1.2.0 1.2 not read: " + reason, "v1.3.0 1.3 not read: " + reason}, ""},
		"null members":   {editFindings(t, func(m map[string]any) { proof := at(withheldPair(m), "proof"); proof["from"], proof["to"] = nil, nil }), []string{"v1.2.0 1.2 not read: " + reason}, "v1.1.0 "},
		"read elsewhere": {editFindings(t, func(m map[string]any) { delete(at(withheldPair(m), "proof"), "from") }), nil, "v1.1.0 "},
	} {
		r := reportOf(t, findingsDir(t, tc.raw))
		for _, want := range tc.want {
			if !slices.Contains(r.unscanned(), want) {
				t.Errorf("%s: %q not in %q", name, want, r.unscanned())
			}
		}
		for _, u := range r.unscanned() {
			if tc.not != "" && strings.HasPrefix(u, tc.not) {
				t.Errorf("%s: %q: a release another record scanned is listed", name, u)
			}
		}
		if len(r.UnscannedLines) != 2 || len(r.Pairs) != 2 {
			t.Errorf("%s: unscannedLines %+v pairs %+v", name, r.UnscannedLines, r.Pairs)
		}
		for _, p := range r.Pairs {
			if p.LinesRecorded != (p.Status == "derived") {
				t.Errorf("%s: linesRecorded of %s", name, p.FromTag)
			}
		}
	}
}

// An inventory that is complete but records no scan (the extractor can
// withhold a pair after reading a release and before attaching its scan) is
// listed for a withheld pair. A derived pair is still refused.
func TestFindingsListsAWithheldInventoryWithoutAScan(t *testing.T) {
	r := reportOf(t, findingsDir(t, editFindings(t, func(m map[string]any) { delete(at(withheldPair(m), "proof", "from"), "scan") })))
	if want := "v1.1.0 1.1 the inventory records no scan: at v1.2.0: the tree is not read"; !slices.Contains(r.unscanned(), want) {
		t.Fatalf("%q not in %q", want, r.unscanned())
	}
}

// One path may hold different content at different releases.
func TestFindingsKeepsContentAndItsVariants(t *testing.T) {
	r := reportOf(t, findingsDir(t, editFindings(t, func(m map[string]any) {
		finding := func(sha, crd, served string) map[string]any {
			return map[string]any{"path": "x.yaml", "class": "extra", "sha256": sha, "crds": []any{crd}, "served": []any{served}}
		}
		first := finding("aa", "a.example.io", "a.example.io/v1/A")
		second := finding("bb", "b.example.io", "b.example.io/v1/B")
		second["foreign"], second["reserved"] = []any{"f.other.io"}, []any{"r.k8s.io"}
		fromLineTag(m, 0)["scanFindings"] = []any{first}
		fromLineTag(m, 1)["scanFindings"] = []any{second}
	})))
	for _, f := range r.Findings {
		if f.Path != "x.yaml" {
			continue
		}
		if !slices.Equal(f.CRDs, []string{"a.example.io", "b.example.io"}) || !slices.Equal(f.Served, []string{"a.example.io/v1/A", "b.example.io/v1/B"}) ||
			!slices.Equal(f.Foreign, []string{"f.other.io"}) || !slices.Equal(f.Reserved, []string{"r.k8s.io"}) || f.Count != 2 || len(f.Variants) != 2 {
			t.Fatalf("%+v", f)
		}
		for i, want := range []struct{ sha, crd, tag string }{{"aa", "a.example.io", "v1.0.0"}, {"bb", "b.example.io", "v1.0.1"}} {
			v := f.Variants[i]
			if v.SHA256 != want.sha || !slices.Equal(v.CRDs, []string{want.crd}) || !slices.Equal(v.Tags, []string{want.tag}) {
				t.Errorf("variant %d: %+v", i, v)
			}
		}
		return
	}
	t.Fatalf("no finding of x.yaml: %+v", r.Findings)
}

// Every finding class the extractor declares is reported; a new one must be
// taught to the report.
func TestFindingsAcceptsEveryExtractorClass(t *testing.T) {
	var classes []string
	files, err := filepath.Glob("../crdversions/*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			v, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, id := range v.Names {
				if !strings.HasPrefix(id.Name, "Class") || i >= len(v.Values) {
					continue
				}
				if lit, ok := v.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					s, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					classes = append(classes, s)
				}
			}
			return true
		})
	}
	if len(classes) < 15 {
		t.Fatalf("only %d classes found: %q", len(classes), classes)
	}
	for _, class := range classes {
		code, _, stderr := runFindings("--out", findingsDir(t, editFindings(t, func(m map[string]any) {
			fromLineTag(m, 1)["scanFindings"] = []any{map[string]any{"path": "x.yaml", "class": class}}
		})))
		if code != 0 {
			t.Errorf("class %q: exit %d %q", class, code, stderr)
		}
	}
}

func TestFindingsIsDeterministicUnderReordering(t *testing.T) {
	_, first, _ := runFindings("--out", findingsDir(t, findingsFixture(t)))
	_, second, _ := runFindings("--out", findingsDir(t, findingsFixture(t)))
	reordered := editFindings(t, func(m map[string]any) {
		slices.Reverse(m["pairs"].([]any))
		derived := at(m, "pairs", 0)
		slices.Reverse(at(derived, "proof", "lines", "from")["tags"].([]any))
		slices.Reverse(at(derived, "proof", "to", "scan")["findings"].([]any))
	})
	code, third, stderr := runFindings("--out", findingsDir(t, reordered))
	if code != 0 || first == "" || first != second || first != third {
		t.Fatalf("exit %d %q: output differs\n%s\n%s", code, stderr, first, third)
	}
}

func TestFindingsRefusesMalformedInput(t *testing.T) {
	good := findingsFixture(t)
	if code, _, stderr := runFindings("--out", findingsDir(t, good)); code != 0 {
		t.Fatalf("control: exit %d %q", code, stderr)
	}
	replace := func(old, with string) []byte {
		if !bytes.Contains(good, []byte(old)) {
			t.Fatalf("fixture does not hold %q", old)
		}
		return bytes.Replace(good, []byte(old), []byte(with), 1)
	}
	edit := func(f func(m map[string]any)) []byte { return editFindings(t, f) }
	lineFinding := func(finding map[string]any) []byte {
		return edit(func(m map[string]any) { fromLineTag(m, 1)["scanFindings"] = []any{finding} })
	}
	toScanFinding := func(m map[string]any) map[string]any {
		return at(derivedPair(m), "proof", "to", "scan", "findings", 0)
	}
	cases := map[string]struct {
		raw  []byte
		want string
	}{
		"empty file":          {[]byte{}, "ambiguous JSON"},
		"empty object":        {[]byte(`{}`), "unknown manifest schema"},
		"null":                {[]byte(`null`), "unknown manifest schema"},
		"truncated":           {good[:len(good)/2], "ambiguous JSON"},
		"data after":          {append(append([]byte{}, good...), []byte(`{}`)...), "data after the JSON value"},
		"not utf-8":           {replace("not YAML", "not \xff"), "not valid UTF-8"},
		"repeated member":     {replace(`"complete": true,`, `"complete": true, "complete": true,`), "repeated"},
		"case-folded member":  {replace(`"complete": true,`, `"complete": true, "Complete": false,`), "differ only in letter case"},
		"unknown schema":      {replace("extractor-run-manifest/v2", "extractor-run-manifest/v3"), "unknown manifest schema"},
		"no schema":           {edit(func(m map[string]any) { delete(m, "schema") }), "unknown manifest schema"},
		"other extractor":     {replace("crd.version-removal.argo-cd", "helm.values.argo.argo-cd"), "not a crd.version-removal."},
		"no project":          {replace("crd.version-removal.argo-cd", "crd.version-removal."), "not a crd.version-removal."},
		"unknown top member":  {edit(func(m map[string]any) { m["extra"] = 1 }), `unknown field "extra"`},
		"unknown pair member": {edit(func(m map[string]any) { derivedPair(m)["extra"] = 1 }), `unknown field "extra"`},
		"unknown proof member": {edit(func(m map[string]any) {
			at(derivedPair(m), "proof")["extra"] = 1
		}), `proof: json: unknown field "extra"`},
		"unknown finding member": {edit(func(m map[string]any) { toScanFinding(m)["extra"] = 1 }), `proof: json: unknown field "extra"`},
		"wrong type":             {edit(func(m map[string]any) { derivedPair(m)["proof"] = "x" }), "cannot unmarshal string"},
		"no pairs": {edit(func(m map[string]any) {
			m["pairs"] = []any{}
			m["totals"] = map[string]any{"pairs": 0, "derived": 0, "withheld": 0}
		}), "holds 0 pairs"},
		"pair dropped": {edit(func(m map[string]any) { m["pairs"] = m["pairs"].([]any)[:1] }), "holds 1 pairs"},
		"pair repeated": {edit(func(m map[string]any) {
			p := m["pairs"].([]any)
			p[0] = p[1]
			at(m, "totals")["derived"] = 2
			at(m, "totals")["withheld"] = 0
		}), "listed twice"},
		"unknown status": {edit(func(m map[string]any) {
			derivedPair(m)["status"] = "other"
			at(m, "totals")["derived"] = 0
			at(m, "totals")["withheld"] = 2
		}), "unknown status"},
		"withheld unexplained":      {edit(func(m map[string]any) { delete(withheldPair(m), "reason") }), "withheld without a reason"},
		"no proof":                  {edit(func(m map[string]any) { delete(withheldPair(m), "proof") }), "no proof"},
		"null proof":                {edit(func(m map[string]any) { withheldPair(m)["proof"] = nil }), "no proof"},
		"other target":              {edit(func(m map[string]any) { at(derivedPair(m), "proof")["target"] = "rook" }), "the proof is of target"},
		"derived without lines":     {edit(func(m map[string]any) { delete(at(derivedPair(m), "proof"), "lines") }), "derived without both inventories and lines"},
		"derived without to":        {edit(func(m map[string]any) { delete(at(derivedPair(m), "proof"), "to") }), "derived without both inventories and lines"},
		"inventory of another tag":  {edit(func(m map[string]any) { at(derivedPair(m), "proof", "from")["tag"] = "v9.9.9" }), "is recorded for"},
		"complete without scan":     {edit(func(m map[string]any) { delete(at(derivedPair(m), "proof", "from"), "scan") }), "a complete inventory without a scan"},
		"scan without findings":     {edit(func(m map[string]any) { delete(at(derivedPair(m), "proof", "from", "scan"), "findings") }), "the findings list is missing"},
		"line tag without findings": {edit(func(m map[string]any) { fromLineTag(m, 0)["scanFindings"] = nil }), "the findings list is missing"},
		"finding without class":     {edit(func(m map[string]any) { delete(toScanFinding(m), "class") }), "unknown finding class"},
		"unknown class":             {edit(func(m map[string]any) { toScanFinding(m)["class"] = "harmless" }), "unknown finding class"},
		"finding without path":      {lineFinding(map[string]any{"path": "", "class": "extra"}), "without a path"},
		"marker with a location":    {lineFinding(map[string]any{"path": "", "class": "unread", "location": "default: x"}), "without a path"},
		"marker with content":       {lineFinding(map[string]any{"path": "", "class": "unread", "sha256": "aa"}), "without a path"},
		"marker in an inventory":    {edit(func(m map[string]any) { toScanFinding(m)["path"] = "" }), "without a path"},
		"tag at two commits": {edit(func(m map[string]any) {
			fromLineTag(m, 0)["commit"] = "0000000000000000000000000000000000000999"
		}), "two commits"},
		"bad version":          {edit(func(m map[string]any) { derivedPair(m)["to"] = "next" }), "not two release versions"},
		"bad line":             {edit(func(m map[string]any) { at(derivedPair(m), "proof", "lines", "from")["line"] = "x" }), "a line record"},
		"unknown attestation":  {edit(func(m map[string]any) { at(derivedPair(m), "attestation")["status"] = "maybe" }), "inconsistent attestation"},
		"not attested, silent": {edit(func(m map[string]any) { delete(at(derivedPair(m), "attestation"), "reason") }), "inconsistent attestation"},
		"attested, no family":  {edit(func(m map[string]any) { at(derivedPair(m), "attestation")["status"] = "attested" }), "inconsistent attestation"},
		"attested withheld": {edit(func(m map[string]any) {
			withheldPair(m)["attestation"] = map[string]any{"status": "attested", "line": "1.2", "families": []any{"f"}}
		}), "inconsistent attestation"},
		"attestation of another line": {edit(func(m map[string]any) { at(derivedPair(m), "attestation")["line"] = "7.7" }), "an attestation of line"},
	}
	for name, tc := range cases {
		code, out, stderr := runFindings("--out", findingsDir(t, tc.raw))
		if code != 2 || out != "" || !strings.HasPrefix(stderr, "extract: ") || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want %q", name, code, out, stderr, tc.want)
		}
	}
}

func TestFindingsRefusesBadFilesAndArguments(t *testing.T) {
	huge := findingsDir(t, findingsFixture(t))
	if err := os.Truncate(filepath.Join(huge, "manifest.json"), 64<<20+1); err != nil {
		t.Fatal(err)
	}
	notRegular := t.TempDir()
	if err := os.Mkdir(filepath.Join(notRegular, "manifest.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	good := findingsDir(t, findingsFixture(t))
	if code, _, stderr := runFindings("--out", good); code != 0 {
		t.Fatalf("control: exit %d %q", code, stderr)
	}
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(good, "manifest.json"), filepath.Join(linked, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"too large":    {[]string{"--out", huge}, "larger than"},
		"not regular":  {[]string{"--out", notRegular}, "not a regular file"},
		"symlink":      {[]string{"--out", linked}, "not a regular file"},
		"missing":      {[]string{"--out", t.TempDir()}, "no such file"},
		"no --out":     {nil, "command rejected"},
		"extra arg":    {[]string{"--out", good, "more"}, "command rejected"},
		"unknown flag": {[]string{"--out", good, "--all"}, "command rejected"},
	} {
		code, out, stderr := runFindings(tc.args...)
		if code != 2 || out != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, stderr)
		}
	}
}

// strimziRun copies the strimzi fixture, lets change edit the copy, derives a
// run from it with "extract run" and returns the run directory.
func strimziRun(t *testing.T, change func(repo string)) string {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("../crdversions/testdata/strimzi")); err != nil {
		t.Fatal(err)
	}
	change(filepath.Join(root, "github.com", "strimzi", "strimzi-kafka-operator"))
	dir := filepath.Join(t.TempDir(), "out")
	code, out, errs := run("run", "--extractor", "crd.version-removal.strimzi", "--fixture", root, "--out", dir, "--derived-at", "2026-10-04T00:00:00Z")
	if code != 0 {
		t.Fatalf("run: %d %s %s", code, out, errs)
	}
	return dir
}

const (
	strimziFrom = "54081abf97d0e5e524de773b88343756934db1a8" // 0.51.0
	strimziTo   = "4836c7dd74ce973f06d97936916ed7f20c1a2ff0" // 1.0.0
)

// The report reads what the extractor really writes: findings with their
// content, and the scan bound of a release that is not an anchor.
func TestFindingsOfARealRun(t *testing.T) {
	const patch = "1111111111111111111111111111111111111111"
	crd := `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: things.fixture.example.io
spec:
  group: fixture.example.io
  names:
    kind: Thing
    plural: things
  scope: Namespaced
  versions:
    - name: v1
      served: true
      storage: true
`
	dir := strimziRun(t, func(repo string) {
		write := func(path, text string) {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(filepath.Join(repo, "commits", strimziFrom, "more", "thing.yaml"), crd)
		// 1.0.1 is a release of the later line that holds more directories
		// than the scan lists.
		later := filepath.Join(repo, "commits", patch)
		if err := os.CopyFS(later, os.DirFS(filepath.Join(repo, "commits", strimziTo))); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(later, "deep"), 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range crdversions.MaxScanDirsPerTag {
			if err := os.Mkdir(filepath.Join(later, "deep", strconv.Itoa(i)), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		write(filepath.Join(repo, "tags.json"), `{"0.51.0": "`+strimziFrom+`", "1.0.0": "`+strimziTo+`", "1.0.1": "`+patch+`"}`)
	})
	r := reportOf(t, dir)
	if len(r.Unscanned) != 1 || r.Unscanned[0].Tag != "1.0.1" || r.Unscanned[0].Line != "1.0" || !strings.Contains(r.Unscanned[0].Problem, "directories") {
		t.Errorf("unscanned %+v", r.Unscanned)
	}
	if len(r.Findings) != 1 {
		t.Fatalf("findings %+v", r.Findings)
	}
	f := r.Findings[0]
	if f.Class != "extra" || f.Path != "more/thing.yaml" || !slices.Equal(f.CRDs, []string{"things.fixture.example.io"}) || len(f.Served) != 1 ||
		len(f.Variants) != 1 || f.Variants[0].SHA256 == "" || !slices.Equal(f.Tags, []string{"0.51.0"}) {
		t.Errorf("finding %+v", f)
	}
}

// A real run withheld at its first release does not read the second.
func TestFindingsOfARealWithheldRun(t *testing.T) {
	dir := strimziRun(t, func(repo string) {
		if err := os.RemoveAll(filepath.Join(repo, "commits", strimziFrom, "install")); err != nil {
			t.Fatal(err)
		}
	})
	r := reportOf(t, dir)
	var tags []string
	for _, u := range r.Unscanned {
		tags = append(tags, u.Tag)
		if u.Tag == "1.0.0" && !strings.HasPrefix(u.Problem, "not read: ") {
			t.Errorf("1.0.0: %q", u.Problem)
		}
	}
	if !slices.Equal(tags, []string{"0.51.0", "1.0.0"}) || len(r.UnscannedLines) != 2 || len(r.Pairs) != 1 || r.Pairs[0].Status != "withheld" || r.Pairs[0].LinesRecorded {
		t.Fatalf("unscanned %+v lines %+v pairs %+v", r.Unscanned, r.UnscannedLines, r.Pairs)
	}
}
