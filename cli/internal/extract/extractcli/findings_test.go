// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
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
	     "lines": ["1.1"], "tags": ["v1.1.0"], "count": 1},
	    {"class": "unread", "location": "", "path": "hack/b.yaml", "reasons": ["undecodable"], "details": ["not YAML"],
	     "lines": ["1.0", "1.1"], "tags": ["v1.0.0", "v1.0.1", "v1.1.0"], "count": 3},
	    {"class": "unread", "location": "void: hack/", "path": "hack/b.yaml", "reasons": ["undecodable"], "details": ["not YAML"],
	     "lines": ["1.0"], "tags": ["v1.0.1"], "count": 1}
	  ],
	  "unscanned": [
	    {"tag": "v1.0.2", "line": "1.0", "problem": "a listed file is missing"},
	    {"tag": "v1.2.0", "line": "1.2", "problem": "listed directory manifests/crds does not exist"}
	  ],
	  "pairs": [
	    {"fromLine": "1.0", "toLine": "1.1", "fromTag": "v1.0.0", "toTag": "v1.1.0", "status": "derived", "withheldReason": "",
	     "attested": false, "attestationReason": "the scan is not clean", "families": [],
	     "completenessReasons": ["the scan is not clean at v1.0.0"]},
	    {"fromLine": "1.1", "toLine": "1.2", "fromTag": "v1.1.0", "toTag": "v1.2.0", "status": "withheld",
	     "withheldReason": "at v1.2.0: the tree is not read",
	     "attested": false, "attestationReason": "the pair is withheld", "families": [], "completenessReasons": []}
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
	withheld := func(m map[string]any) map[string]any { return at(m, "pairs", 0) }
	derived := func(m map[string]any) map[string]any { return at(m, "pairs", 1) }
	edit := func(f func(m map[string]any)) []byte { return editFindings(t, f) }
	cases := map[string][]byte{
		"empty file":          {},
		"empty object":        []byte(`{}`),
		"null":                []byte(`null`),
		"truncated":           good[:len(good)/2],
		"data after":          append(append([]byte{}, good...), []byte(`{}`)...),
		"not utf-8":           replace("not YAML", "not \xff"),
		"repeated member":     replace(`"complete": true,`, `"complete": true, "complete": true,`),
		"case-folded member":  replace(`"complete": true,`, `"complete": true, "Complete": false,`),
		"unknown schema":      replace("extractor-run-manifest/v2", "extractor-run-manifest/v3"),
		"no schema":           edit(func(m map[string]any) { delete(m, "schema") }),
		"other extractor":     replace("crd.version-removal.argo-cd", "helm.values.argo.argo-cd"),
		"no project":          replace("crd.version-removal.argo-cd", "crd.version-removal."),
		"unknown top member":  edit(func(m map[string]any) { m["extra"] = 1 }),
		"unknown pair member": edit(func(m map[string]any) { derived(m)["extra"] = 1 }),
		"unknown proof member": edit(func(m map[string]any) {
			at(derived(m), "proof")["extra"] = 1
		}),
		"unknown finding member": edit(func(m map[string]any) {
			at(derived(m), "proof", "to", "scan", "findings", 0)["extra"] = 1
		}),
		"wrong type": edit(func(m map[string]any) { derived(m)["proof"] = "x" }),
		"no pairs": edit(func(m map[string]any) {
			m["pairs"] = []any{}
			m["totals"] = map[string]any{"pairs": 0, "derived": 0, "withheld": 0}
		}),
		"pair dropped": edit(func(m map[string]any) { m["pairs"] = m["pairs"].([]any)[:1] }),
		"pair repeated": edit(func(m map[string]any) {
			p := m["pairs"].([]any)
			p[0] = p[1]
			at(m, "totals")["derived"] = 2
			at(m, "totals")["withheld"] = 0
		}),
		"unknown status":           edit(func(m map[string]any) { derived(m)["status"] = "other" }),
		"withheld unexplained":     edit(func(m map[string]any) { delete(withheld(m), "reason") }),
		"no proof":                 edit(func(m map[string]any) { delete(withheld(m), "proof") }),
		"null proof":               edit(func(m map[string]any) { withheld(m)["proof"] = nil }),
		"other target":             edit(func(m map[string]any) { at(derived(m), "proof")["target"] = "rook" }),
		"derived without lines":    edit(func(m map[string]any) { delete(at(derived(m), "proof"), "lines") }),
		"inventory of another tag": edit(func(m map[string]any) { at(derived(m), "proof", "from")["tag"] = "v9.9.9" }),
		"complete without scan":    edit(func(m map[string]any) { delete(at(derived(m), "proof", "from"), "scan") }),
		"scan without findings":    edit(func(m map[string]any) { delete(at(derived(m), "proof", "from", "scan"), "findings") }),
		"line tag without findings": edit(func(m map[string]any) {
			at(derived(m), "proof", "lines", "from", "tags", 0)["scanFindings"] = nil
		}),
		"finding without class": edit(func(m map[string]any) {
			delete(at(derived(m), "proof", "to", "scan", "findings", 0), "class")
		}),
		"tag at two commits": edit(func(m map[string]any) {
			at(derived(m), "proof", "lines", "from", "tags", 0)["commit"] = "0000000000000000000000000000000000000999"
		}),
		"bad version":          edit(func(m map[string]any) { derived(m)["to"] = "next" }),
		"bad line":             edit(func(m map[string]any) { at(derived(m), "proof", "lines", "from")["line"] = "x" }),
		"unknown attestation":  edit(func(m map[string]any) { at(derived(m), "attestation")["status"] = "maybe" }),
		"not attested, silent": edit(func(m map[string]any) { delete(at(derived(m), "attestation"), "reason") }),
		"attested, no family":  edit(func(m map[string]any) { at(derived(m), "attestation")["status"] = "attested" }),
		"attested withheld": edit(func(m map[string]any) {
			withheld(m)["attestation"] = map[string]any{"status": "attested", "line": "1.2", "families": []any{"f"}}
		}),
		"attestation of another line": edit(func(m map[string]any) { at(derived(m), "attestation")["line"] = "7.7" }),
	}
	for name, raw := range cases {
		code, out, stderr := runFindings("--out", findingsDir(t, raw))
		if code != 2 || out != "" || !strings.HasPrefix(stderr, "extract: ") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, stderr)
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
	for name, args := range map[string][]string{
		"too large":    {"--out", huge},
		"not regular":  {"--out", notRegular},
		"missing":      {"--out", t.TempDir()},
		"no --out":     nil,
		"extra arg":    {"--out", good, "more"},
		"unknown flag": {"--out", good, "--all"},
	} {
		code, out, stderr := runFindings(args...)
		if code != 2 || out != "" || stderr == "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, stderr)
		}
	}
	if _, _, stderr := runFindings("--out", huge); !strings.Contains(stderr, "larger than") {
		t.Fatalf("an oversized manifest is refused for another reason: %q", stderr)
	}
}
