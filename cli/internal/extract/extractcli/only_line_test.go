// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

const (
	olK8s   = "pkg:github/kubernetes/kubernetes"
	olRule  = "kubernetes.served-api-removal."
	olRule1 = olRule + "flowcontrol-apiserver-k8s-io-v1beta3.1-31-0-to-1-32-0"
)

// onlyLineRun writes a served-api run derived at the given time, without the
// one rule the shipped registry lacks and without attestations.
func onlyLineRun(t *testing.T, at string) string {
	t.Helper()
	const unregistered = "kubernetes.served-api-removal.authentication-k8s-io-v1beta1.1-32-0-to-1-33-0"
	dir := filepath.Join(t.TempDir(), "out")
	if code, _, errs := run("run", "--extractor", "k8s.served-api-removal", "--fixture", "../k8sservedapis/testdata/fixture", "--out", dir, "--derived-at", at); code != 0 {
		t.Fatalf("run: %d %s", code, errs)
	}
	var entries []map[string]any
	if err := json.Unmarshal(readFile(t, filepath.Join(dir, "candidates.json")), &entries); err != nil {
		t.Fatal(err)
	}
	kept := entries[:0]
	for _, e := range entries {
		if e["rule"].(map[string]any)["id"] != unregistered {
			kept = append(kept, e)
		}
	}
	var m map[string]any
	if err := json.Unmarshal(readFile(t, filepath.Join(dir, "manifest.json")), &m); err != nil {
		t.Fatal(err)
	}
	for _, p := range m["pairs"].([]any) {
		pair := p.(map[string]any)
		rules := []any{}
		for _, r := range pair["rules"].([]any) {
			if r != unregistered {
				rules = append(rules, r)
			}
		}
		pair["rules"] = rules
	}
	outs := m["outputs"].(map[string]any)
	delete(outs, "attestations.json")
	os.Remove(filepath.Join(dir, "attestations.json"))
	cand, err := extract.Canonical(kept)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cand)
	outs["candidates.json"] = "sha256:" + hex.EncodeToString(sum[:])
	man, err := extract.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"candidates.json": cand, "manifest.json": man} {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The shipped pack, less its kubernetes rules, so the run's rules do not collide.
func onlyLinePack(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"rules.json", "landscape-projects.json", "priority-portfolio.json"} {
		if err := os.WriteFile(filepath.Join(dir, f), shippedFile(t, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pack := filepath.Join(dir, "rules.json")
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(readFile(t, pack), &doc); err != nil {
		t.Fatal(err)
	}
	var entries, kept []json.RawMessage
	if err := json.Unmarshal(doc["entries"], &entries); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		var v struct {
			Project string `json:"project"`
			Rule    struct {
				Subject struct{ To string } `json:"subject"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(e, &v); err != nil {
			t.Fatal(err)
		}
		if !(v.Project == "kubernetes" && strings.HasPrefix(v.Rule.Subject.To, "1.")) {
			kept = append(kept, e)
		}
	}
	doc["entries"], _ = json.Marshal(kept)
	raw, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(pack, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return pack
}

// --only-line reaches the renewal from the command line: it renews the named
// line's rules and nothing else, and refuses what it cannot renew.
func TestApplyOnlyLineCommand(t *testing.T) {
	pack := onlyLinePack(t)
	first := onlyLineRun(t, "2026-10-02T00:00:00Z")
	if code, _, errs := run("apply", "--out", first, "--pack", pack); code != 0 {
		t.Fatalf("apply: %d %s", code, errs)
	}
	// Age the stored rules: an earlier build of the same extractor.
	var entries []struct {
		Rule struct {
			Evidence struct {
				Extractor struct {
					CodeDigest string `json:"codeDigest"`
				} `json:"extractor"`
			} `json:"evidence"`
		} `json:"rule"`
	}
	if err := json.Unmarshal(readFile(t, filepath.Join(first, "candidates.json")), &entries); err != nil || len(entries) == 0 {
		t.Fatalf("candidates: %v", err)
	}
	digest := entries[0].Rule.Evidence.Extractor.CodeDigest
	if digest == "" {
		t.Fatal("no code digest")
	}
	aged := bytes.ReplaceAll(readFile(t, pack), []byte(digest), []byte("sha256:"+strings.Repeat("0", 64)))
	if err := os.WriteFile(pack, aged, 0o644); err != nil {
		t.Fatal(err)
	}
	second := onlyLineRun(t, "2026-10-04T00:00:00Z")
	line := func(l string) string { return olK8s + " " + l }

	for _, args := range [][]string{
		{"apply", "--out", second, "--pack", pack, "--only-line", line("1.32")},
		{"apply", "--out", second, "--pack", pack, "--renew-attestations", "--withdraw", "--only-line", line("1.32")},
		{"apply", "--out", second, "--pack", pack, "--renew-attestations", "--rules-only", "--only-line", line("1.32")},
		{"apply", "--out", second, "--pack", pack, "--renew-attestations", "--quiet-lines-only", "--only-line", line("1.32")},
		{"apply", "--out", second, "--pack", pack, "--renew-attestations", "--only-line", line("9.99")},
		{"apply", "--out", second, "--pack", pack, "--renew-attestations", "--only-line", line("1.32"), "--only-line", line("9.99")},
		{"apply", "--out", second, "--pack", pack, "--renew-attestations", "--only-line"},
	} {
		code, out, errs := run(args...)
		if code != 2 || out != "" || !bytes.Equal(readFile(t, pack), aged) {
			t.Fatalf("%v: exit %d\n%s\n%s", args, code, out, errs)
		}
	}

	code, out, errs := run("apply", "--out", second, "--pack", pack, "--renew-attestations", "--only-line", line("1.32"))
	if code != 0 || !strings.Contains(out, "renewed 1 rule(s)") || !strings.Contains(out, "renewed rule "+olRule1) || strings.Contains(out, "autoscaling") {
		t.Fatalf("one line: %d\n%s\n%s", code, out, errs)
	}
	if bytes.Equal(readFile(t, pack), aged) {
		t.Fatal("the named line was not renewed")
	}
	// The line is current now: naming it again renews nothing and is refused.
	one := readFile(t, pack)
	if code, out, _ := run("apply", "--out", second, "--pack", pack, "--renew-attestations", "--only-line", line("1.32")); code != 2 || out != "" || !bytes.Equal(readFile(t, pack), one) {
		t.Fatalf("again: %d %s", code, out)
	}
	code, out, errs = run("apply", "--out", second, "--pack", pack, "--renew-attestations", "--only-line", line("1.25"))
	if code != 0 || !strings.Contains(out, "renewed 4 rule(s)") || strings.Contains(out, olRule1) {
		t.Fatalf("other line: %d\n%s\n%s", code, out, errs)
	}
	// The flag is repeatable: both lines at once renew all five rules.
	if err := os.WriteFile(pack, aged, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs = run("apply", "--out", second, "--pack", pack, "--renew-attestations", "--only-line", line("1.25"), "--only-line", line("1.32"))
	if code != 0 || !strings.Contains(out, "renewed 5 rule(s)") {
		t.Fatalf("both lines: %d\n%s\n%s", code, out, errs)
	}
}
