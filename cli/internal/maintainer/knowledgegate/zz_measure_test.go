// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

// Throwaway measurement, never merged.

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/extractcli"
)

type measureRecord struct {
	file, section, id, version, digest, derivedAt, validUntil string
}

func measureWalk(v any, file, section string, parent map[string]any, out *[]measureRecord) {
	switch t := v.(type) {
	case map[string]any:
		if x, ok := t["extractor"].(map[string]any); ok {
			if d, ok := x["codeDigest"].(string); ok {
				s := func(m map[string]any, k string) string { r, _ := m[k].(string); return r }
				*out = append(*out, measureRecord{file, section, s(x, "id"), s(x, "version"), d, s(t, "derivedAt"), s(t, "validUntil")})
			}
		}
		for k, c := range t {
			sec := section
			if sec == "" {
				sec = k
			}
			measureWalk(c, file, sec, t, out)
		}
	case []any:
		for _, c := range t {
			measureWalk(c, file, section, parent, out)
		}
	}
}

func TestZZMeasure(t *testing.T) {
	root := "../../.."
	var records []measureRecord
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "vendor" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".json") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var doc any
		if json.Unmarshal(raw, &doc) != nil {
			return nil
		}
		measureWalk(doc, strings.TrimPrefix(p, root+"/"), "", nil, &records)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	catalog := extractcli.Catalog()
	current := map[string][2]string{}
	var lines []string
	for id, spec := range catalog {
		ex := spec.New(1)
		dir, own := ex.(extract.CodeSource).SourceFiles()
		files, err := extract.CodeFiles(extract.FrameworkSource(), extract.SourceSet{Dir: dir, Files: own})
		if err != nil {
			t.Fatal(err)
		}
		current[id] = [2]string{ex.Version(), extract.CodeDigest(files)}
		lines = append(lines, id+" "+ex.Version()+" "+current[id][1])
	}
	sort.Strings(lines)
	if out := os.Getenv("MEASURE_DIGESTS"); out != "" {
		if err := os.WriteFile(out, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	totals, refused, refusedIDs := map[string]int{}, map[string]int{}, map[string]int{}
	konveyor := map[string]int{}
	for _, r := range records {
		group := r.file + " " + r.section
		if strings.HasPrefix(r.id, "crd.version-removal.") {
			group += " [crd]"
		} else {
			group += " [other-family]"
		}
		totals[group]++
		c, ok := current[r.id]
		match := ok && c[0] == r.version && c[1] == r.digest
		if !match {
			refused[group]++
			refusedIDs[r.id]++
		}
		if r.id == "crd.version-removal.konveyor" {
			konveyor[fmt.Sprintf("%s match=%t", group, match)]++
		}
	}
	fmt.Printf("CATALOG %d extractors; RECORDS %d\n", len(catalog), len(records))
	for _, g := range measureKeys(totals) {
		fmt.Printf("GROUP %s: total=%d mismatch=%d\n", g, totals[g], refused[g])
	}
	n := 0
	for _, v := range refused {
		n += v
	}
	fmt.Printf("MISMATCH total=%d ids=%d\n", n, len(refusedIDs))
	for _, id := range measureKeys(refusedIDs) {
		fmt.Printf("MISMATCHID %s %d\n", id, refusedIDs[id])
	}
	for _, k := range measureKeys(konveyor) {
		fmt.Printf("KONVEYOR %s: %d\n", k, konveyor[k])
	}
	// The gate's own comparison, run against the real upstream, for one id.
	want := os.Getenv("MEASURE_REDERIVE")
	if want == "" {
		return
	}
	src := &GitHubSource{}
	defer src.Close()
	done := map[rederiveKey]bool{}
	for _, r := range records {
		k := rederiveKey{r.id, r.version, r.digest, r.derivedAt, r.validUntil}
		if r.id != want || done[k] {
			continue
		}
		done[k] = true
		_, _, err := rederiveGroup(context.Background(), src, catalog, 1, k)
		if err != nil {
			fmt.Printf("GATE re-derivation failed: %s\n", err)
		} else {
			fmt.Printf("GATE re-derived %s %s\n", r.id, r.derivedAt)
		}
		break
	}
}

func measureKeys(m map[string]int) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
