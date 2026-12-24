// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/prufyx/prufyx/cli/internal/communityapp"
	"github.com/prufyx/prufyx/cli/internal/rendercompare"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
	"github.com/prufyx/prufyx/cli/internal/updaterender"
)

// versionWords in a field name, or in one above it, make any value a version. A
// name is cut into its words: stage and percentage hold no tag.
var versionWords = []string{"version", "versions", "tag", "tags", "image", "images", "revision", "revisions", "chart", "charts",
	"release", "releases", "channel", "channels"}

// compounds are endings of a word written without a cut, such as dockertag.
var compounds = []string{"version", "versions", "tag", "tags", "image", "images", "revision", "chart", "charts"}

// noVersionFields are fields of Kubernetes that hold one of the words.
var noVersionFields = []string{"imagepullpolicy", "imagepullsecrets", "revisionhistorylimit"}

// words cuts a name at everything that is no letter or digit and where camel
// case does, and writes the parts in lower case.
func words(name string) []string {
	var out []string
	var part []rune
	cut := func() {
		if len(part) > 0 {
			out = append(out, strings.ToLower(string(part)))
			part = part[:0]
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			cut()
			continue
		case unicode.IsUpper(r) && i > 0 && (!unicode.IsUpper(runes[i-1]) || i+1 < len(runes) && unicode.IsLower(runes[i+1])):
			cut()
		}
		part = append(part, r)
	}
	cut()
	return out
}

func versionName(key string) bool {
	if slices.Contains(noVersionFields, strings.ToLower(key)) {
		return false
	}
	return slices.ContainsFunc(words(key), func(word string) bool {
		word = strings.TrimRight(word, "0123456789")
		if slices.Contains(versionWords, word) {
			return true
		}
		return word != "conversion" && word != "inversion" && word != "stag" &&
			slices.ContainsFunc(compounds, func(end string) bool { return strings.HasSuffix(word, end) })
	})
}

// chartVersionOnly says that a Chart.yaml differs in nothing but the chart's own
// version, beside a change of the values of that chart, and that no template
// makes an image of that version.
func chartVersionOnly(name string, sides [2]folder) (bool, error) {
	dir := path.Dir(name)
	beside := path.Join(dir, "values.yaml")
	old, inBefore := sides[0].entries[beside]
	next, inAfter := sides[1].entries[beside]
	if path.Base(name) != "Chart.yaml" || !inBefore || !inAfter || old == next || !stepOnly(name, sides, updaterender.Plan{}) {
		return false, nil
	}
	prefix := path.Join(dir, "templates") + "/"
	for _, side := range sides {
		for _, file := range slices.Sorted(maps.Keys(side.entries)) {
			if !strings.HasPrefix(file, prefix) {
				continue
			}
			if side.entries[file].kind != regular {
				return false, nil
			}
			raw, err := side.read(file)
			if err != nil {
				return false, err
			}
			for _, line := range strings.Split(string(raw), "\n") {
				lower := strings.ToLower(line)
				if strings.Contains(line, ".Chart.Version") && (strings.Contains(lower, "image") || strings.Contains(lower, "tag:")) {
					return false, nil
				}
			}
		}
	}
	return true, nil
}

// objects are the fields of each document of a file by the kind, namespace and
// name of its object. It is false when a document is no object named once.
func objects(raw []byte) (map[string]map[string]field, bool) {
	read, ok := values(raw)
	if !ok {
		return nil, false
	}
	documents := map[string]map[string]field{}
	for at, value := range read {
		document, rest, _ := strings.Cut(at, "/")
		if documents[document] == nil {
			documents[document] = map[string]field{}
		}
		documents[document][rest] = value
	}
	out := map[string]map[string]field{}
	for _, fields := range documents {
		// An empty document.
		if only, ok := fields[""]; ok && len(fields) == 1 && (only.value == "" || only.value == "null") {
			continue
		}
		kind, name := fields[`"kind"`].value, fields[`"metadata"/"name"`].value
		id := kind + "\x00" + fields[`"metadata"/"namespace"`].value + "\x00" + name
		if fields[`"apiVersion"`].value == "" || kind == "" || kind == "List" || name == "" || out[id] != nil {
			return nil, false
		}
		out[id] = fields
	}
	return out, true
}

// newObjects says that all that is new in a file that can name a version is the
// apiVersion of an object, with nothing else of it changed, or an added object
// without a version-like field. Whether the API is served is not said here.
func newObjects(before, after []byte) bool {
	old, okOld := objects(before)
	next, okNext := objects(after)
	if !okOld || !okNext {
		return false
	}
	moved := false
	for id, was := range old {
		is, kept := next[id]
		if !kept {
			return false
		}
		otherAPI := was[`"apiVersion"`].value != is[`"apiVersion"`].value
		moved = moved || otherAPI
		if len(was) != len(is) && otherAPI {
			return false
		}
		for _, sides := range [2][2]map[string]field{{was, is}, {is, was}} {
			for at, value := range sides[0] {
				other, ok := sides[1][at]
				if ok && other == value || at == `"apiVersion"` {
					continue
				}
				if otherAPI || !harmless(value) {
					return false
				}
			}
		}
	}
	for id, is := range next {
		if old[id] != nil {
			continue
		}
		moved = true
		for at, value := range is {
			if at != `"apiVersion"` && at != `"kind"` && !harmless(value) {
				return false
			}
		}
	}
	return moved
}

// provenServed says that the Kubernetes version given with --to serves every
// object of the file. Without --to, or when the check could not be done, it does
// not.
func provenServed(ctx context.Context, o Options, raw []byte) (bool, error) {
	declared := declaredOf(o, updaterender.Plan{})
	if !slices.Contains(declared, "--to") {
		return false, nil
	}
	work, err := os.MkdirTemp("", "prufyx-served-")
	if err != nil {
		return false, errWork
	}
	defer os.RemoveAll(work)
	old, next := filepath.Join(work, "old.yaml"), filepath.Join(work, "new.yaml")
	if os.WriteFile(old, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: prufyx-none}\n"), 0o600) != nil ||
		os.WriteFile(next, raw, 0o600) != nil {
		return false, errWork
	}
	args := append([]string{"compare", "--old", old, "--new", next, "--plain-files", "--format", "json", "--fail-on", scanrun.FailOnNone}, declared...)
	var out bytes.Buffer
	code := communityapp.RunCLI(ctx, args, &out, io.Discard, o.Version)
	if code == communityapp.ExitIntegrity {
		return false, fmt.Errorf("the comparison failed the knowledge integrity check")
	}
	var compared rendercompare.Report
	if code != communityapp.ExitOK || json.Unmarshal(out.Bytes(), &compared) != nil || compared.Schema != rendercompare.Schema {
		return false, nil
	}
	return slices.ContainsFunc(compared.Checks, func(check rendercompare.Check) bool {
		return check.ID == "api-versions" && check.Done && len(check.Findings) == 0
	}), nil
}
