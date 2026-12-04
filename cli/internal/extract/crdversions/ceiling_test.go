// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// kbind v2.0.0 has no deploy/crd directory, where its target reads the
// definitions. The target stops below 2.0.0: no pair, rule or attestation
// until the new location is reviewed.
func TestKbindStopsBelowCeiling(t *testing.T) {
	tg, ok := TargetFor("kbind")
	if !ok {
		t.Fatal("no kbind target")
	}
	if tg.MaxBefore != [2]int{2, 0} {
		t.Fatalf("maxBefore %v, want 2.0", tg.MaxBefore)
	}
	idx := extract.ReleaseIndex{Repo: extract.RepoRef{Key: tg.Repo}}
	for _, name := range []string{"v0.8.0", "v1.8.0", "v1.9.0", "v1.9.1", "v2.0.0", "v2.0.1", "v2.1.0", "v3.0.0", "v10.0.0"} {
		idx.Tags = append(idx.Tags, extract.Tag{Name: name, Commit: commitOf(name)})
	}
	var got []string
	for _, p := range New(tg).Pairs(idx) {
		got = append(got, p.From+">"+p.To)
	}
	if want := []string{"0.8.0>1.8.0", "1.8.0>1.9.0"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("pairs %v, want %v", got, want)
	}
	raw, err := fs.ReadFile(source, TargetFileName("kbind"))
	if err != nil || !strings.Contains(string(raw), `"maxBefore": "2.0.0"`) {
		t.Fatalf("the ceiling is not in the digest-covered target file: %s %v", raw, err)
	}
	_, view := New(tg).SourceFiles()
	if covered, err := fs.ReadFile(view, TargetFileName("kbind")); err != nil || string(covered) != string(raw) {
		t.Fatalf("the code digest does not read the target file: %v", err)
	}
}

// Only kbind has a ceiling: every other target reads its releases as before.
func TestOnlyKbindHasACeiling(t *testing.T) {
	for _, tg := range Targets {
		if tg.Project != "kbind" && tg.MaxBefore != [2]int{} {
			t.Errorf("%s: maxBefore %v", tg.Project, tg.MaxBefore)
		}
	}
}

func ceilingSynth() synthRepo {
	a := func(v ...string) map[string]string {
		return map[string]string{"deploy/crds/a.yaml": crd("Alpha", v...)}
	}
	return newSynth(
		release{"v1.0.0", a("v1beta1", "v1")},
		release{"v1.1.0", a("v1")},
		// 1.2 is withheld at its first release: no definition to read.
		release{"v1.2.0", map[string]string{"README.md": "moved\n"}},
		release{"v1.3.0", a("v1alpha1", "v1")},
		release{"v1.4.0", a("v1")},
		release{"v2.0.0", map[string]string{"README.md": "moved\n"}},
		release{"v2.1.0", a("v1")},
	)
}

// A ceiling only takes pairs away: what is derived below it is what was
// derived without it, withheld pairs included, and nothing names a release at
// or above it.
func TestCeilingOnlyRemovesPairs(t *testing.T) {
	s := ceilingSynth()
	plain := synthTarget()
	capped := synthTarget()
	capped.MaxBefore = [2]int{2, 0}
	open, closed := runSynth(t, plain, s), runSynth(t, capped, s)

	var kept []extract.PairRecord
	for _, p := range open.Manifest.Pairs {
		if !strings.HasPrefix(p.To, "2.") && !strings.HasPrefix(p.From, "2.") {
			kept = append(kept, p)
		}
	}
	if len(kept) == len(open.Manifest.Pairs) || len(kept) != 4 {
		t.Fatalf("pairs without a ceiling %+v", open.Manifest.Pairs)
	}
	a, _ := json.Marshal(kept)
	b, _ := json.Marshal(closed.Manifest.Pairs)
	if string(a) != string(b) {
		t.Fatalf("pairs below the ceiling changed:\n%s\n%s", a, b)
	}
	for _, e := range closed.Entries {
		raw, _ := json.Marshal(e.Rule)
		for _, bound := range []string{`"from":"2.`, `"to":"2.`, `"gte":"2.`, `"lt":"2.`} {
			if strings.Contains(string(raw), bound) {
				t.Fatalf("a rule names a release at the ceiling: %s", raw)
			}
		}
	}
	for _, att := range closed.Attestations {
		raw, _ := json.Marshal(att)
		if strings.Contains(string(raw), `"line":"2.`) || strings.Contains(string(raw), `"version":"2.`) {
			t.Fatalf("an attestation names a release at the ceiling: %s", raw)
		}
	}
	if len(closed.Entries) == 0 {
		t.Fatal("no rule below the ceiling: the comparison proves nothing")
	}
}

// A pair that reaches the ceiling is refused even when it is handed to the
// extractor directly, whatever its version or tag fields claim.
func TestCeilingRefusesADirectPair(t *testing.T) {
	s := ceilingSynth()
	tg := synthTarget()
	tg.MaxBefore = [2]int{2, 0}
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := func(from, fromTag, to, toTag string) extract.VersionPair {
		return extract.VersionPair{Repo: repo, From: from, FromTag: fromTag, FromCommit: commitOf(fromTag), To: to, ToTag: toTag, ToCommit: commitOf(toTag)}
	}
	for name, p := range map[string]extract.VersionPair{
		"into the ceiling":            pair("1.4.0", "v1.4.0", "2.0.0", "v2.0.0"),
		"above the ceiling":           pair("2.0.0", "v2.0.0", "2.1.0", "v2.1.0"),
		"from above":                  pair("2.1.0", "v2.1.0", "1.4.0", "v1.4.0"),
		"later version, earlier tag":  pair("1.3.0", "v1.3.0", "2.0.0", "v1.4.0"),
		"earlier version, later tag":  pair("1.3.0", "v1.3.0", "1.4.0", "v2.1.0"),
		"unreadable later tag":        pair("1.3.0", "v1.3.0", "1.4.0", "main"),
		"unreadable earlier tag":      pair("1.3.0", "main", "1.4.0", "v1.4.0"),
		"unreadable version":          pair("1.3.0", "v1.3.0", "next", "v1.4.0"),
		"short version at the bound":  pair("1.3.0", "v1.3.0", "2.0", "v1.4.0"),
		"release candidate as target": pair("1.3.0", "v1.3.0", "1.4.0", "v2.0.0-rc.1"),
	} {
		x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
		res, err := x.Extract(context.Background(), s, p)
		var w *extract.Withheld
		if !errors.As(err, &w) || !strings.Contains(w.Reason, "maxBefore 2.0.0") {
			t.Errorf("%s: err %v", name, err)
		}
		if len(res.Candidates) != 0 || len(res.Attestations) != 0 {
			t.Errorf("%s: claims %+v", name, res)
		}
	}
}

func TestMaxBeforeIsValidatedStrictly(t *testing.T) {
	raw, err := fs.ReadFile(source, TargetFileName("kbind"))
	must(t, err)
	// The fixture is the kbind target file with exactly the ceiling a case
	// names, whatever the shipped file holds.
	plain := regexp.MustCompile(`\n\s*"maxBefore": "[^"]*",`).ReplaceAllString(string(raw), "")
	const anchor = `"minFrom": "0.3",`
	if !strings.Contains(plain, anchor) || strings.Contains(plain, "maxBefore") {
		t.Fatal("no place for a ceiling in the fixture")
	}
	if tg, err := LoadTarget(TargetFileName("kbind"), []byte(plain)); err != nil || tg.MaxBefore != [2]int{} {
		t.Fatalf("without a ceiling: %v %v", tg.MaxBefore, err)
	}
	load := func(value string) (Target, error) {
		return LoadTarget(TargetFileName("kbind"), []byte(strings.Replace(plain, anchor, anchor+"\n    \"maxBefore\": "+value+",", 1)))
	}
	for _, ok := range []string{`"2.0.0"`, `"0.4.0"`, `"1.9.0"`} {
		if tg, err := load(ok); err != nil || tg.MaxBefore == [2]int{} {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`""`, `null`, `2`, `["2.0.0"]`, `"2"`, `"2.0"`, `"2.0.1"`, `"2.0.00"`, `"02.0.0"`, `"2.00.0"`, `"v2.0.0"`,
		`"2.0.0-rc.1"`, `"2.0.0+x"`, `" 2.0.0"`, `"2.0.0 "`, `"2.0.0\n"`, `"10000.0.0"`,
		// Not above the first line a pair may start from (0.3).
		`"0.3.0"`, `"0.2.0"`, `"0.0.0"`,
	} {
		if _, err := load(bad); err == nil || !strings.Contains(err.Error(), "maxBefore") {
			t.Errorf("%s: err %v", bad, err)
		}
	}
	// Calendar release schemes read unreadable tags into lines: no ceiling.
	calver := Target{ReleaseScheme: SchemeCalverEdge, MinFrom: [2]int{0, 3}}
	err = targetJSON{MaxBefore: json.RawMessage(`"26.0.0"`)}.ceiling(&calver)
	if err == nil || !strings.Contains(err.Error(), "releaseScheme") || calver.MaxBefore != [2]int{} {
		t.Errorf("release scheme with a ceiling: %v %v", err, calver.MaxBefore)
	}
}
