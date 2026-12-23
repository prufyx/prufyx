// SPDX-License-Identifier: AGPL-3.0-only

package relnotes

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	commitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	commitC = "cccccccccccccccccccccccccccccccccccccccc"
	digestC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func base() Record {
	return Record{
		Component:  "pkg:github/example-owner/example-repo",
		Repository: "https://github.com/example-owner/example-repo",
		Derivation: Derivation,
		ReadAt:     "2026-12-23",
		ValidUntil: "2027-01-22",
		Releases: []Release{
			{Version: "1.2.0", Tag: "v1.2.0", Commit: commitA, Text: TextNone},
			{Version: "1.3.0", Tag: "v1.3.0", Commit: commitB, Text: TextPresent, TextDigest: digestC},
			{Version: "1.4.0", Tag: "v1.4.0", Commit: commitC, Text: TextPresent, TextDigest: digestC},
		},
	}
}

func section(t *testing.T, records ...Record) []byte {
	t.Helper()
	raw, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseAcceptsContractExample(t *testing.T) {
	raw := section(t, base())
	got, err := Parse(raw)
	if err != nil || len(got) != 1 || len(got[0].Releases) != 3 {
		t.Fatalf("Parse = %v, %v", got, err)
	}
	again, err := Marshal(got)
	if err != nil || string(again) != string(raw) {
		t.Fatalf("Marshal is not canonical: %s vs %s (%v)", again, raw, err)
	}
}

// The digest is fixed by the contract: compact JSON, the field order of the
// record, an absent textDigest left out, no trailing newline.
func TestRecordDigestIsFixed(t *testing.T) {
	r := base()
	r.Releases = r.Releases[:2]
	got, err := RecordDigest(r)
	if err != nil {
		t.Fatal(err)
	}
	const want = "sha256:5d6784c347c3b5d970c52543f48bd90c5a4df70c3e9dd74fb6670c3530bb06db"
	if got != want {
		t.Fatalf("RecordDigest = %s, want %s", got, want)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), `"textDigest":""`) || strings.HasSuffix(string(raw), "\n") {
		t.Fatalf("not compact: %s", raw)
	}
	bad := r
	bad.Derivation = "x"
	if _, err := RecordDigest(bad); !errors.Is(err, ErrDerivation) {
		t.Fatalf("an invalid record has a digest: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Record)
		want error
	}{
		{"component upper case", func(r *Record) { r.Component = "pkg:github/Example-Owner/example-repo" }, ErrComponent},
		{"component not github", func(r *Record) { r.Component = "pkg:oci/example-owner/example-repo" }, ErrComponent},
		{"repository of another project", func(r *Record) { r.Repository = "https://github.com/example-owner/other" }, ErrRepository},
		{"repository not https github", func(r *Record) { r.Repository = "http://github.com/example-owner/example-repo" }, ErrRepository},
		{"derivation", func(r *Record) { r.Derivation = "release-notes-address/2" }, ErrDerivation},
		{"readAt not a date", func(r *Record) { r.ReadAt = "2026-2-3" }, ErrDate},
		{"validUntil not a date", func(r *Record) { r.ValidUntil = "2027-02-30" }, ErrDate},
		{"validUntil 29 days", func(r *Record) { r.ValidUntil = "2027-01-21" }, ErrWindow},
		{"validUntil 31 days", func(r *Record) { r.ValidUntil = "2027-01-23" }, ErrWindow},
		{"no releases", func(r *Record) { r.Releases = []Release{} }, ErrCount},
		{"21 releases", func(r *Record) {
			r.Releases = nil
			for i := 0; i < 21; i++ {
				v := fmt.Sprintf("1.%d.0", i)
				r.Releases = append(r.Releases, Release{Version: v, Tag: "v" + v, Commit: commitA, Text: TextNone})
			}
		}, ErrCount},
		{"prerelease", func(r *Record) { r.Releases[1].Version, r.Releases[1].Tag = "1.3.0-rc.1", "v1.3.0-rc.1" }, ErrPrerelease},
		{"build suffix", func(r *Record) { r.Releases[1].Version = "1.3.0+b1" }, ErrPrerelease},
		{"two numbers", func(r *Record) { r.Releases[1].Version = "1.3" }, ErrVersion},
		{"leading zero", func(r *Record) { r.Releases[1].Version = "1.03.0" }, ErrVersion},
		{"unsorted", func(r *Record) { r.Releases[0], r.Releases[1] = r.Releases[1], r.Releases[0] }, ErrOrder},
		{"duplicate version", func(r *Record) { r.Releases[1].Version = "1.2.0"; r.Releases[1].Tag = "1.2.0" }, ErrDuplicate},
		{"duplicate tag", func(r *Record) { r.Releases[1].Tag = "v1.2.0"; r.Releases[1].Version = "1.2.0" }, ErrDuplicate},
		{"tag of another version", func(r *Record) { r.Releases[1].Tag = "v1.4.0" }, ErrTag},
		{"tag of a longer version", func(r *Record) { r.Releases[0].Tag = "v11.2.0" }, ErrTag},
		{"tag with a space", func(r *Record) { r.Releases[0].Tag = "v 1.2.0" }, ErrTag},
		{"tag with a percent", func(r *Record) { r.Releases[0].Tag = "%41v1.2.0" }, ErrTag},
		{"tag with dot dot", func(r *Record) { r.Releases[0].Tag = "a/../v1.2.0" }, ErrTag},
		{"tag with a dot segment", func(r *Record) { r.Releases[0].Tag = "a/./v1.2.0" }, ErrTag},
		{"tag with a dot segment first", func(r *Record) { r.Releases[0].Tag = "./v1.2.0" }, ErrTag},
		{"tag with an empty segment", func(r *Record) { r.Releases[0].Tag = "a//v1.2.0" }, ErrTag},
		{"repository owner folded from the Kelvin sign", func(r *Record) {
			r.Component, r.Repository = "pkg:github/kube/kube", "https://github.com/\u212Aube/kube"
		}, ErrRepository},
		{"repository name folded from the long s", func(r *Record) {
			r.Component, r.Repository = "pkg:github/example-owner/s", "https://github.com/example-owner/\u017F"
		}, ErrRepository},
		{"repository name is dot dot", func(r *Record) { r.Repository = "https://github.com/example-owner/.." }, ErrRepository},
		{"repository name is a dot", func(r *Record) { r.Repository = "https://github.com/example-owner/." }, ErrRepository},
		{"repository with a trailing slash", func(r *Record) { r.Repository += "/" }, ErrRepository},
		{"repository with a query", func(r *Record) { r.Repository += "?x=1" }, ErrRepository},
		{"tag with a quote", func(r *Record) { r.Releases[0].Tag = `x"v1.2.0` }, ErrTag},
		{"tag too long", func(r *Record) { r.Releases[0].Tag = strings.Repeat("a", 130) + "v1.2.0" }, ErrTag},
		{"commit short", func(r *Record) { r.Releases[0].Commit = commitA[:39] }, ErrCommit},
		{"commit upper case", func(r *Record) { r.Releases[0].Commit = strings.ToUpper(commitA) }, ErrCommit},
		{"present without digest", func(r *Record) { r.Releases[1].TextDigest = "" }, ErrText},
		{"none with digest", func(r *Record) { r.Releases[0].TextDigest = digestC }, ErrText},
		{"digest upper case", func(r *Record) { r.Releases[1].TextDigest = strings.ToUpper(digestC) }, ErrText},
		{"digest without prefix", func(r *Record) { r.Releases[1].TextDigest = digestC[7:] }, ErrText},
		{"text value", func(r *Record) { r.Releases[1].Text = "empty" }, ErrText},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := base()
			c.mut(&r)
			raw, _ := json.Marshal([]Record{r})
			_, err := Parse(raw)
			if !errors.Is(err, c.want) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse = %v, want %v", err, c.want)
			}
		})
	}
}

func TestShapeRefusals(t *testing.T) {
	good := string(section(t, base()))
	cases := []struct{ name, raw string }{
		{"text smuggled into the record", strings.Replace(good, `"releases":`, `"text":"hello","releases":`, 1)},
		{"title smuggled into a release", strings.Replace(good, `"text":"none"`, `"text":"none","title":"v1"`, 1)},
		{"summary smuggled into a release", strings.Replace(good, `"tag":"v1.2.0"`, `"tag":"v1.2.0","summary":"x"`, 1)},
		{"repeated member", strings.Replace(good, `"readAt":"2026-12-23"`, `"readAt":"2026-12-23","readAt":"2026-12-24"`, 1)},
		{"case folded member", strings.Replace(good, `"tag":"v1.2.0"`, `"tag":"v1.2.0","Tag":"v1.2.0"`, 1)},
		{"null member", strings.Replace(good, `"derivation":"release-notes-address/1"`, `"derivation":null`, 1)},
		{"null digest", strings.Replace(good, `"text":"none"`, `"text":"none","textDigest":null`, 1)},
		{"missing member", strings.Replace(good, `"validUntil":"2027-01-22",`, ``, 1)},
		{"missing release member", strings.Replace(good, `"commit":"`+commitA+`",`, ``, 1)},
		{"trailing data", good + `[]`},
		{"not an array", `{}`},
		{"empty array", `[]`},
		{"null", `null`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.raw == good {
				t.Fatal("the mutation changed nothing")
			}
			_, err := Parse([]byte(c.raw))
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse(%s) = %v, want a refusal", c.name, err)
			}
		})
	}
}

func TestSectionOrderAndDuplicates(t *testing.T) {
	a, b := base(), base()
	a.Component, a.Repository = "pkg:github/aaa/one", "https://github.com/aaa/one"
	b.Component, b.Repository = "pkg:github/bbb/two", "https://github.com/bbb/two"
	if _, err := Parse(section(t, a, b)); err != nil {
		t.Fatalf("ascending components refused: %v", err)
	}
	if _, err := Parse(section(t, b, a)); !errors.Is(err, ErrSectionOrder) {
		t.Fatalf("descending components: %v", err)
	}
	if _, err := Parse(section(t, a, a)); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("one component twice: %v", err)
	}
}

// What the parser cannot see: it reads one record, not the repository. A gap
// between two listed versions (1.2.0, then 1.5.0) is a record that may be
// right (upstream never published 1.3 and 1.4) and so it is accepted; that
// every final tag is listed is for the gate, which reads the tags.
func TestGapInTheListIsNotVisibleToTheParser(t *testing.T) {
	r := base()
	r.Releases = []Release{
		{Version: "1.2.0", Tag: "v1.2.0", Commit: commitA, Text: TextNone},
		{Version: "1.5.0", Tag: "v1.5.0", Commit: commitB, Text: TextNone},
	}
	if _, err := Parse(section(t, r)); err != nil {
		t.Fatalf("a gap is not something the parser can refuse: %v", err)
	}
}

func TestTagsThatNeedEscaping(t *testing.T) {
	repo := "https://github.com/example-owner/example-repo"
	cases := []struct{ tag, want string }{
		{"v1.2.0", repo + "/releases/tag/v1.2.0"},
		{"release/v1.2.0", repo + "/releases/tag/release/v1.2.0"},
		{"v1.2.0+build", repo + "/releases/tag/v1.2.0%2Bbuild"},
		{"app@1.2.0", repo + "/releases/tag/app%401.2.0"},
		{"a b", repo + "/releases/tag/a%20b"},
		{"a%b", repo + "/releases/tag/a%25b"},
		{"a?b#c", repo + "/releases/tag/a%3Fb%23c"},
		{"é", repo + "/releases/tag/%C3%A9"},
	}
	for _, c := range cases {
		if got := Address(repo, c.tag); got != c.want {
			t.Errorf("Address(%q) = %s, want %s", c.tag, got, c.want)
		}
	}
	// The parser admits the names that need escaping and are plain tag names.
	r := base()
	r.Releases = []Release{
		{Version: "1.2.0", Tag: "app@1.2.0", Commit: commitA, Text: TextNone},
		{Version: "1.3.0", Tag: "release/v1.3.0", Commit: commitB, Text: TextNone},
	}
	got, err := Parse(section(t, r))
	if err != nil {
		t.Fatal(err)
	}
	if a := got[0].Address(got[0].Releases[0]); !strings.HasSuffix(a, "/releases/tag/app%401.2.0") {
		t.Fatalf("address %s", a)
	}
}

func TestCurrent(t *testing.T) {
	r := base()
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	if !r.Current(at("2026-12-23T00:00:00Z")) || !r.Current(at("2027-01-22T23:59:59Z")) {
		t.Fatal("a record is current through the end of validUntil")
	}
	if r.Current(at("2027-01-23T00:00:00Z")) {
		t.Fatal("a record after validUntil is not current")
	}
	bad := r
	bad.ValidUntil = "x"
	if bad.Current(at("2026-12-23T00:00:00Z")) {
		t.Fatal("an unreadable date is never current")
	}
}

func TestStep(t *testing.T) {
	r := base() // 1.2.0 none, 1.3.0, 1.4.0
	versions := func(s Step) string {
		var v []string
		for _, rel := range s.Inside {
			v = append(v, rel.Version)
		}
		return strings.Join(v, ",")
	}
	cases := []struct {
		name, from, to, inside string
		before, after, ok      bool
	}{
		{"three releases, one without text", "1.1.0", "1.4.0", "1.2.0,1.3.0,1.4.0", true, false, true},
		{"inside the window, start excluded", "1.2.0", "1.4.0", "1.3.0,1.4.0", false, false, true},
		{"end included", "1.2.0", "1.3.0", "1.3.0", false, false, true},
		{"starts before the oldest", "1.0.0", "1.3.0", "1.2.0,1.3.0", true, false, true},
		{"ends after the newest", "1.3.0", "1.9.0", "1.4.0", false, true, true},
		{"both ends outside", "1.0.0", "2.0.0", "1.2.0,1.3.0,1.4.0", true, true, true},
		{"wholly before the window", "0.8.0", "1.0.0", "", true, false, true},
		{"wholly after the window", "1.5.0", "1.9.0", "", false, true, true},
		{"v prefix", "v1.2.0", "v1.3.0", "1.3.0", false, false, true},
		{"not up", "1.3.0", "1.3.0", "", false, false, false},
		{"down", "1.4.0", "1.3.0", "", false, false, false},
		{"prerelease end", "1.2.0", "1.4.0-rc.1", "", false, false, false},
		{"other scheme", "2026.12", "1.4.0", "", false, false, false},
	}
	for _, c := range cases {
		s, ok := r.Step(c.from, c.to)
		if ok != c.ok || versions(s) != c.inside || s.BeforeOldest != c.before || s.AfterNewest != c.after {
			t.Errorf("%s: Step(%s,%s) = %q before=%v after=%v ok=%v", c.name, c.from, c.to, versions(s), s.BeforeOldest, s.AfterNewest, ok)
		}
	}
}

func TestIndexCopies(t *testing.T) {
	r := base()
	ix := NewIndex([]Record{r})
	r.Releases[0].Tag = "changed"
	got, ok := ix.For(r.Component)
	if !ok || got.Releases[0].Tag != "v1.2.0" {
		t.Fatal("the index shares memory with its input")
	}
	got.Releases[0].Tag = "changed"
	again, _ := ix.For(r.Component)
	if again.Releases[0].Tag != "v1.2.0" {
		t.Fatal("the index shares memory with its output")
	}
	if _, ok := ix.For("pkg:github/none/none"); ok {
		t.Fatal("found a record that is not there")
	}
}

// The repository may differ from the component in ASCII letter case only.
func TestRepositoryFoldsAsciiCaseOnly(t *testing.T) {
	r := base()
	r.Component = "pkg:github/example-owner/example-repo"
	r.Repository = "https://github.com/Example-Owner/Example-Repo"
	if err := r.Validate(); err != nil {
		t.Fatalf("ASCII case difference refused: %v", err)
	}
}
