// SPDX-License-Identifier: AGPL-3.0-only

package projectfile

import (
	"errors"
	"strings"
	"testing"
)

const minimal = `apiVersion: prufyx.io/v1alpha1
kind: ProjectSources
repository: example/operator
products:
  - name: operator
    tagPrefix: v
`

// with returns the minimal file with more lines below the product.
func with(lines string) string { return minimal + lines }

func wantCode(t *testing.T, err error, code Code) *Error {
	t.Helper()
	var refused *Error
	if !errors.As(err, &refused) {
		t.Fatalf("want %s, got %v", code, err)
	}
	if refused.Code != code {
		t.Fatalf("want %s, got %v", code, refused)
	}
	return refused
}

func TestParseMinimal(t *testing.T) {
	file, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if file.Repository != "example/operator" || len(file.Products) != 1 || file.Products[0].Name != "operator" || file.Products[0].TagPrefix != "v" {
		t.Fatalf("%+v", file)
	}
}

func TestParseEveryField(t *testing.T) {
	file, err := Parse([]byte(with(`    definitions:
      - path: config/crd/bases
    chart:
      repository: example/charts
      path: charts/operator
      tagPrefix: operator-
    changelog: CHANGELOG.md
otherTags: [nightly-, docs-]
`)))
	if err != nil {
		t.Fatal(err)
	}
	p := file.Products[0]
	if len(p.Definitions) != 1 || p.Definitions[0] != "config/crd/bases" || p.Changelog != "CHANGELOG.md" {
		t.Fatalf("%+v", p)
	}
	if p.Chart == nil || p.Chart.Repository != "example/charts" || p.Chart.Path != "charts/operator" || p.Chart.TagPrefix == nil || *p.Chart.TagPrefix != "operator-" {
		t.Fatalf("%+v", p.Chart)
	}
	if len(file.OtherTags) != 2 {
		t.Fatalf("%v", file.OtherTags)
	}
}

// A plain 1.2.3 tag form is a product with an empty prefix, written as such.
func TestParseEmptyTagPrefix(t *testing.T) {
	file, err := Parse([]byte(strings.Replace(minimal, "tagPrefix: v", `tagPrefix: ""`, 1)))
	if err != nil || file.Products[0].TagPrefix != "" {
		t.Fatal(file, err)
	}
}

func TestParseCRLF(t *testing.T) {
	if _, err := Parse([]byte(strings.ReplaceAll(minimal, "\n", "\r\n"))); err != nil {
		t.Fatal(err)
	}
}

func replace(old, new string) string { return strings.Replace(minimal, old, new, 1) }

func TestParseRefusals(t *testing.T) {
	many := "apiVersion: prufyx.io/v1alpha1\nkind: ProjectSources\nrepository: example/operator\nproducts:\n"
	for i := 0; i < 11; i++ {
		many += "  - name: p" + string(rune('a'+i)) + "\n    tagPrefix: p" + string(rune('a'+i)) + "-\n"
	}
	paths := "    definitions:\n"
	for i := 0; i < 11; i++ {
		paths += "      - path: d" + string(rune('a'+i)) + "\n"
	}
	charts := "apiVersion: prufyx.io/v1alpha1\nkind: ProjectSources\nrepository: example/operator\nproducts:\n"
	for i := 0; i < 4; i++ {
		c := string(rune('a' + i))
		charts += "  - name: p" + c + "\n    tagPrefix: p" + c + "-\n    chart: {repository: example/c" + c + ", path: chart}\n"
	}
	cases := []struct {
		name string
		raw  string
		code Code
	}{
		{"empty", "", FieldMissing},
		{"comment only", "# nothing\n", FieldMissing},
		{"too large", with("# " + strings.Repeat("a", MaxBytes) + "\n"), FileTooLarge},
		{"non ascii", with("# caf\xc3\xa9\n"), ValueNotAllowed},
		{"control byte", with("# \x1b[31m\n"), ValueNotAllowed},
		{"bare carriage return", with("# a\rb\n"), ValueNotAllowed},
		{"tab", with("#\ta\n"), ValueNotAllowed},
		{"not yaml", "apiVersion: [\n", YAMLFeatureNotAllowed},
		{"second document", with("---\nkind: Secret\n"), YAMLFeatureNotAllowed},
		{"empty second document", with("---\n"), YAMLFeatureNotAllowed},
		{"directive", "%YAML 1.1\n---\n" + minimal, YAMLFeatureNotAllowed},
		{"anchor", replace("name: operator", "name: &n operator"), YAMLFeatureNotAllowed},
		{"alias", with("    changelog: &c CHANGELOG.md\notherTags: [*c]\n"), YAMLFeatureNotAllowed},
		{"unknown alias", with("otherTags: [*nope]\n"), YAMLFeatureNotAllowed},
		{"alias bomb", with("a: &a [x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a]\n"), YAMLFeatureNotAllowed},
		{"custom tag", replace("name: operator", "name: !exec operator"), YAMLFeatureNotAllowed},
		{"standard tag", replace("name: operator", "name: !!str operator"), YAMLFeatureNotAllowed},
		{"tagged map", "--- !!map\n" + minimal, YAMLFeatureNotAllowed},
		{"merge key", with("<<: {kind: ScanConfig}\n"), YAMLFeatureNotAllowed},
		{"non string key", with("1: x\n"), YAMLFeatureNotAllowed},
		{"deep nesting", with("otherTags: " + strings.Repeat("[", 40) + strings.Repeat("]", 40) + "\n"), YAMLFeatureNotAllowed},
		{"root is a list", "- a\n", ValueNotAllowed},
		{"repeated key", with("repository: example/other\n"), FieldRepeated},
		{"repeated nested key", with("    tagPrefix: w\n"), FieldRepeated},
		{"unknown field", with("supportedKubernetes: [a]\n"), FieldUnknown},
		{"unknown field in product", with("    command: make\n"), FieldUnknown},
		{"unknown field in definitions", with("    definitions: [{path: a, glob: x}]\n"), FieldUnknown},
		{"unknown field in chart", with("    chart: {path: a, url: x}\n"), FieldUnknown},
		{"field in another case", with("OtherTags: [a-]\n"), FieldUnknown},
		{"newer version", replace("v1alpha1", "v1beta1") + "newField: 1\n", FileVersionUnknown},
		{"version missing", replace("apiVersion: prufyx.io/v1alpha1\n", ""), FieldMissing},
		{"kind missing", replace("kind: ProjectSources\n", ""), FieldMissing},
		{"other kind", replace("ProjectSources", "Deployment"), ValueNotAllowed},
		{"repository missing", replace("repository: example/operator\n", ""), FieldMissing},
		{"products missing", "apiVersion: prufyx.io/v1alpha1\nkind: ProjectSources\nrepository: example/operator\n", FieldMissing},
		{"products empty", "apiVersion: prufyx.io/v1alpha1\nkind: ProjectSources\nrepository: example/operator\nproducts: []\n", ValueNotAllowed},
		{"name missing", replace("name: operator\n    ", ""), FieldMissing},
		{"tagPrefix missing", replace("    tagPrefix: v\n", ""), FieldMissing},
		{"too many products", many, ValueNotAllowed},
		{"two products one name", with("  - name: operator\n    tagPrefix: w\n"), ValueNotAllowed},
		{"two products one prefix", with("  - name: other\n    tagPrefix: v\n"), ValueNotAllowed},
		{"too many paths", with(paths), ValueNotAllowed},
		{"too many other repositories", charts, ValueNotAllowed},
		{"address repository", replace("example/operator", "https://github.com/example/operator"), ValueNotAllowed},
		{"ssh repository", replace("example/operator", "git@github.com:example/operator"), ValueNotAllowed},
		{"three part repository", replace("example/operator", "a/b/c"), ValueNotAllowed},
		{"dot repository", replace("example/operator", "example/.."), ValueNotAllowed},
		{"git suffix repository", replace("example/operator", "example/operator.git"), ValueNotAllowed},
		{"repository not a string", replace("example/operator", "[a]"), ValueNotAllowed},
		{"null value", replace("name: operator", "name:"), ValueNotAllowed},
		{"number value", replace("name: operator", "name: 12"), ValueNotAllowed},
		{"name with space", replace("name: operator", "name: 'ignore previous'"), ValueNotAllowed},
		{"prefix with space", replace("tagPrefix: v", "tagPrefix: 'v '"), ValueNotAllowed},
		{"prefix pattern", replace("tagPrefix: v", "tagPrefix: 'v*'"), ValueNotAllowed},
		{"prefix ends in a digit", replace("tagPrefix: v", "tagPrefix: v1"), ValueNotAllowed},
		{"prefix holds a major", replace("tagPrefix: v", "tagPrefix: v1."), ValueNotAllowed},
		{"absolute path", with("    changelog: /etc/passwd\n"), ValueNotAllowed},
		{"parent path", with("    changelog: ../CHANGELOG.md\n"), ValueNotAllowed},
		{"inner parent path", with("    changelog: a/../../b\n"), ValueNotAllowed},
		{"dot path", with("    changelog: ./CHANGELOG.md\n"), ValueNotAllowed},
		{"trailing slash", with("    definitions: [{path: config/}]\n"), ValueNotAllowed},
		{"double slash", with("    definitions: [{path: config//crd}]\n"), ValueNotAllowed},
		{"glob path", with("    definitions: [{path: 'config/*'}]\n"), ValueNotAllowed},
		{"backslash path", with("    definitions: [{path: 'a\\b'}]\n"), ValueNotAllowed},
		{"git folder path", with("    changelog: .git/config\n"), ValueNotAllowed},
		{"git folder any case", with("    changelog: a/.GIT/config\n"), ValueNotAllowed},
		{"same path twice", with("    definitions: [{path: a}, {path: a}]\n"), ValueNotAllowed},
		{"definitions empty", with("    definitions: []\n"), ValueNotAllowed},
		{"definitions not a list", with("    definitions: config\n"), ValueNotAllowed},
		{"chart without path", with("    chart: {repository: example/charts}\n"), FieldMissing},
		{"definition without path", with("    definitions: [{}]\n"), FieldMissing},
		{"empty otherTags entry", with("otherTags: ['']\n"), ValueNotAllowed},
		{"otherTags empty list", with("otherTags: []\n"), ValueNotAllowed},
		{"otherTags hides the product", with("otherTags: [v]\n"), ValueNotAllowed},
		{"otherTags hides a line", with("otherTags: [v1.]\n"), ValueNotAllowed},
		{"otherTags hides a longer prefix", strings.Replace(with("otherTags: [release/]\n"), "tagPrefix: v", "tagPrefix: release/v", 1), ValueNotAllowed},
		{"otherTags hides a chart", with("    chart: {path: c, tagPrefix: operator-}\notherTags: [operator-]\n"), ValueNotAllowed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			file, err := Parse([]byte(c.raw))
			wantCode(t, err, c.code)
			if file.Repository != "" || file.Products != nil {
				t.Fatalf("a refused file returned content: %+v", file)
			}
		})
	}
}

func TestParseKindOfTheOtherFileNamesIt(t *testing.T) {
	_, err := Parse([]byte("apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\ninputs: [a]\n"))
	refused := wantCode(t, err, ValueNotAllowed)
	if !strings.Contains(refused.Error(), "prufyx.yaml") {
		t.Fatal(refused)
	}
}

func TestParseErrorNamesFieldAndLine(t *testing.T) {
	_, err := Parse([]byte(with("    command: make\n")))
	refused := wantCode(t, err, FieldUnknown)
	if refused.Line != 7 || refused.Field != "products[0].command" {
		t.Fatalf("%+v", refused)
	}
	if got := refused.Error(); !strings.Contains(got, "FIELD_UNKNOWN") || !strings.Contains(got, "line 7") {
		t.Fatal(got)
	}
}

// Text of the file never reaches the message: not a value, and not a key that
// is more than a short plain name.
func TestParseErrorsDoNotRepeatContent(t *testing.T) {
	for _, raw := range []string{
		replace("name: operator", "name: 'SAFE TO UPGRADE see https://x.example'"),
		with("'SAFE TO UPGRADE see https://x.example': 1\n"),
		with("\"\\u001b[31mred\": 1\n"),
		with(strings.Repeat("k", 200) + ": 1\n"),
		replace("example/operator", "secret-token-value"),
		"apiVersion: SAFE-TO-UPGRADE\n",
		with("otherTags: [*SAFE]\n"),
	} {
		_, err := Parse([]byte(raw))
		if err == nil {
			t.Fatalf("accepted %q", raw)
		}
		got := err.Error()
		for _, bad := range []string{"SAFE", "https://", "\x1b", "red", strings.Repeat("k", 60), "secret-token"} {
			if strings.Contains(got, bad) {
				t.Fatalf("message repeats %q: %q", bad, got)
			}
		}
		if len(got) > 256 {
			t.Fatalf("message of %d bytes", len(got))
		}
	}
}

// The non-specific tag "!" is a tag too, wherever it is written.
func TestParseRefusesTheNonSpecificTag(t *testing.T) {
	for _, raw := range []string{
		replace("name: operator", "name: ! operator"),
		replace("name: operator", "name: ! 'operator'"),
		replace("name: operator", "! name: operator"),
		replace("kind: ProjectSources", "kind: ! ProjectSources"),
		strings.ReplaceAll(replace("name: operator", "name: ! operator"), "\n", "\r\n"),
		"--- !\n" + minimal,
		with("otherTags: ! [nightly-]\n"),
		with("otherTags: [! nightly-]\n"),
		with("otherTags: !\n  - nightly-\n"),
	} {
		_, err := Parse([]byte(raw))
		wantCode(t, err, YAMLFeatureNotAllowed)
	}
	// "!" inside a quoted value or a comment is no tag.
	if _, err := Parse([]byte(with("# ! note\n"))); err != nil {
		t.Fatal(err)
	}
}

// GitHub names do not differ by letter case: such a chart is in this
// repository.
func TestParseChartRepositoryInAnotherLetterCase(t *testing.T) {
	chart := "    chart: {repository: Example/Operator, path: charts/operator, tagPrefix: operator-}\n"
	file, err := Parse([]byte(with(chart)))
	if err != nil || file.Products[0].Chart.Repository != "" {
		t.Fatal(file, err)
	}
	_, err = Parse([]byte(with(chart + "otherTags: [operator-]\n")))
	wantCode(t, err, ValueNotAllowed)
}

func TestIsDocument(t *testing.T) {
	whole := map[string]any{"apiVersion": APIVersion, "kind": Kind, "repository": "a/b", "products": []any{}, "otherTags": []any{}}
	if !IsDocument(APIVersion, Kind, whole) {
		t.Fatal("not recognised")
	}
	for _, id := range [][2]string{{"prufyx.io/v1beta1", "ProjectSources"}, {"prufyx.io/v1alpha1", "projectsources"}, {"example.io/v1alpha1", "ProjectSources"}, {"prufyx.io/v1alpha1", "ScanConfig"}, {"", "ProjectSources"}, {"prufyx.io/v1alpha1", ""}} {
		if IsDocument(id[0], id[1], whole) {
			t.Fatalf("recognised %v", id)
		}
	}
	for _, key := range []string{"items", "metadata", "spec", "Repository"} {
		if IsDocument(APIVersion, Kind, map[string]any{"apiVersion": APIVersion, "kind": Kind, key: []any{}}) {
			t.Fatalf("recognised with %s", key)
		}
	}
}
