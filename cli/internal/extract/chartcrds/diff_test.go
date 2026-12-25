// SPDX-License-Identifier: AGPL-3.0-only

package chartcrds

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
)

func pin(b []byte) Source {
	s := sha256.Sum256(b)
	return Source{Data: b, SHA256: "sha256:" + hex.EncodeToString(s[:])}
}

// tgz packs files under the top directory "c".
func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: "c/" + n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[n]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(files[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func meta(version, app string) string {
	return "apiVersion: v2\nname: c\nversion: " + version + "\nappVersion: " + app + "\n"
}

// crd renders a definition with one served and stored version. schema is the
// body of the "spec" property, indented by the helper.
func crd(plural, description, field string) string {
	return `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: ` + plural + `.example.io
  annotations:
    controller-gen.kubebuilder.io/version: ` + description + `
spec:
  group: example.io
  names:
    kind: K` + plural + `
    plural: ` + plural + `
  scope: Namespaced
  versions:
  - name: v1
    served: true
    storage: true
    additionalPrinterColumns:
    - name: Age
      type: date
      description: ` + description + `
      jsonPath: .metadata.creationTimestamp
    schema:
      openAPIV3Schema:
        type: object
        description: ` + description + `
        properties:
          description:
            type: ` + field + `
            description: ` + description + `
`
}

const twoVersions = `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: things.example.io
spec:
  group: example.io
  names: {kind: Thing, plural: things}
  scope: Namespaced
  versions:
  - name: v1
    served: true
    storage: true
    schema: {openAPIV3Schema: {type: object}}
  - name: v1alpha1
    served: SERVED
    storage: false
    schema: {openAPIV3Schema: {type: object}}
`

func run(t *testing.T, from, to map[string]string, reqs ...Requirement) *Report {
	t.Helper()
	r, err := Diff(Hop{From: pin(tgz(t, from)), To: pin(tgz(t, to)), Requirements: reqs})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func names(d []Definition) string {
	var n []string
	for _, x := range d {
		n = append(n, x.Name)
	}
	return strings.Join(n, ",")
}

func changed(c []Change) string {
	var n []string
	for _, x := range c {
		n = append(n, x.Name)
	}
	return strings.Join(n, ",")
}

func TestAddedRemovedChangedAndSubchart(t *testing.T) {
	from := map[string]string{
		"Chart.yaml":             meta("1.0.0", "v1.0.0") + "dependencies:\n- name: sub\n  condition: sub.enabled\n",
		"crds/gone.yaml":         crd("gones", "a", "string"),
		"crds/same.yaml":         crd("sames", "a", "string"),
		"crds/README.md":         "not a manifest",
		"charts/sub/Chart.yaml":  "name: sub\nversion: 0.0.0\n",
		"charts/sub/crds/c.yaml": crd("moves", "a", "string"),
	}
	to := map[string]string{
		"Chart.yaml":     meta("2.0.0", "v1.1.0") + "dependencies:\n- name: sub\n  condition: sub.enabled\n",
		"crds/new.yaml":  crd("news", "a", "string"),
		"crds/same.yaml": crd("sames", "b", "string"),
		// the subchart is a nested archive on this side
		"charts/sub-0.0.0.tgz": string(tgz(t, map[string]string{"Chart.yaml": "name: sub\nversion: 0.0.0\n", "crds/c.yaml": crd("moves", "a", "integer")})),
	}
	r := run(t, from, to)
	if !r.Complete || len(r.Gaps) != 0 {
		t.Fatalf("gaps: %v", r.Gaps)
	}
	if got := names(r.Added); got != "news.example.io" {
		t.Errorf("added %q", got)
	}
	if got := names(r.Removed); got != "gones.example.io" {
		t.Errorf("removed %q", got)
	}
	// only the schema type changed; "same" differs in descriptive text only.
	if got := changed(r.Changed); got != "moves.example.io" {
		t.Fatalf("changed %q", got)
	}
	c := r.Changed[0]
	if strings.Join(c.SchemaChanged, ",") != "v1" || c.OtherChanged || !c.To.Conditional || c.To.Chart != "charts/sub-0.0.0.tgz!/" {
		t.Errorf("change %+v", c)
	}
	if strings.Join(r.Unchanged, ",") != "sames.example.io" {
		t.Errorf("unchanged %v", r.Unchanged)
	}
	if r.From.Version != "1.0.0" || r.To.AppVersion != "v1.1.0" || r.To.Definitions != 3 {
		t.Errorf("sides %+v %+v", r.From, r.To)
	}
}

func TestAPropertyNamedDescriptionIsNotStripped(t *testing.T) {
	without := strings.Replace(crd("sames", "a", "string"), "          description:\n            type: string\n            description: a\n", "          other:\n            type: string\n", 1)
	r := run(t, map[string]string{"Chart.yaml": meta("1.0.0", "1"), "crds/a.yaml": crd("sames", "a", "string")},
		map[string]string{"Chart.yaml": meta("1.0.1", "1"), "crds/a.yaml": without})
	if changed(r.Changed) != "sames.example.io" {
		t.Fatalf("changed %q", changed(r.Changed))
	}
}

func TestServedVersionDropped(t *testing.T) {
	side := func(v, served string) map[string]string {
		return map[string]string{"Chart.yaml": meta(v, "1"), "crds/a.yaml": strings.Replace(twoVersions, "SERVED", served, 1)}
	}
	r := run(t, side("1.0.0", "true"), side("1.0.1", "false"))
	if len(r.Changed) != 1 || strings.Join(r.Changed[0].ServedRemoved, ",") != "v1alpha1" || len(r.Changed[0].SchemaChanged) != 0 {
		t.Fatalf("%+v", r.Changed)
	}
}

func TestDeterministic(t *testing.T) {
	from := map[string]string{"Chart.yaml": meta("1.0.0", "1"), "crds/a.yaml": crd("as", "a", "string"), "crds/b.yaml": crd("bs", "a", "string")}
	to := map[string]string{"Chart.yaml": meta("2.0.0", "1"), "crds/c.yaml": crd("cs", "a", "string"), "crds/d.yaml": crd("ds", "a", "string")}
	first, err := json.Marshal(run(t, from, to))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		next, _ := json.Marshal(run(t, from, to))
		if !bytes.Equal(first, next) {
			t.Fatalf("differs:\n%s\n%s", first, next)
		}
	}
}

// A chart that still ships some of the required definitions says better than
// the stated manifest what an install from it holds.
func TestRequirementStartsFromWhatTheOldChartShips(t *testing.T) {
	req := Requirement{
		Name: "gateway", Cite: "https://example.io/migrate", AppFrom: "3.8.0",
		Before: pin([]byte(crd("routes", "a", "string") + "---\n" + crd("tls", "a", "string"))),
		After:  pin([]byte(crd("routes", "a", "integer") + "---\n" + crd("tls", "a", "string"))),
	}
	to := map[string]string{"Chart.yaml": meta("2.0.0", "v3.8.0")}
	older := run(t, map[string]string{"Chart.yaml": meta("1.0.0", "v3.6.0"), "crds/g.yaml": crd("routes", "a", "boolean"), "crds/own.yaml": crd("owns", "a", "string")}, to, req)
	if len(older.Required) != 1 {
		t.Fatalf("%+v", older.Required)
	}
	q := older.Required[0]
	if !q.BaselineFromChart || names(q.Added) != "tls.example.io" || changed(q.Changed) != "routes.example.io" || len(q.Removed) != 0 {
		t.Errorf("from the chart: %+v", q)
	}
	if strings.Join(q.Needed, ",") != "routes.example.io,tls.example.io" {
		t.Errorf("needed %v", q.Needed)
	}
	none := run(t, map[string]string{"Chart.yaml": meta("1.0.0", "v3.7.0")}, to, req)
	if len(none.Required) != 1 || none.Required[0].BaselineFromChart || len(none.Required[0].Added) != 0 || changed(none.Required[0].Changed) != "routes.example.io" {
		t.Errorf("stated: %+v", none.Required)
	}
}

// Each input leaves something unread, so the report must say so.
func TestUnreadInputIsNotComplete(t *testing.T) {
	ok := map[string]string{"Chart.yaml": meta("1.0.0", "1"), "crds/a.yaml": crd("as", "a", "string")}
	templated := "{{- if .Values.x }}\napiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n{{- end }}\n"
	for name, extra := range map[string]map[string]string{
		"templated definition":     {"templates/crd.yaml": templated},
		"definition in helper":     {"templates/_h.tpl": "{{- define \"x\" }}\n  kind: CustomResourceDefinition\n{{- end }}\n"},
		"definition outside":       {"crds-files/a.yaml": crd("fs", "a", "string")},
		"missing dependency":       {"Chart.yaml": meta("1.0.1", "1") + "dependencies:\n- name: gone\n"},
		"unparsable file":          {"crds/bad.yaml": "a: [\n"},
		"alias":                    {"crds/bad.yaml": crd("xs", "&d a", "string") + "extra: *d\n"},
		"duplicate key":            {"crds/bad.yaml": crd("xs", "a", "string") + "spec: {}\n"},
		"old definition version":   {"crds/bad.yaml": strings.Replace(crd("xs", "a", "string"), "k8s.io/v1", "k8s.io/v1beta1", 1)},
		"no versions":              {"crds/bad.yaml": "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: x.example.io}\nspec: {group: example.io, names: {kind: X}}\n"},
		"list":                     {"crds/bad.yaml": "apiVersion: v1\nkind: List\nitems: []\n"},
		"two different duplicates": {"crds/b.yaml": crd("as", "a", "integer")},
	} {
		to := map[string]string{}
		for k, v := range ok {
			to[k] = v
		}
		for k, v := range extra {
			to[k] = v
		}
		r := run(t, ok, to)
		if r.Complete || len(r.Gaps) == 0 {
			t.Errorf("%s: reported complete", name)
		}
	}
}

func TestPlainTemplateDefinitionIsRead(t *testing.T) {
	r := run(t, map[string]string{"Chart.yaml": meta("1.0.0", "1")},
		map[string]string{"Chart.yaml": meta("1.0.1", "1"), "templates/a.yaml": crd("as", "a", "string")})
	if !r.Complete || len(r.Added) != 1 || r.Added[0].Ships != ShipsTemplates {
		t.Fatalf("%+v %v", r.Added, r.Gaps)
	}
}

func TestRefused(t *testing.T) {
	good := tgz(t, map[string]string{"Chart.yaml": meta("1.0.0", "1")})
	other := tgz(t, map[string]string{"Chart.yaml": "name: other\nversion: 1.0.0\n"})
	big := tgz(t, map[string]string{"Chart.yaml": meta("1.0.0", "1"), "crds/a.yaml": strings.Repeat("#", MaxFileBytes+1)})
	wrong := pin(good)
	wrong.SHA256 = pin(other).SHA256
	link := func() []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		_ = tw.WriteHeader(&tar.Header{Name: "c/Chart.yaml", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
		_ = tw.Close()
		_ = zw.Close()
		return buf.Bytes()
	}()
	for name, h := range map[string]Hop{
		"digest mismatch": {From: wrong, To: pin(good)},
		"no digest":       {From: Source{Data: good}, To: pin(good)},
		"other chart":     {From: pin(good), To: pin(other)},
		"not gzip":        {From: pin([]byte("x")), To: pin(good)},
		"big file":        {From: pin(good), To: pin(big)},
		"symlink":         {From: pin(good), To: pin(link)},
		"path":            {From: pin(good), To: pin(tgz(t, map[string]string{"../x": "a"}))},
		"bad requirement": {From: pin(good), To: pin(good), Requirements: []Requirement{{Name: "r", AppFrom: "1.0.0"}}},
	} {
		if r, err := Diff(h); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v %v", name, r, err)
		}
	}
}

func TestRequirementAppliesOnlyWhenTheAppCrosses(t *testing.T) {
	req := Requirement{
		Name: "gateway", Cite: "https://example.io/migrate", AppFrom: "3.8.0",
		Before: pin([]byte(crd("routes", "a", "string") + "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\n")),
		After:  pin([]byte(crd("routes", "b", "integer"))),
	}
	side := func(v, app string) map[string]string {
		return map[string]string{"Chart.yaml": meta(v, app)}
	}
	for _, c := range []struct {
		from, to string
		applies  bool
	}{
		{"v3.7.1", "v3.8.0", true},
		{"v3.7.1", "v3.8.3", true},
		{"v3.7.1", "v3.8.0-rc.1", true},
		{"v3.6.0", "v3.7.9", false},
		{"v3.8.0", "v3.8.3", false},
	} {
		r := run(t, side("1.0.0", c.from), side("2.0.0", c.to), req)
		if !r.Complete || (len(r.Required) == 1) != c.applies {
			t.Errorf("%s -> %s: %+v %v", c.from, c.to, r.Required, r.Gaps)
		}
		if c.applies && len(r.Required) == 1 && changed(r.Required[0].Changed) != "routes.example.io" {
			t.Errorf("required %+v", r.Required[0])
		}
	}
	// an application version that cannot be read is a gap, not "not needed".
	r := run(t, side("1.0.0", "latest"), side("2.0.0", "v3.8.0"), req)
	if r.Complete {
		t.Error("unknown application version reported complete")
	}
}
