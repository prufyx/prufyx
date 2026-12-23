// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// pubOperator is a program with rights on its own resources only.
const pubOperator = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: operator
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: operator
rules:
- apiGroups: ["synth.example.io"]
  resources: ["*"]
  verbs: ["*"]
- apiGroups: ["apiextensions.k8s.io"]
  resources: ["customresourcedefinitions"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: operator
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: operator
`

func pubDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func pubRole(apiGroups, resources, verbs string) string {
	return fmt.Sprintf("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: extra\nrules:\n- apiGroups: [%s]\n  resources: [%s]\n  verbs: [%s]\n", apiGroups, resources, verbs)
}

func docs(parts ...string) []byte { return []byte(strings.Join(parts, "---\n")) }

// pubCase is a two-line synthetic project (1.0.0, 1.0.1, 1.1.0) whose source
// holds, per release, the definitions of src, and publishes art.
type pubCase struct {
	src   map[string][]string
	art   map[string][][]byte
	extra map[string]string // further source files, at every release
	kind  string
	edit  func(tg *Target)
	fetch ArtifactSource
}

func defaultPubCase() pubCase {
	a := crd("Widget", "v1alpha1", "v1")
	a2 := crd("Widget", "v1alpha1:off", "v1")
	g := crd("Gadget", "v1")
	return pubCase{
		src:  map[string][]string{"v1.0.0": {a, g}, "v1.0.1": {a, g}, "v1.1.0": {a2, g}},
		art:  map[string][][]byte{"v1.0.0": {docs(a, g, pubOperator)}, "v1.0.1": {docs(g, a, pubOperator)}, "v1.1.0": {docs(a2, g, pubOperator)}},
		kind: ArtifactManifest,
	}
}

var pubTags = []string{"v1.0.0", "v1.0.1", "v1.1.0"}

func (c pubCase) run(t *testing.T) PublishedDecision {
	t.Helper()
	d, _ := c.runWith(t)
	return d
}

func (c pubCase) build(t *testing.T) (Target, synthRepo, ArtifactSource) {
	t.Helper()
	tg := synthTarget()
	var rels []release
	blobs := map[string][]byte{}
	for _, tag := range pubTags {
		files := map[string]string{}
		for i, body := range c.src[tag] {
			files[fmt.Sprintf("deploy/crds/c%d.yaml", i)] = body
		}
		for p, body := range c.extra {
			files[p] = body
		}
		rels = append(rels, release{tag, files})
		var arts []PublishedArtifact
		for i, raw := range c.art[tag] {
			d := pubDigest(raw)
			blobs[d] = raw
			a := PublishedArtifact{Kind: c.kind, URL: fmt.Sprintf("https://example.io/%s/%d", tag, i), SHA256: d}
			if c.kind == ArtifactChart {
				a.Chart, a.ChartVersion = "synth", strings.TrimPrefix(tag, "v")
			}
			arts = append(arts, a)
		}
		if arts != nil {
			tg.Published = append(tg.Published, PublishedRelease{Version: strings.TrimPrefix(tag, "v"), Artifacts: arts})
		}
	}
	if c.edit != nil {
		c.edit(&tg)
	}
	fetch := c.fetch
	if fetch == nil {
		fetch = func(d string) ([]byte, error) {
			b, ok := blobs[d]
			if !ok {
				return nil, errors.New("no such artifact")
			}
			return b, nil
		}
	}
	return tg, newSynth(rels...), fetch
}

func (c pubCase) runWith(t *testing.T) (PublishedDecision, synthRepo) {
	t.Helper()
	tg, s, fetch := c.build(t)
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
	index := extract.ReleaseIndex{Repo: repo, Tags: s.tags}
	pair := extract.VersionPair{Repo: repo, From: "1.0.0", FromTag: "v1.0.0", FromCommit: commitOf("v1.0.0"), To: "1.1.0", ToTag: "v1.1.0", ToCommit: commitOf("v1.1.0")}
	d, err := x.PublishedStep(s, repo, index, pair, fetch)
	must(t, err)
	return d, s
}

func wantWithheld(t *testing.T, d PublishedDecision, reason string) {
	t.Helper()
	if d.Decided || d.Reason != reason || len(d.Releases) != 0 {
		t.Fatalf("decided %v reason %q detail %q releases %d, want withheld %q", d.Decided, d.Reason, d.Detail, len(d.Releases), reason)
	}
}

// all replaces the artifacts of every release by f of them.
func (c *pubCase) all(f func(tag string, a []byte) [][]byte) {
	for _, tag := range pubTags {
		c.art[tag] = f(tag, c.art[tag][0])
	}
}

// appendDoc adds a document to every release's artifact.
func (c *pubCase) appendDoc(doc string) {
	c.all(func(_ string, a []byte) [][]byte { return [][]byte{docs(string(a), doc)} })
}

func TestPublishedDecides(t *testing.T) {
	d := defaultPubCase().run(t)
	if !d.Decided || d.Reason != "" || len(d.Releases) != 3 {
		t.Fatalf("decided %v reason %q detail %q releases %d", d.Decided, d.Reason, d.Detail, len(d.Releases))
	}
	var got []string
	for _, r := range d.Releases {
		got = append(got, r.Version)
		if len(r.CRDs) != 2 || len(r.SHA256) != 1 || r.Commit != commitOf(r.Tag) {
			t.Fatalf("proof %+v", r)
		}
	}
	if !reflect.DeepEqual(got, []string{"1.0.0", "1.0.1", "1.1.0"}) {
		t.Fatalf("releases %v: every release of both lines", got)
	}
}

// A definition elsewhere in the tree stops the derivation's attestation and
// does not decide the published step.
func TestPublishedScanFindingsDoNotDecide(t *testing.T) {
	c := defaultPubCase()
	c.extra = map[string]string{"hack/stray.yaml": crd("Stray", "v1")}
	tg, s, _ := c.build(t)
	tg.Attest = true
	out := runSynth(t, tg, s)
	if a := pairAttestation(t, out, "1.0.0", "1.1.0"); a.Status != extract.PairNotAttested || len(out.Attestations) != 0 {
		t.Fatalf("the fixture does not stop the scan: %+v", a)
	}
	if d := c.run(t); !d.Decided {
		t.Fatalf("reason %q detail %q", d.Reason, d.Detail)
	}
}

func TestPublishedNamesNothing(t *testing.T) {
	c := defaultPubCase()
	c.edit = func(tg *Target) { tg.Published = nil }
	wantWithheld(t, c.run(t), PublishedNotDeclared)
	c.edit = func(tg *Target) { tg.Published = []PublishedRelease{} }
	wantWithheld(t, c.run(t), PublishedNotDeclared)
}

func TestPublishedMissingOrWrongBytes(t *testing.T) {
	for _, tag := range pubTags {
		c := defaultPubCase()
		delete(c.art, tag)
		wantWithheld(t, c.run(t), PublishedArtifactMissing)
	}
	c := defaultPubCase()
	c.edit = func(tg *Target) { tg.Published[1].Artifacts = nil }
	wantWithheld(t, c.run(t), PublishedArtifactMissing)

	c = defaultPubCase()
	c.fetch = func(string) ([]byte, error) { return nil, nil }
	wantWithheld(t, c.run(t), PublishedArtifactMissing)
	c.fetch = func(string) ([]byte, error) { return nil, errors.New("gone") }
	wantWithheld(t, c.run(t), PublishedArtifactMissing)
	c.fetch = func(string) ([]byte, error) { return docs(crd("Widget", "v1")), nil }
	wantWithheld(t, c.run(t), PublishedDigestMismatch)

	c = defaultPubCase()
	tg, s, _ := c.build(t)
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	pair := extract.VersionPair{Repo: repo, From: "1.0.0", FromTag: "v1.0.0", FromCommit: commitOf("v1.0.0"), To: "1.1.0", ToTag: "v1.1.0", ToCommit: commitOf("v1.1.0")}
	d, err := New(tg).PublishedStep(s, repo, extract.ReleaseIndex{Repo: repo, Tags: s.tags}, pair, nil)
	must(t, err)
	wantWithheld(t, d, PublishedArtifactMissing)
}

func TestPublishedSetDiffers(t *testing.T) {
	widget, gadget := crd("Widget", "v1alpha1", "v1"), crd("Gadget", "v1")
	for name, art := range map[string][]byte{
		"artifact holds less":   docs(widget, pubOperator),
		"artifact holds more":   docs(widget, gadget, crd("Extra", "v1"), pubOperator),
		"other served flag":     docs(crd("Widget", "v1alpha1:off", "v1"), gadget, pubOperator),
		"other version name":    docs(crd("Widget", "v1beta1", "v1"), gadget, pubOperator),
		"other storage version": docs(crd("Widget", "v1", "v1alpha1"), gadget, pubOperator),
		"other scope":           docs(strings.Replace(widget, "scope: Namespaced", "scope: Cluster", 1), gadget, pubOperator),
	} {
		t.Run(name, func(t *testing.T) {
			c := defaultPubCase()
			c.art["v1.0.1"] = [][]byte{art}
			wantWithheld(t, c.run(t), PublishedSetDiffers)
		})
	}
}

func TestPublishedEmptyArtifact(t *testing.T) {
	for name, art := range map[string]string{
		"no definition":  pubOperator,
		"only a comment": "# nothing\n",
		"null document":  "---\nnull\n",
	} {
		t.Run(name, func(t *testing.T) {
			c := defaultPubCase()
			c.all(func(string, []byte) [][]byte { return [][]byte{[]byte(art)} })
			d := c.run(t)
			if d.Decided || (d.Reason != PublishedEmpty && d.Reason != PublishedProgramUnread && d.Reason != PublishedRightsUnread) {
				t.Fatalf("decided %v reason %q", d.Decided, d.Reason)
			}
		})
	}
	c := defaultPubCase()
	c.all(func(string, []byte) [][]byte { return [][]byte{[]byte(pubOperator)} })
	wantWithheld(t, c.run(t), PublishedEmpty)
}

func TestPublishedUndecodable(t *testing.T) {
	for name, tc := range map[string]struct{ doc, reason string }{
		"template syntax": {"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: '{{ .Release.Name }}'\n", PublishedUndecodable},
		"anchor":          {"apiVersion: v1\nkind: ConfigMap\nmetadata: &m\n  name: a\n", PublishedUndecodable},
		"v1beta1":         {strings.Replace(crd("Old", "v1"), "apiextensions.k8s.io/v1\n", "apiextensions.k8s.io/v1beta1\n", 1), PublishedUndecodable},
		"a list":          {"apiVersion: v1\nkind: List\nitems: []\n", PublishedUndecodable},
		"not a mapping":   {"<html>\n", PublishedUndecodable},
		"in a string":     {"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  d: |\n    apiVersion: apiextensions.k8s.io/v1\n    kind: CustomResourceDefinition\n", PublishedEmbedded},
		"twice":           {crd("Gadget", "v1"), PublishedDuplicate},
	} {
		t.Run(name, func(t *testing.T) {
			c := defaultPubCase()
			c.appendDoc(tc.doc)
			wantWithheld(t, c.run(t), tc.reason)
		})
	}
}

func TestPublishedRights(t *testing.T) {
	g, r := `"apiextensions.k8s.io"`, `"customresourcedefinitions"`
	for name, tc := range map[string]struct{ doc, reason string }{
		"create":           {pubRole(g, r, `"create"`), PublishedCRDWriteGrant},
		"update":           {pubRole(g, r, `"get", "update"`), PublishedCRDWriteGrant},
		"patch":            {pubRole(g, r, `"patch"`), PublishedCRDWriteGrant},
		"verb wildcard":    {pubRole(g, r, `"*"`), PublishedCRDWriteGrant},
		"all wildcards":    {pubRole(`"*"`, `"*"`, `"*"`), PublishedCRDWriteGrant},
		"namespaced role":  {strings.Replace(pubRole(g, r, `"create"`), "kind: ClusterRole", "kind: Role", 1), PublishedCRDWriteGrant},
		"named only":       {pubRole(g, r, `"update"`) + "  resourceNames: [\"widgets.synth.example.io\"]\n", PublishedCRDWriteGrant},
		"escalate":         {pubRole(`"rbac.authorization.k8s.io"`, `"clusterroles"`, `"escalate"`), PublishedEscalationGrant},
		"bind":             {pubRole(`"rbac.authorization.k8s.io"`, `"clusterrolebindings"`, `"bind"`), PublishedEscalationGrant},
		"impersonate":      {pubRole(`""`, `"serviceaccounts"`, `"impersonate"`), PublishedEscalationGrant},
		"aggregation":      {"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: agg\naggregationRule:\n  clusterRoleSelectors: []\nrules: []\n", PublishedRightsUnread},
		"rules not a list": {"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: odd\nrules: all\n", PublishedRightsUnread},
		"verbs not a list": {"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: odd\nrules:\n- apiGroups: [\"*\"]\n  resources: [\"*\"]\n  verbs: create\n", PublishedRightsUnread},
		"outside role":     {"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: admin\nroleRef:\n  kind: ClusterRole\n  name: cluster-admin\n", PublishedRoleOutside},
		"no roleRef":       {"apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: empty\n", PublishedRoleOutside},
	} {
		t.Run(name, func(t *testing.T) {
			c := defaultPubCase()
			c.appendDoc(tc.doc)
			wantWithheld(t, c.run(t), tc.reason)
		})
	}
}

// Rights that were not read prove nothing: a definitions file alone, or a
// program without any role.
func TestPublishedNothingToReadRightsFrom(t *testing.T) {
	widget, gadget, w2 := crd("Widget", "v1alpha1", "v1"), crd("Gadget", "v1"), crd("Widget", "v1alpha1:off", "v1")
	defs := map[string][]byte{"v1.0.0": docs(widget, gadget), "v1.0.1": docs(widget, gadget), "v1.1.0": docs(w2, gadget)}
	c := defaultPubCase()
	c.all(func(tag string, _ []byte) [][]byte { return [][]byte{defs[tag]} })
	wantWithheld(t, c.run(t), PublishedProgramUnread)

	c = defaultPubCase()
	c.all(func(tag string, _ []byte) [][]byte {
		return [][]byte{docs(string(defs[tag]), "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: o\n")}
	})
	wantWithheld(t, c.run(t), PublishedRightsUnread)

	// The definitions and the program as two artifacts of one release.
	c = defaultPubCase()
	c.all(func(tag string, _ []byte) [][]byte { return [][]byte{defs[tag], []byte(pubOperator)} })
	if d := c.run(t); !d.Decided || len(d.Releases[0].SHA256) != 2 {
		t.Fatalf("reason %q detail %q", d.Reason, d.Detail)
	}
}

func TestPublishedRemovals(t *testing.T) {
	widget, gadget := crd("Widget", "v1alpha1", "v1"), crd("Gadget", "v1")
	noAlpha := crd("Widget", "v1alpha1:off", "v1")
	set := func(c *pubCase, tag string, defs ...string) {
		c.src[tag] = defs
		c.art[tag] = [][]byte{docs(append(append([]string{}, defs...), pubOperator)...)}
	}
	t.Run("definition dropped by a patch", func(t *testing.T) {
		c := defaultPubCase()
		set(&c, "v1.0.1", widget)
		wantWithheld(t, c.run(t), PublishedDefinitionRemoved)
	})
	t.Run("definition dropped by the step", func(t *testing.T) {
		c := defaultPubCase()
		set(&c, "v1.1.0", noAlpha)
		wantWithheld(t, c.run(t), PublishedDefinitionRemoved)
	})
	t.Run("version unserved between two patches", func(t *testing.T) {
		c := defaultPubCase()
		set(&c, "v1.0.1", noAlpha, gadget)
		wantWithheld(t, c.run(t), PublishedServedDroppedPatch)
	})
}

func TestPublishedUnsupportedShapes(t *testing.T) {
	for name, edit := range map[string]func(*Target){
		"second channel":   func(tg *Target) { tg.Channels = []Channel{{Name: "experimental"}} },
		"declared channel": func(tg *Target) { tg.DeclaredChannel = "standard" },
		"built in code":    func(tg *Target) { tg.ConstructorProfile = kubevirtProfile },
		"remote source":    func(tg *Target) { tg.Remote = &Remote{} },
		"mode profile":     func(tg *Target) { tg.Component = antreaComponent },
	} {
		t.Run(name, func(t *testing.T) {
			c := defaultPubCase()
			c.edit = edit
			wantWithheld(t, c.run(t), PublishedUnsupportedTarget)
		})
	}
}

func TestPublishedStepAndLine(t *testing.T) {
	c := defaultPubCase()
	tg, s, fetch := c.build(t)
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	good := extract.VersionPair{Repo: repo, From: "1.0.0", FromTag: "v1.0.0", FromCommit: commitOf("v1.0.0"), To: "1.1.0", ToTag: "v1.1.0", ToCommit: commitOf("v1.1.0")}
	step := func(tags []extract.Tag, pair extract.VersionPair) PublishedDecision {
		d, err := New(tg).PublishedStep(s, repo, extract.ReleaseIndex{Repo: repo, Tags: tags}, pair, fetch)
		must(t, err)
		return d
	}
	wantWithheld(t, step(nil, good), PublishedUnknownStep)
	wantWithheld(t, step(s.tags, extract.VersionPair{}), PublishedUnknownStep)
	other := good
	other.ToCommit = commitOf("elsewhere")
	wantWithheld(t, step(s.tags, other), PublishedUnknownStep)
	skip := append(append([]extract.Tag{}, s.tags...), extract.Tag{Name: "v1.0.5", Commit: ""})
	wantWithheld(t, step(skip, good), PublishedLineIncomplete)
	// A release of the line that the repository cannot show.
	more := append(append([]extract.Tag{}, s.tags...), extract.Tag{Name: "v1.0.2", Commit: commitOf("v1.0.2")})
	wantWithheld(t, step(more, good), PublishedSourceUnread)
}

func pubChart(files map[string]string) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		_ = tw.WriteHeader(&tar.Header{Name: "synth/" + n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(files[n]))
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

func chartCase(edit func(tag string, files map[string]string)) pubCase {
	c := defaultPubCase()
	c.kind = ArtifactChart
	for _, tag := range pubTags {
		v := strings.TrimPrefix(tag, "v")
		files := map[string]string{
			"Chart.yaml":              fmt.Sprintf("apiVersion: v2\nname: synth\nversion: %s\nappVersion: %s\n", v, tag),
			"crds/all.yaml":           string(docs(c.src[tag]...)),
			"templates/operator.yaml": pubOperator,
			"templates/_helpers.tpl":  "{{- define \"x\" -}}x{{- end -}}\n",
			"templates/NOTES.txt":     "{{ .Release.Name }}\n",
		}
		if edit != nil {
			edit(tag, files)
		}
		c.art[tag] = [][]byte{pubChart(files)}
	}
	return c
}

func TestPublishedChartDecides(t *testing.T) {
	if d := chartCase(nil).run(t); !d.Decided {
		t.Fatalf("reason %q detail %q", d.Reason, d.Detail)
	}
}

func TestPublishedChartRefusals(t *testing.T) {
	sub := func(condition string) func(string, map[string]string) {
		return func(tag string, f map[string]string) {
			f["Chart.yaml"] += "dependencies:\n- name: inner\n  version: 1.0.0\n" + condition
			f["charts/inner/Chart.yaml"] = "apiVersion: v2\nname: inner\nversion: 1.0.0\n"
			f["charts/inner/crds/all.yaml"] = f["crds/all.yaml"]
			delete(f, "crds/all.yaml")
		}
	}
	replace := func(file, old, repl string) func(string, map[string]string) {
		return func(_ string, f map[string]string) { f[file] = strings.Replace(f[file], old, repl, 1) }
	}
	add := func(file, body string) func(string, map[string]string) {
		return func(_ string, f map[string]string) { f[file] = body }
	}
	for name, tc := range map[string]struct {
		edit   func(string, map[string]string)
		reason string
	}{
		"other release inside": {replace("Chart.yaml", "appVersion: v", "appVersion: v9"), PublishedChartIdentity},
		"no appVersion":        {replace("Chart.yaml", "appVersion:", "notAppVersion:"), PublishedChartIdentity},
		"other chart name":     {replace("Chart.yaml", "name: synth", "name: other"), PublishedChartIdentity},
		"other chart version":  {replace("Chart.yaml", "version: 1", "version: 9"), PublishedChartIdentity},
		"templated":            {add("templates/cm.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n"), PublishedTemplated},
		"gated definition":     {add("templates/crd.yaml", "{{- if .Values.installCRDs }}\n"+crd("Extra", "v1")+"{{- end }}\n"), PublishedTemplated},
		"missing dependency":   {replace("Chart.yaml", "name: synth\n", "name: synth\ndependencies:\n- name: absent\n"), PublishedDependencyMissing},
		"conditional subchart": {sub("  condition: inner.enabled\n"), PublishedValuesGated},
		"tagged subchart":      {sub("  tags: [extra]\n"), PublishedValuesGated},
		"grant in templates":   {add("templates/role.yaml", pubRole(`"*"`, `"*"`, `"*"`)), PublishedCRDWriteGrant},
		"undecodable crds":     {add("crds/z.yaml", "a: &x b\n"), PublishedUndecodable},
	} {
		t.Run(name, func(t *testing.T) {
			wantWithheld(t, chartCase(tc.edit).run(t), tc.reason)
		})
	}
	if d := chartCase(sub("")).run(t); !d.Decided {
		t.Fatalf("an unconditional subchart installs its definitions: %q %q", d.Reason, d.Detail)
	}
	c := defaultPubCase()
	c.kind = ArtifactChart
	wantWithheld(t, c.run(t), PublishedChartUnreadable)
}

func TestPublishedTargetField(t *testing.T) {
	good := `{"version":"1.0.0","artifacts":[{"kind":"manifest","url":"https://example.io/i.yaml","sha256":"sha256:` + strings.Repeat("a", 64) + `"}]}`
	load := func(published string) error {
		raw, err := source.ReadFile("target-argo-cd.json")
		must(t, err)
		var doc map[string]any
		must(t, json.Unmarshal(raw, &doc))
		doc["target"].(map[string]any)["published"] = json.RawMessage(published)
		raw, err = json.Marshal(doc)
		must(t, err)
		_, err = LoadTarget("target-argo-cd.json", raw)
		return err
	}
	chart := strings.Replace(good, `"kind":"manifest"`, `"kind":"chart","chart":"c","chartVersion":"1.0.0"`, 1)
	for _, ok := range []string{"[" + good + "]", "[" + chart + "]"} {
		must(t, load(ok))
	}
	for name, bad := range map[string]string{
		"empty list":       `[]`,
		"no artifacts":     `[{"version":"1.0.0","artifacts":[]}]`,
		"twice":            "[" + good + "," + good + "]",
		"not a release":    "[" + strings.Replace(good, `"version":"1.0.0"`, `"version":"1.0"`, 1) + "]",
		"kind":             "[" + strings.Replace(good, `"manifest"`, `"oci"`, 1) + "]",
		"plain http":       "[" + strings.Replace(good, "https://", "http://", 1) + "]",
		"credentials":      "[" + strings.Replace(good, "https://", "https://u:p@", 1) + "]",
		"short digest":     "[" + strings.Replace(good, strings.Repeat("a", 64), "aa", 1) + "]",
		"chart unnamed":    "[" + strings.Replace(good, `"manifest"`, `"chart"`, 1) + "]",
		"manifest named":   "[" + strings.Replace(good, `"kind":"manifest"`, `"kind":"manifest","chart":"c"`, 1) + "]",
		"unknown field":    "[" + strings.Replace(good, `"kind"`, `"trust":true,"kind"`, 1) + "]",
		"too many per tag": `[{"version":"1.0.0","artifacts":[` + strings.TrimSuffix(strings.Repeat(`{"kind":"manifest","url":"https://example.io/i","sha256":"sha256:`+strings.Repeat("a", 64)+`"},`, 9), ",") + `]}]`,
	} {
		if err := load(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, tg := range Targets {
		if tg.Published != nil {
			t.Errorf("%s names a published artifact", tg.Project)
		}
	}
}
