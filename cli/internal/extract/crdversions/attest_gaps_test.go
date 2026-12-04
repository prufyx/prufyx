// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

const gapListed = "artifacts/crds.yaml"

func indented(s, pad string) string {
	return pad + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n"+pad) + "\n"
}

// gapRun runs the releases with Alpha and Beta's listed file and reports
// whether the pair 1.0.0 -> 1.1.0 is attested.
func gapRun(t *testing.T, submodulePaths []string, releases ...release) (bool, *extract.Output) {
	t.Helper()
	tg := attestingTarget(Exclusion{Path: "reviewed/", Reason: "fixtures", Evidence: "read"})
	tg.Paths = []PathSpec{{Path: gapListed}}
	s := newSynth(releases...)
	var out *extract.Output
	if len(submodulePaths) == 0 {
		out = runSynth(t, tg, s)
	} else {
		ls := submodules{synthRepo: s, paths: map[string]bool{}}
		for _, p := range submodulePaths {
			ls.paths[p] = true
		}
		repo, err := extract.ParseRepo(tg.Repo)
		must(t, err)
		out, err = extract.Run(context.Background(), New(tg).WithIndex(syntheticOwnership(tg, synthGroup)), ReleaseTags(New(tg), ls), ls, extract.Options{Repo: repo, DerivedAt: derivedAt})
		must(t, err)
	}
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	var attestation extract.PairAttestation
	if p.Attestation != nil {
		attestation = *p.Attestation
	}
	var findings []Finding
	var copies []string
	if proof.From != nil && proof.From.Scan != nil {
		findings, copies = proof.From.Scan.Findings, proof.From.Scan.Copies
	}
	t.Logf("pair=%s reason=%q attestation=%s %q earlier findings=%+v earlier copies=%v", p.Status, p.Reason, attestation.Status, attestation.Reason, findings, copies)
	return attestation.Status == extract.PairAttested || len(out.Attestations) != 0, out
}

// M1: a definition held inside a string or a nested mapping of a file that
// also has a top-level definition is lost without the line noticing.
func TestLossOfEmbeddedDefinitionIsNotAttested(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	beta := crd("Beta", "v1")
	inString := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\ndata:\n  beta.yaml: |\n" + indented(beta, "    ")
	empty := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\ndata: {}\n"
	nested := "apiVersion: example.com/v1\nkind: Bundle\nmetadata:\n  name: x\nmanifest:\n" + indented(beta, "  ")
	nestedEmpty := "apiVersion: example.com/v1\nkind: Bundle\nmetadata:\n  name: x\nmanifest: {}\n"
	install := func(top, rest string) string { return top + "---\n" + rest }
	legacyAlpha := legacyCRD("Alpha", "v1beta1", "v1")

	const open, dflt = "kustomize/base/install.yaml", "deploy/examples/install.yaml"
	for _, c := range []struct{ name, listed, path, before, after string }{
		{"string, open tree", "", open, install(alpha, inString), install(alpha, empty)},
		{"string, default directory", "", dflt, install(alpha, inString), install(alpha, empty)},
		{"nested mapping, open tree", "", open, install(alpha, nested), install(alpha, nestedEmpty)},
		{"string beside a v1beta1 definition", "", open, install(legacyAlpha, inString), install(legacyAlpha, empty)},
		{"string beside a templated definition", "", open, install(metallbTemplate(alpha), inString), install(metallbTemplate(alpha), empty)},
		{"string in the listed file", "string", "", inString, empty},
		{"nested mapping in the listed file", "nested", "", nested, nestedEmpty},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := func(rest string) map[string]string {
				if c.listed != "" {
					return map[string]string{gapListed: install(alpha, rest)}
				}
				return map[string]string{gapListed: alpha + "---\n" + crd("Gamma", "v1"), c.path: rest}
			}
			if attested, _ := gapRun(t, nil, release{"v1.0.0", files(c.before)}, release{"v1.1.0", files(c.after)}); attested {
				t.Errorf("line attested although an embedded definition is gone")
			}
		})
	}
}

// Files that hold nothing beside the definitions read stay attested.
func TestFilesWithoutNestedDefinitionsStayAttested(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	config := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\ndata:\n  note: the CustomResourceDefinition of Alpha\n"
	described := strings.Replace(alpha, "        type: object\n", "        type: object\n        description: Alpha is a CustomResourceDefinition example.\n", 1)
	const open, dflt = "kustomize/base/install.yaml", "deploy/examples/install.yaml"
	for _, c := range []struct{ name, listed, path, content string }{
		{"copy beside a plain object", "", open, alpha + "---\n" + config},
		{"copy in a default directory", "", dflt, alpha + "---\n" + config},
		{"v1beta1 copy beside a plain object", "", open, legacyCRD("Alpha", "v1beta1", "v1") + "---\n" + config},
		{"templated copy", "", open, metallbTemplate(alpha)},
		{"description that names the kind in prose", "", open, described},
		{"listed file beside a plain object", alpha + "---\n" + config, "", ""},
		{"listed description that names the kind in prose", described, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{gapListed: alpha}
			if c.listed != "" {
				files[gapListed] = c.listed
			}
			if c.path != "" {
				files[c.path] = c.content
			}
			if attested, _ := gapRun(t, nil, release{"v1.0.0", files}, release{"v1.1.0", files}); !attested {
				t.Errorf("unchanged line not attested")
			}
		})
	}
}

// Excluded content that is the same at every release, or that is added and
// kept, stays attested.
func TestUnchangedExcludedContentStaysAttested(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	beta := crd("Beta", "v1")
	list := "apiVersion: v1\nkind: List\nitems:\n- " + strings.TrimPrefix(indented(beta, "  "), "  ")
	inString := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\ndata:\n  beta.yaml: |\n" + indented(beta, "    ")
	files := map[string]string{
		gapListed:                        alpha,
		"reviewed/all.yaml":              list,
		"reviewed/crds.yaml":             kueueTemplate(beta),
		"reviewed/broken.yaml":           "kind: CustomResourceDefinition\nspec: [\n",
		"reviewed/install.yaml":          alpha + "---\n" + inString,
		"reviewed/charts/sub-1.0.0.tgz":  "binary",
		"reviewed/sub":                   "x",
		"reviewed/extra/definition.yaml": beta,
	}
	without := map[string]string{gapListed: alpha}
	changedSchema := map[string]string{}
	for p, c := range files {
		changedSchema[p] = c
	}
	changedSchema["reviewed/extra/definition.yaml"] = strings.Replace(beta, "type: object", "type: object\n        description: changed", 1)

	for _, c := range []struct {
		name     string
		releases []release
	}{
		{"unchanged", []release{{"v1.0.0", files}, {"v1.1.0", files}, {"v1.1.1", files}}},
		{"added at the later line and kept", []release{{"v1.0.0", without}, {"v1.1.0", files}, {"v1.1.1", files}}},
		{"a read definition with another schema", []release{{"v1.0.0", files}, {"v1.1.0", changedSchema}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if attested, _ := gapRun(t, []string{"reviewed/sub"}, c.releases...); !attested {
				t.Errorf("line not attested")
			}
		})
	}
}

// M2: content under a reviewed exclusion that is never read as a definition
// is deleted and the line is still attested.
func TestLossOfUnreadExcludedContentIsNotAttested(t *testing.T) {
	alpha := crd("Alpha", "v1beta1", "v1")
	beta := crd("Beta", "v1")
	list := "apiVersion: v1\nkind: List\nitems:\n- " + strings.TrimPrefix(indented(beta, "  "), "  ")

	for _, c := range []struct {
		name, path, content string
		submodule           bool
	}{
		{"List", "reviewed/all.yaml", list, false},
		{"refused template", "reviewed/crds.yaml", kueueTemplate(beta), false},
		{"undecodable", "reviewed/broken.yaml", "kind: CustomResourceDefinition\nspec: [\n", false},
		{"packaged chart", "reviewed/charts/sub-1.0.0.tgz", "binary", false},
		{"submodule", "reviewed/sub", "x", true},
	} {
		for _, later := range []struct{ name, content string }{{"deleted", ""}, {"replaced", "other"}} {
			// A packaged chart or submodule with other bytes is the same
			// listing entry in this fixture: only deletion is a case.
			if later.content != "" && (c.submodule || strings.HasSuffix(c.path, ".tgz")) {
				continue
			}
			t.Run(c.name+"/"+later.name, func(t *testing.T) {
				before := map[string]string{gapListed: alpha, c.path: c.content}
				after := map[string]string{gapListed: alpha}
				if later.content != "" {
					after[c.path] = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"
				}
				var subs []string
				if c.submodule {
					subs = []string{c.path}
				}
				if attested, _ := gapRun(t, subs, release{"v1.0.0", before}, release{"v1.1.0", after}); attested {
					t.Errorf("line attested although unread excluded content is gone")
				}
			})
		}
	}
}
