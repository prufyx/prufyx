// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/maintainer/targetguard"
)

// (F) Undo of a merged batch. An undo removes the rows and targets of one
// batch and keeps its file. It must be refused when a rule, a record or a
// later row depends on a removed row.

// wantUndoDepends is the reason a dependent undo is expected to be refused for.
const wantUndoDepends = "depends on"

type undoCase struct {
	f *onboardingFixture
	// before is main before the batch, merged is main now, undone is the
	// proposed undo.
	before, merged, undone Tree
	batch                  string
	removed                hostileProject
}

// newUndoCase merges a two-project batch and builds its undo; dependency is
// "", "rule", "record" or "later row".
func newUndoCase(t *testing.T, dependency string) undoCase {
	t.Helper()
	f, picks := newHostileBatch(t, 2, ownGroup)
	rec := f.record(t)
	f.sign(t, rec)
	u := undoCase{f: f, before: f.base, merged: copyTree(t, f.head), batch: DefaultLayout().Onboarding.Dir + "/" + rec.BatchID + ".json", removed: picks[0]}
	u.undone = copyTree(t, f.base)
	raw, err := f.head.Read(u.batch, maxOnboardingBytes)
	if err != nil {
		t.Fatal(err)
	}
	f.writeBatch(t, u.undone, rec.BatchID+".json", raw)

	on := func(base, head Tree) *onboardingFixture {
		g := *f
		g.base, g.head = base, head
		return &g
	}
	p := u.removed
	switch dependency {
	case "":
	case "rule", "record":
		for _, tr := range []Tree{u.merged, u.undone} {
			pack := dependentPack(t, tr, p, dependency)
			if tr == u.merged {
				on(u.before, tr).writePack(t, pack)
			} else {
				// The undone tree no longer registers the fact: nothing can
				// be generated from it, which is the point of the case.
				writeFile(t, tr.Root+"/"+cncfRulesPath, pack)
			}
		}
	case "later row":
		group := ownGroup(p)
		later := hostilePicks(t, 3)[2]
		list := func(slug string, kind string) func([]customresources.Project) []customresources.Project {
			return func(rows []customresources.Project) []customresources.Project {
				for i := range rows {
					if rows[i].Slug == slug {
						rows[i].Groups = []customresources.Group{{Name: group, Source: rows[i].Groups[0].Source, Kinds: []string{kind}}}
					}
				}
				return rows
			}
		}
		add := func(rows []customresources.Project) []customresources.Project {
			return append(rows, customresources.Project{Slug: later.slug, Catalog: customresources.CatalogCNCF, FactProject: strings.ReplaceAll(later.slug, "-", "_"),
				Component: later.component, Groups: []customresources.Group{{Name: group, Source: later.source(), Kinds: []string{"Gadget"}}}})
		}
		m := on(u.before, u.merged)
		m.editTable(t, func(rows []customresources.Project) []customresources.Project {
			return add(list(p.slug, "Widget")(rows))
		})
		on(u.before, u.undone).editTable(t, add)
	default:
		t.Fatalf("unknown dependency %q", dependency)
	}
	return u
}

// dependentPack is tr's pack with a rule, or a record (a path policy), about p.
func dependentPack(t *testing.T, tr Tree, p hostileProject, dependency string) []byte {
	t.Helper()
	pack := readPack(t, tr, cncfRulesPath)
	fact := "component." + strings.ReplaceAll(p.slug, "-", "_") + ".custom_resource_versions_set"
	source := func(id, commit string) map[string]any {
		return map[string]any{"id": id, "url": "https://" + p.repo + "/blob/" + commit + "/" + obCRD, "revision": commit,
			"contentDigest": obLedger, "startLine": 1, "endLine": 10}
	}
	evidence := map[string]any{"basis": "mechanical", "state": "active",
		"extractor":  map[string]any{"id": "crd.version-removal." + p.slug, "version": "1.0.0", "codeDigest": obLedger},
		"derivedAt":  "2026-10-03T00:00:00Z",
		"reviewedAt": "2026-10-03T00:00:00Z", "validUntil": "2027-01-01T00:00:00Z",
		"sources": []any{source("crd-1-1-0", obTo), source("crd-versions-1-0-0", obFrom)}}
	switch dependency {
	case "rule":
		pack.entries = append(pack.entries, map[string]any{
			"project":     p.slug,
			"description": "Synthetic 1.1.0 no longer serves version v1alpha1 of Widget.",
			"requiredFacts": []any{map[string]any{"component": p.component, "description": "Custom-resource versions of the complete target apply set.",
				"enumTokens": nil, "id": fact, "side": "proposed", "type": "set"}},
			"rule": map[string]any{
				"evidence": evidence, "id": p.slug + ".crd-version-removal.widgets.1-0-0-to-1-1-0",
				"nextAction": "change apiVersion of Widget to v1 before upgrading to 1.1.0",
				"operator":   "forbid_set_member", "reasonCode": "CRD_VERSION_NOT_SERVED",
				"setCondition": map[string]any{"component": p.component, "factId": fact, "members": []any{ownGroup(p) + "/v1alpha1/Widget"}, "side": "proposed"},
				"subject":      map[string]any{"component": p.component, "from": "1.0.0", "to": "1.1.0"},
			},
		})
		pack.sortByID()
	case "record":
		// A path policy. (A line attestation of the custom-resource family
		// cannot stand here: it admits only components the built-in table
		// already holds, which a synthetic project is not.)
		var policies []map[string]any
		if raw, ok := pack.fields["pathPolicies"]; ok {
			if err := json.Unmarshal(raw, &policies); err != nil {
				t.Fatal(err)
			}
		}
		policies = append(policies, map[string]any{"component": p.component, "policy": "sequential_minor",
			"evidence": map[string]any{"state": "active", "reviewedAt": "2026-10-03T00:00:00Z", "validUntil": "2027-01-01T00:00:00Z",
				"sources": []any{source("upgrade-order", obTo)}}})
		sort.Slice(policies, func(i, j int) bool { return policies[i]["component"].(string) < policies[j]["component"].(string) })
		raw, err := json.Marshal(policies)
		if err != nil {
			t.Fatal(err)
		}
		pack.fields["pathPolicies"] = raw
	}
	entries, err := json.Marshal(pack.entries)
	if err != nil {
		t.Fatal(err)
	}
	pack.fields["entries"] = entries
	render := func() []byte {
		out, err := json.MarshalIndent(pack.fields, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return append(out, '\n')
	}
	// The new content may need a higher pack schema level.
	spec, ok := DefaultLayout().pack("cncf")
	if !ok {
		t.Fatal("no cncf pack")
	}
	schema, err := spec.RequiredSchema(render())
	if err != nil {
		t.Fatal(err)
	}
	if pack.fields["schema"], err = json.Marshal(schema); err != nil {
		t.Fatal(err)
	}
	return render()
}

// The trees of the undo cases are sound: main with the dependency loads, a
// clean undo differs from main before the batch by the batch file only, and
// every dependency is really about a removed row.
func TestHostileUndoFixtures(t *testing.T) {
	t.Parallel()
	for _, dependency := range []string{"", "rule", "record", "later row"} {
		t.Run("dependency "+dependency, func(t *testing.T) {
			u := newUndoCase(t, dependency)
			table, err := u.merged.Read(DefaultLayout().Onboarding.TablePath, MaxFileBytes)
			if err != nil {
				t.Fatal(err)
			}
			spec, ok := DefaultLayout().pack("cncf")
			if !ok {
				t.Fatal("no cncf pack")
			}
			if _, err := spec.AdmitWith(u.merged, AdmitOpts{TableRaw: table}); err != nil {
				t.Fatalf("main does not load: %v", err)
			}
			rows, _, err := customresources.LoadTable(table)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := projectsBySlug(rows)[u.removed.slug]; !ok || !u.merged.Exists(u.batch) || !u.undone.Exists(u.batch) {
				t.Fatal("the batch's row or file is missing")
			}
			if u.undone.Exists(targetPath(DefaultLayout().Onboarding, u.removed.slug)) {
				t.Fatal("the undo keeps the target")
			}
			paths, err := ChangedPaths(u.before, u.undone)
			if err != nil {
				t.Fatal(err)
			}
			sort.Strings(paths)
			if dependency == "" {
				if !reflect.DeepEqual(paths, []string{u.batch}) {
					t.Fatalf("a clean undo differs from main before the batch in %v", paths)
				}
				return
			}
			want := cncfRulesPath
			if dependency == "later row" {
				want = DefaultLayout().Onboarding.TablePath
			}
			if i := sort.SearchStrings(paths, want); i == len(paths) || paths[i] != want {
				t.Fatalf("the dependency is not in the undone tree: %v", paths)
			}
		})
	}
}

// ownerUndo completes the undo as its author does: the guard.json entries of
// both removed projects and the owner's approval file. An undo something
// depends on cannot be signed, so its approval is an empty document; the gate
// must refuse it for the dependency before it reads the approval.
func ownerUndo(t *testing.T, u undoCase, clean bool) {
	t.Helper()
	batch := strings.TrimSuffix(filepath.Base(u.batch), ".json")
	var removals []targetguard.Removal
	for _, p := range hostilePicks(t, 2) {
		for _, kind := range []string{targetguard.KindProject, targetguard.KindTarget} {
			removals = append(removals, targetguard.Removal{Kind: kind, Project: p.slug, Reason: "Withdraws the onboarding batch of this project."})
		}
	}
	writeGuard(t, u.merged)
	writeGuard(t, u.undone, removals...)
	path := filepath.Join(u.undone.Root, filepath.FromSlash(DefaultLayout().ApprovalDir), OnboardingUndoPack, batch+".json")
	if !clean {
		writeFile(t, path, []byte("{}\n"))
		return
	}
	subject, err := OnboardingUndoApprovalSubject(DefaultLayout(), u.merged, u.undone, batch)
	if err != nil {
		t.Fatal(err)
	}
	keyRaw, err := u.merged.Read(DefaultLayout().ApprovalKeysPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseApprovalKeys(keyRaw)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := SignApproval(SignApprovalOptions{Subject: subject, CandidateID: "pr-2", Identity: obOwner, Keys: keys, Key: u.f.key.private, Now: gateNow})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, raw)
}

// The expected outcomes. The undo is the owner's own change.
func TestHostileUndo(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ dependency, want string }{
		"nothing depends on the batch":   {"", ""},
		"a rule depends on a row":        {"rule", wantUndoDepends},
		"a record depends on a row":      {"record", wantUndoDepends},
		"a later row depends on a group": {"later row", wantUndoDepends},
	} {
		t.Run(name, func(t *testing.T) {
			u := newUndoCase(t, tc.dependency)
			ownerUndo(t, u, tc.want == "")
			r := runGate(t, Options{Base: u.merged, Head: u.undone, Source: u.f.src, Author: obOwner, Sender: obOwner})
			if tc.want == "" {
				requirePass(t, r)
				return
			}
			if r.Passed() {
				t.Fatal("the gate admits an undo something depends on")
			}
			for _, failure := range failedChecks(r) {
				if strings.Contains(failure, tc.want) && strings.Contains(failure, u.removed.slug) {
					return
				}
			}
			t.Fatalf("refused for another reason than %q about %s:\n%s", tc.want, u.removed.slug, strings.Join(failedChecks(r), "\n"))
		})
	}
}
