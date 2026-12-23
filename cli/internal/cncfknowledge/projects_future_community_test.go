// SPDX-License-Identifier: AGPL-3.0-only

package cncfknowledge_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// A store that holds a community project this build does not know answers for
// every known project exactly as the same store without it, and answers a
// check that names the unknown project as it answers any unknown project.
func TestUnknownCommunityProjectNeverChangesAnAnswer(t *testing.T) {
	repo, err := knowledgefixture.NewProjectsRepository(time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	dir := t.TempDir()
	root := writePrivate(t, dir, "root.json", repo.Root)

	index, projects, err := cncfcheck.BuildEmbeddedExternalTargets("5", nil)
	if err != nil {
		t.Fatal(err)
	}
	plain := map[string][]byte{index.Path: index.Bytes}
	for _, project := range projects {
		plain[project.Path] = project.Bytes
	}
	const unknown = "zz-future-operator"
	extended, err := knowledgefixture.WithFutureCommunityProject(plain, knowledgefixture.FutureCommunityOptions{Slug: unknown})
	if err != nil {
		t.Fatal(err)
	}
	stores := map[string]string{}
	for name, targets := range map[string]map[string][]byte{"plain": plain, "extended": extended} {
		raw, err := repo.Package(knowledgefixture.ProjectsPackage{Version: 1, Targets: targets})
		if err != nil {
			t.Fatal(err)
		}
		store := filepath.Join(dir, name)
		receipt, err := knowledge.ImportConstraintsProjects(knowledge.ImportRequest{PackagePath: writePrivate(t, dir, name+".tar", raw), StoreRoot: store, BootstrapRootPath: root, BootstrapRootDigest: repo.RootDigest})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "extended" && (len(receipt.UnreadableProjects) != 1 || receipt.UnreadableProjects[0] != unknown) {
			t.Fatalf("the unknown project is not told: %v", receipt.UnreadableProjects)
		}
		stores[name] = store
	}

	empty := []byte(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED","current":{"components":[]},"proposed":{"components":[]}}`)
	for _, tc := range []struct {
		project string
		input   []byte
	}{{"opa", []byte(opaInputBlocked)}, {"opa", []byte(opaInputPass)}, {"opa", empty}, {"helm", empty}} {
		var claims [2][]byte
		var exits [2]int
		for i, name := range []string{"plain", "extended"} {
			report, err := cncfknowledge.EvaluateCurrent(cncfknowledge.Request{Selection: knowledge.SelectionRequest{StoreRoot: stores[name]}, Project: tc.project, Input: tc.input, InputDigest: digest(tc.input)})
			if err != nil {
				t.Fatalf("%s %s: %v", name, tc.project, err)
			}
			if claims[i], err = json.Marshal(report.Check.Check.Claims); err != nil {
				t.Fatal(err)
			}
			exits[i] = cncfknowledge.ClaimExit(report)
		}
		if !bytes.Equal(claims[0], claims[1]) || exits[0] != exits[1] || exits[1] == 3 {
			t.Fatalf("%s: answers differ:\nplain=%s (%d)\nextended=%s (%d)", tc.project, claims[0], exits[0], claims[1], exits[1])
		}
	}

	// Asked for by name, the unknown project gets the ordinary answer for a
	// name this build does not know: the same refusal whether the store lists
	// it or not, never an integrity failure and never a claim.
	for _, name := range []string{"plain", "extended"} {
		_, err := cncfknowledge.EvaluateCurrent(cncfknowledge.Request{Selection: knowledge.SelectionRequest{StoreRoot: stores[name]}, Project: unknown, Input: empty, InputDigest: digest(empty)})
		if errors.Is(err, cncfknowledge.ErrIntegrity) || errors.Is(err, cncfcheck.ErrIntegrity) {
			t.Fatalf("%s: an integrity failure for an unknown project asked for by name: %v", name, err)
		}
		if !errors.Is(err, cncfcheck.ErrInvalid) || err.Error() != "invalid CNCF check request" {
			t.Fatalf("%s: unknown project asked for by name: %v", name, err)
		}
	}
}
