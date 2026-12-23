// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
)

const identitiesTestCommit = "0123456789abcdef0123456789abcdef01234567"

// treeRoot is the repository root of this checkout.
const treeRoot = "../../.."

func identitiesRow(t *testing.T, owner, name string, id int64) communityidentity.Identity {
	t.Helper()
	slug, refusal := communityidentity.ComputeSlug(owner, name)
	if refusal != nil {
		t.Fatal(refusal)
	}
	repository := "https://github.com/" + owner + "/" + name
	return communityidentity.Identity{Slug: slug, Repository: repository, RepositoryID: id, License: "Apache-2.0", LicenseSource: repository + "/blob/" + identitiesTestCommit + "/LICENSE"}
}

// identitiesTree is a root that holds the given list and the overlay of this
// checkout.
func identitiesTree(t *testing.T, list []byte) string {
	t.Helper()
	root := t.TempDir()
	for file, data := range map[string][]byte{identitiesFile: list, overlayFile: identitiesRead(t, filepath.Join(treeRoot, filepath.FromSlash(overlayFile)))} {
		path := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func identitiesRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func listFile(t *testing.T, rows ...communityidentity.Identity) []byte {
	t.Helper()
	list, err := communityidentity.NewList(rows)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := communityidentity.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func identitiesExit(t *testing.T, err error) int {
	t.Helper()
	var command *commandError
	if !errors.As(err, &command) {
		t.Fatalf("not a command error: %v", err)
	}
	return command.code
}

// The ordinary check: the list this checkout ships holds no name any source
// holds, the sub-project overlay included.
func TestShippedIdentitiesClashWithNoSource(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"identities", "check", "--root", treeRoot}, &out, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "ok") {
		t.Fatalf("output %q", out.String())
	}
}

func TestIdentitiesCheckRefusesAClashingRow(t *testing.T) {
	root := identitiesTree(t, listFile(t, identitiesRow(t, "grafana", "grafana", 9)))
	var out bytes.Buffer
	err := run([]string{"identities", "check", "--root", root}, &out, &out)
	if err == nil || identitiesExit(t, err) != 1 {
		t.Fatalf("accepted a row the project registry holds: %v", err)
	}
	if !strings.Contains(out.String(), "grafana-grafana") {
		t.Fatalf("the refusal does not name the row: %q", out.String())
	}
}

func TestIdentitiesCheckRefusesAFileThatDoesNotLoad(t *testing.T) {
	for name, raw := range map[string]string{
		"unknown field": `{"schema":"` + communityidentity.Schema + `","projects":[],"extra":1}`,
		"wrong schema":  `{"schema":"x","projects":[]}`,
		"not json":      `nope`,
		"empty":         ``,
	} {
		t.Run(name, func(t *testing.T) {
			root := identitiesTree(t, []byte(raw))
			err := run([]string{"identities", "check", "--root", root}, &bytes.Buffer{}, &bytes.Buffer{})
			if err == nil || identitiesExit(t, err) == 0 {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}

func TestIdentitiesDropWritesTheFileWithoutTheClashingRows(t *testing.T) {
	keep := identitiesRow(t, "acme", "widget", 7)
	clash := identitiesRow(t, "grafana", "grafana", 9)
	root := identitiesTree(t, listFile(t, keep, clash))
	var out bytes.Buffer
	if err := run([]string{"identities", "drop", "--root", root}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "removed grafana-grafana") || strings.Contains(out.String(), "acme-widget") {
		t.Fatalf("output %q", out.String())
	}
	written := identitiesRead(t, filepath.Join(root, filepath.FromSlash(identitiesFile)))
	if !bytes.Equal(written, listFile(t, keep)) {
		t.Fatalf("written file:\n%s", written)
	}
	// What is left is accepted, and a second drop removes nothing.
	if err := run([]string{"identities", "check", "--root", root}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"identities", "drop", "--root", root}, &out, &out); err != nil || strings.Contains(out.String(), "removed") {
		t.Fatalf("%v %q", err, out.String())
	}
}

func TestIdentitiesDropLeavesAFileThatDoesNotLoadAlone(t *testing.T) {
	bad := []byte(`{"schema":"` + communityidentity.Schema + `","projects":[],"extra":1}`)
	root := identitiesTree(t, bad)
	err := run([]string{"identities", "drop", "--root", root}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || identitiesExit(t, err) == 0 {
		t.Fatalf("accepted: %v", err)
	}
	if !bytes.Equal(identitiesRead(t, filepath.Join(root, filepath.FromSlash(identitiesFile))), bad) {
		t.Fatal("the file was rewritten")
	}
}

func TestIdentitiesUsage(t *testing.T) {
	for _, args := range [][]string{
		{"identities"},
		{"identities", "other", "--root", treeRoot},
		{"identities", "check"},
		{"identities", "check", "--root", treeRoot, "extra"},
		{"identities", "check", "--root", filepath.Join(t.TempDir(), "missing")},
	} {
		err := run(args, &bytes.Buffer{}, &bytes.Buffer{})
		if err == nil || identitiesExit(t, err) != 2 {
			t.Errorf("%v: %v", args, err)
		}
	}
}
