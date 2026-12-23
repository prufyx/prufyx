// SPDX-License-Identifier: AGPL-3.0-only

package knowledgerelease

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pinnedProbeTest is written into a temporary copy of the pinned source tree
// as a test of its cncfcheck package, so it reaches the pinned index parser
// itself. It builds the pinned release's own index (its own engine capability)
// and changes one thing at a time.
const pinnedProbeTest = `// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"sort"
	"testing"
)

func probeIndex(t *testing.T, edit func(doc *externalIndexDocument)) error {
	t.Helper()
	index, _, _, err := BuildEmbeddedExternalTargetsPinned("5", nil, "v0.1.0-beta.1")
	if err != nil {
		t.Fatalf("the pinned release does not build its own index: %v", err)
	}
	var doc externalIndexDocument
	if err := json.Unmarshal(index.Bytes, &doc); err != nil {
		t.Fatal(err)
	}
	edit(&doc)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseExternalIndex(raw)
	return err
}

func TestPinnedClientProbe(t *testing.T) {
	// The index of the pinned release itself is read.
	if err := probeIndex(t, func(*externalIndexDocument) {}); err != nil {
		t.Fatalf("control: the pinned client refuses its own index: %v", err)
	}
	// An index of the pinned capability that lists one community project the
	// pinned client does not know. The entry is a copy of a landscape entry
	// of that index, so it is well formed in every field; only its name, its
	// community path and its community marker are new. The pinned parser
	// refuses an entry of an unknown project in an exact-capability index as
	// ErrInvalid (split.go: a project it does not know is read only in compat
	// mode), and not as an integrity failure.
	err := probeIndex(t, func(doc *externalIndexDocument) {
		for _, entry := range doc.Projects {
			if entry.Catalog == "" {
				entry.Project = "zz-future-operator"
				entry.TargetPath = ExternalCommunityTargetPrefix + "zz-future-operator" + ExternalProjectTargetSuffix
				entry.Catalog = CatalogCommunity
				doc.Projects = append(doc.Projects, entry)
				sort.Slice(doc.Projects, func(i, j int) bool { return doc.Projects[i].Project < doc.Projects[j].Project })
				doc.Schema = ExternalIndexSchemaCommunity
				return
			}
		}
		t.Fatal("the pinned release lists no landscape project to copy")
	})
	t.Logf("PROBE unknown community project listed: %v (ErrInvalid %v, ErrIntegrity %v)", err, errors.Is(err, ErrInvalid), errors.Is(err, ErrIntegrity))
	if !errors.Is(err, ErrInvalid) || errors.Is(err, ErrIntegrity) {
		t.Fatalf("an unknown community project must be refused as ErrInvalid, got %v", err)
	}
	// A project the pinned client knows as a community project, listed under
	// the CNCF path (it changed catalogue): its entry is the index's own entry
	// with the path and the marker of a landscape project, so only the catalogue
	// is wrong. The pinned parser refuses it as ErrIntegrity (the entry does not
	// match its table), not as ErrInvalid.
	err = probeIndex(t, func(doc *externalIndexDocument) {
		for i := range doc.Projects {
			if doc.Projects[i].Catalog == CatalogCommunity {
				doc.Projects[i].TargetPath = ExternalProjectTargetPrefix + doc.Projects[i].Project + ExternalProjectTargetSuffix
				doc.Projects[i].Catalog = ""
				return
			}
		}
		t.Fatal("the pinned release lists no community project: nothing to move")
	})
	t.Logf("PROBE known community project under the CNCF path: %v (ErrInvalid %v, ErrIntegrity %v)", err, errors.Is(err, ErrInvalid), errors.Is(err, ErrIntegrity))
	if !errors.Is(err, ErrIntegrity) || errors.Is(err, ErrInvalid) {
		t.Fatalf("a known community project under the CNCF path must be refused as ErrIntegrity, got %v", err)
	}
}
`

// TestOldestClientRefusesListedFamilyTooNewCommunityTargets states what the
// pinned oldest supported client does with community targets, as far as a test
// can show it. The name keeps it in the CI step that builds the pinned client.
//
//  1. The package this tree's publisher builds for the pinned client from the
//     real knowledge, read by the pinned binary (`db verify`): the pinned
//     client answers either VERIFIED or exit 15 with the engine capability as
//     its cause, so that package never ends as an integrity or usage failure.
//     The same acceptance as the publish workflow's oldest-client gate. It
//     says nothing about the live feed, which no test reads.
//  2. The pinned release's own parser (a probe test run inside a copy of the
//     pinned source tree) on an index of the pinned engine capability: it
//     reads that index; it refuses it as ErrInvalid with one community
//     project it does not know, and as ErrIntegrity with a community project
//     it knows listed under the CNCF path. These are the two things the
//     publisher leaves out.
//
// What it does not show: a signed package of a project the pinned client does
// not know, read by the pinned binary. The pinned binary compares the engine
// capability of the package with its own before it reads any project, and a
// package built by this tree never has the pinned capability (the landscape
// and the registry differ), while the pinned release cannot sign a package
// that lists a project it does not know. So the binary answers the capability
// first for every package this tree builds, with or without the unknown
// project, and the refusal at the index is shown on the pinned parser only. The
// capability is not bent to make a package readable.
func TestOldestClientRefusesListedFamilyTooNewCommunityTargets(t *testing.T) {
	src := os.Getenv(pinnedClientSourceEnv)
	if src == "" {
		t.Skipf("integration test: set %s to the source tree of the oldest supported client", pinnedClientSourceEnv)
	}
	pinCLI := filepath.Join(src, "cli")
	if _, err := os.Stat(filepath.Join(pinCLI, "go.mod")); err != nil {
		t.Fatalf("%s=%s holds no cli/go.mod: %v", pinnedClientSourceEnv, src, err)
	}
	pinVersion := pinFileVersion(t)
	now := time.Now().UTC().Truncate(time.Second)
	bin := t.TempDir()
	pinned := filepath.Join(bin, "pinned")
	buildClient(t, pinCLI, "prufyx-community", pinVersion, pinned)

	// 1. The package of this tree's publisher for the pinned client.
	o := projectsFixture(t)
	o.Now = now
	o.OldestClient = pinVersion
	result, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("publisher for %s: %d community projects left out %v", pinVersion, result.CommunityProjectsExcluded, result.CommunityProjectsLeftOut)
	got := runVerify(t, pinned, filepath.Join(o.OutputDir, "cncf-projects-"+o.Revision+".tar"), o, o.Revision)
	t.Logf("pinned %s on that package: exit %d stdout=%.200q stderr=%q", pinVersion, got.code, got.stdout, strings.TrimSpace(got.stderr))
	switch {
	case got.code == 0 && strings.Contains(got.stdout, "VERIFIED"):
	case got.code == 15 && strings.Contains(got.stderr, "KNOWLEDGE CAPABILITY MISMATCH") && !strings.Contains(got.stderr, "upgrade prufyx to >="):
		// The package of this tree is read, or refused for the engine
		// capability: never as an integrity or usage failure.
	default:
		t.Fatalf("pinned client on the publisher's package: exit %d stdout=%q stderr=%q", got.code, got.stdout, got.stderr)
	}

	// 2. The pinned parser, inside a copy of the pinned tree.
	copyCLI := buildPinnedControl(t, pinCLI, pinVersion, filepath.Join(bin, "pinned-control"), now)
	if err := os.WriteFile(filepath.Join(copyCLI, "internal", "cncfcheck", "zz_probe_test.go"), []byte(pinnedProbeTest), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "test", "-count=1", "-timeout", "20m", "-run", "TestPinnedClientProbe", "-v", "./internal/cncfcheck/")
	cmd.Dir = copyCLI
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off")
	output, err := cmd.CombinedOutput()
	t.Logf("pinned parser probe:\n%s", output)
	if err != nil {
		t.Fatalf("the pinned parser probe failed: %v", err)
	}
	for _, want := range []string{"PROBE unknown community project listed:", "PROBE known community project under the CNCF path:", "--- PASS: TestPinnedClientProbe"} {
		if !strings.Contains(string(output), want) {
			t.Fatalf("the probe did not run %q", want)
		}
	}
}
