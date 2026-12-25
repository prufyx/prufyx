// SPDX-License-Identifier: AGPL-3.0-only

package knowledgeexport

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

// pinnedClient is the oldest client a publication may name.
const pinnedClient = cncfcheck.PublicationClientFloor

// An export for a client below the floor, or for none, is refused and leaves
// no directory behind, as the release refuses it.
func TestWriteRefusesClientBelowPublicationFloor(t *testing.T) {
	for _, client := range []string{"v0.1.0-beta.1", "v0.1.0-beta.2", ""} {
		output := filepath.Join(t.TempDir(), "targets")
		if err := Write(Options{Revision: "73", Output: output, OldestClient: client}); !errors.Is(err, ErrRejected) {
			t.Fatalf("client %q: %v", client, err)
		}
		if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("client %q: refused export left output: %v", client, err)
		}
	}
}

// The refusal keeps ErrRejected and carries the cause, so the command can name
// the client reason; an export without a client, and a retired profile, do not
// carry the too-old cause.
func TestWriteRefusalCarriesClientCause(t *testing.T) {
	err := Write(Options{Revision: "73", Output: filepath.Join(t.TempDir(), "targets"), OldestClient: "v0.1.0-beta.1"})
	if !errors.Is(err, ErrRejected) || !errors.Is(err, cncfcheck.ErrPublicationClientTooOld) {
		t.Fatalf("want ErrRejected and the too-old cause, got %v", err)
	}
	err = Write(Options{Revision: "73", Output: filepath.Join(t.TempDir(), "targets")})
	if !errors.Is(err, ErrRejected) || errors.Is(err, cncfcheck.ErrPublicationClientTooOld) {
		t.Fatalf("no client: %v", err)
	}
	err = Write(Options{Profile: "cncf", Revision: "73", Output: filepath.Join(t.TempDir(), "c"), OldestClient: "v0.1.0-beta.1"})
	if !errors.Is(err, ErrRejected) || errors.Is(err, cncfcheck.ErrPublicationClientTooOld) {
		t.Fatalf("retired profile: %v", err)
	}
}

func TestRetiredSingleExportDoesNotCreateOutput(t *testing.T) {
	output := filepath.Join(t.TempDir(), "constraints.v1.json")
	if err := Write(Options{Profile: "cncf", Revision: "73", Output: output}); !errors.Is(err, ErrRejected) {
		t.Fatalf("retired export: %v", err)
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired export created output: %v", err)
	}
}

func TestWriteRejectsExistingOrInvalidOptions(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(existing, []byte("sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(Options{Profile: "cncf", Revision: "1", Output: existing}); !errors.Is(err, ErrRejected) {
		t.Fatalf("existing error=%v", err)
	}
	if raw, err := os.ReadFile(existing); err != nil || string(raw) != "sentinel" {
		t.Fatalf("existing changed raw=%q err=%v", raw, err)
	}
	for _, options := range []Options{
		{Profile: "other", Revision: "1", Output: filepath.Join(dir, "other.json")},
		{Profile: "cncf", Revision: "0", Output: filepath.Join(dir, "zero.json")},
		{Profile: "cncf", Revision: "1", Output: ""},
	} {
		if err := Write(options); !errors.Is(err, ErrRejected) {
			t.Fatalf("options=%+v err=%v", options, err)
		}
	}
}

func TestWriteProjectsExportsIndexAndProjectTargets(t *testing.T) {
	output := filepath.Join(t.TempDir(), "targets")
	if err := Write(Options{Revision: "73", Output: output, OldestClient: pinnedClient}); err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(filepath.Join(output, "knowledge", "cncf", "index.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := cncfcheck.ParseExternalIndex(index)
	if err != nil || len(parsed.Entries()) < 2 {
		t.Fatalf("index err=%v entries=%d", err, len(parsed.Entries()))
	}
	for _, entry := range parsed.Entries() {
		raw, err := os.ReadFile(filepath.Join(output, filepath.FromSlash(entry.TargetPath)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cncfcheck.AdmitExternalProjectTarget(parsed, entry.Project, raw); err != nil {
			t.Fatalf("%s: %v", entry.TargetPath, err)
		}
	}
	// A second export onto the same directory is refused and changes nothing.
	if err := Write(Options{Profile: ProfileCNCFProjects, Revision: "73", Output: output, OldestClient: pinnedClient}); !errors.Is(err, ErrRejected) {
		t.Fatalf("existing directory: %v", err)
	}
	// The next revision built from this index keeps unchanged projects at 73.
	previous := filepath.Join(t.TempDir(), "index.json")
	if err := os.WriteFile(previous, index, 0o644); err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(t.TempDir(), "next")
	if err := Write(Options{Profile: ProfileCNCFProjects, Revision: "74", Output: next, PreviousIndex: previous, OldestClient: pinnedClient}); err != nil {
		t.Fatal(err)
	}
	nextIndex, err := os.ReadFile(filepath.Join(next, "knowledge", "cncf", "index.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	nextParsed, err := cncfcheck.ParseExternalIndex(nextIndex)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range nextParsed.Entries() {
		if entry.Revision != "73" {
			t.Fatalf("unchanged project %s moved to revision %s", entry.Project, entry.Revision)
		}
	}
	// A revision that does not advance the previous index is refused.
	if err := Write(Options{Profile: ProfileCNCFProjects, Revision: "73", Output: filepath.Join(t.TempDir(), "same"), PreviousIndex: previous, OldestClient: pinnedClient}); !errors.Is(err, ErrRejected) {
		t.Fatalf("non-advancing revision: %v", err)
	}
	// The single-target profile takes no previous index.
	if err := Write(Options{Profile: "cncf", Revision: "73", Output: filepath.Join(t.TempDir(), "c.json"), PreviousIndex: previous}); !errors.Is(err, ErrRejected) {
		t.Fatalf("cncf profile accepted --previous-index: %v", err)
	}
}
