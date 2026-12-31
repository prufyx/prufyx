// SPDX-License-Identifier: AGPL-3.0-only

package knowledgerelease

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/maintainer/tufrole"
)

// buildSignerAt builds cmd/prufyx-signer with its clock file replaced, so that
// the program signs at the instant the release below is made at.
func buildSignerAt(t *testing.T, now time.Time) string {
	t.Helper()
	dir := t.TempDir()
	source, err := filepath.Abs(filepath.Join("..", "..", "..", "cmd", "prufyx-signer", "clock.go"))
	if err != nil {
		t.Fatal(err)
	}
	clockFile := filepath.Join(dir, "clock.go")
	replacement := fmt.Sprintf("package main\n\nimport \"time\"\n\nfunc clock() time.Time { return time.Unix(%d, 0).UTC() }\n", now.Unix())
	if err := os.WriteFile(clockFile, []byte(replacement), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{source: clockFile}})
	if err != nil {
		t.Fatal(err)
	}
	overlayFile := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlayFile, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "prufyx-signer")
	build := exec.Command("go", "build", "-overlay", overlayFile, "-o", binary, "github.com/prufyx/prufyx/cli/cmd/prufyx-signer")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return binary
}

// signLikeRelease runs the signer over the target files of a release and holds
// the three signed files to the release's, byte for byte.
func signLikeRelease(t *testing.T, binary string, o Options) {
	t.Helper()
	work := t.TempDir()
	targets := filepath.Join(work, "targets")
	err := filepath.WalkDir(filepath.Join(o.OutputDir, "knowledge"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(o.OutputDir, path)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(targets, rel)), 0o700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(targets, rel), raw, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	// The keys are the throwaway keys of the fixture, held as the publishing
	// secrets hold them: the file without its last newline.
	key := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(string(raw), "\n")
	}
	output := filepath.Join(work, "signed")
	cmd := exec.Command(binary, "--targets-dir", targets, "--root", o.Root, "--root-digest", o.RootDigest,
		"--number", o.Revision, "--run-attempt", "1", "--expires", o.Expires, "--output-dir", output)
	cmd.Env = []string{
		"TARGETS_KEY=" + key(o.TargetsKey), "SNAPSHOT_KEY=" + key(o.SnapshotKey),
		"TIMESTAMP_KEY=" + key(o.TimestampKey), "PASSPHRASE=" + testPassphrase,
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("signer: %v: %s", err, stderr.String())
	}
	for _, name := range []string{o.Revision + ".targets.json", o.Revision + ".snapshot.json", "timestamp.json"} {
		want, err := os.ReadFile(filepath.Join(o.OutputDir, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(output, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(want) == 0 || !bytes.Equal(got, want) {
			t.Fatalf("%s differs from today's release", name)
		}
	}
}

// The signer makes, from the target files alone, the metadata that the release
// command makes today.
func TestSignerWritesTheSameBytesAsRelease(t *testing.T) {
	if tufrole.IndexPath != cncfcheck.ExternalIndexTargetPath || tufrole.MaxProjects != cncfcheck.MaxExternalIndexProjects {
		t.Fatal("the signer's index path or project bound differs from the engine's")
	}
	binary := buildSignerAt(t, pinnedNow)
	pin, err := os.ReadFile(filepath.Join("..", "..", "..", "knowledge", "oldest-supported-client.txt"))
	if err != nil {
		t.Fatal(err)
	}
	_, pinned, ok := strings.Cut(strings.TrimSpace(string(pin)), "version=")
	if !ok {
		t.Fatal("no version in the pin file")
	}
	for name, client := range map[string]string{"the pinned client": pinned, "an older client": "v0.1.0-beta.3"} {
		t.Run(name, func(t *testing.T) {
			first := fixture(t)
			// What the publishing workflow asks for: 14 days for all three.
			asked := pinnedNow.Add(TimestampLifetime).Format(time.RFC3339)
			first.Revision, first.Version, first.OldestClient = "150", 150, client
			first.Expires, first.TimestampExpires = asked, asked
			if _, err := Run(first); err != nil {
				t.Fatal(err)
			}
			signLikeRelease(t, binary, first)
			// The next release: unchanged projects keep the earlier revision.
			next := first
			next.Revision, next.Version = "151", 151
			next.FirstRelease, next.PreviousIndex = false, filepath.Join(first.OutputDir, filepath.FromSlash(tufrole.IndexPath))
			next.OutputDir = filepath.Join(filepath.Dir(first.OutputDir), "next")
			if _, err := Run(next); err != nil {
				t.Fatal(err)
			}
			signLikeRelease(t, binary, next)
		})
	}
}
