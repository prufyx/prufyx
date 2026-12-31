// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/tufrole"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func rehearsalDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The throwaway keys are made without a terminal, each opens with the written
// passphrase, the root key does not, and the root ends within two days.
func TestKnowledgeSignRehearsalKeys(t *testing.T) {
	keys := filepath.Join(rehearsalDir(t), "keys")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"knowledge-sign", "rehearsal-keys", "--key-dir", keys}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Status     string `json:"status"`
		RootDigest string `json:"rootDigest"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &receipt); err != nil || receipt.Status != "REHEARSAL" {
		t.Fatalf("receipt %q: %v", stdout.String(), err)
	}
	rootRaw, err := os.ReadFile(filepath.Join(keys, "root.json"))
	if err != nil || tufrole.Digest(rootRaw) != receipt.RootDigest {
		t.Fatalf("root: %v", err)
	}
	root, err := tufrole.AdmitRoot(rootRaw, receipt.RootDigest)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(root.Signed.Expires); left <= 24*time.Hour || left > 48*time.Hour {
		t.Errorf("root expires in %s", left)
	}
	info, err := os.Stat(filepath.Join(keys, "passphrase"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("passphrase file: %v", err)
	}
	passphrase, err := os.ReadFile(filepath.Join(keys, "passphrase"))
	if err != nil || !tufrole.ValidPassphrase(passphrase) || strings.ContainsAny(string(passphrase), "\r\n") {
		t.Fatalf("passphrase: %v", err)
	}
	if strings.Contains(stdout.String()+stderr.String(), string(passphrase)) {
		t.Error("the passphrase is printed")
	}
	for _, role := range []string{metadata.TARGETS, metadata.SNAPSHOT, metadata.TIMESTAMP, metadata.ROOT} {
		raw, err := os.ReadFile(filepath.Join(keys, role+".key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = tufrole.DecryptPrivateKey(raw, passphrase)
		if (err == nil) == (role == metadata.ROOT) {
			t.Errorf("%s key with the written passphrase: %v", role, err)
		}
	}
	// Two calls share nothing.
	other := filepath.Join(rehearsalDir(t), "keys")
	stdout.Reset()
	if err := run([]string{"knowledge-sign", "rehearsal-keys", "--key-dir", other}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if second, err := os.ReadFile(filepath.Join(other, "passphrase")); err != nil || bytes.Equal(second, passphrase) {
		t.Fatalf("second passphrase: %v", err)
	}
}

func TestKnowledgeSignRehearsalKeysRefusals(t *testing.T) {
	existing := filepath.Join(rehearsalDir(t), "keys")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	checkout := rehearsalDir(t)
	if err := os.Mkdir(filepath.Join(checkout, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	open := rehearsalDir(t)
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no directory":       {},
		"relative":           {"--key-dir", "keys"},
		"existing":           {"--key-dir", existing},
		"inside a checkout":  {"--key-dir", filepath.Join(checkout, "keys")},
		"open parent":        {"--key-dir", filepath.Join(open, "keys")},
		"extra argument":     {"--key-dir", filepath.Join(rehearsalDir(t), "keys"), "more"},
		"a root expiry":      {"--key-dir", filepath.Join(rehearsalDir(t), "keys"), "--root-expires", "2030-01-01T00:00:00Z"},
		"a given passphrase": {"--key-dir", filepath.Join(rehearsalDir(t), "keys"), "--passphrase-file", "/x"},
	} {
		var stdout, stderr bytes.Buffer
		if err := run(append([]string{"knowledge-sign", "rehearsal-keys"}, args...), &stdout, &stderr); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if stdout.Len() != 0 {
			t.Errorf("%s: printed %q", name, stdout.String())
		}
	}
	if entries, err := os.ReadDir(existing); err != nil || len(entries) != 0 {
		t.Errorf("an existing directory was written to: %v", err)
	}
}
