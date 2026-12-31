// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/botsigner"
)

func goodEnv() map[string]string {
	return map[string]string{
		"GITHUB_REF": "refs/heads/main", "GITHUB_SHA": strings.Repeat("1", 40), "GITHUB_TOKEN": "t",
		"KNOWLEDGE_BOT_SIGNER_PAUSED": "true", "KNOWLEDGE_BOT_SIGNER_PAUSED_KINDS": "rule",
		"WEB_APPROVAL_KEYS_DIGEST": "sha256:x",
	}
}

func goodArgs(out string) []string {
	return []string{"sign", "--batch", "ob-20261231-1", "--checkout", "co", "--frame-dir", "fd", "--frame-digest", "sha256:y", "--out", out}
}

func TestParse(t *testing.T) {
	env := goodEnv()
	o, err := parse(goodArgs("o"), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	want := botsigner.Inputs{Batch: "ob-20261231-1", Ref: "refs/heads/main", SHA: strings.Repeat("1", 40), Paused: "true", PausedKinds: "rule",
		KeysDigest: "sha256:x", FrameDigest: "sha256:y"}
	got := o.in
	got.BuildRevision, got.BuildModified = "", false
	if got != want || o.token != "t" || o.checkout != "co" || o.frameDir != "fd" || o.out != "o" {
		t.Fatalf("%+v", o)
	}
}

func TestParseRefuses(t *testing.T) {
	env := goodEnv()
	get := func(k string) string { return env[k] }
	good := goodArgs("o")
	cases := map[string][]string{
		"nothing": nil, "no mode": good[1:], "the admit mode": append([]string{"admit"}, good[1:]...),
		"a trailing word": append(append([]string{}, good...), "x"),
		"an unknown flag": append(append([]string{}, good...), "--key", "k"),
	}
	for i := 1; i < len(good); i += 2 {
		cases["without "+good[i]] = append(append([]string{}, good[:i]...), good[i+2:]...)
	}
	for name, args := range cases {
		if _, err := parse(args, get); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	env["GITHUB_TOKEN"] = ""
	if _, err := parse(good, get); err == nil {
		t.Error("no token accepted")
	}
}

// Without a pipe on standard input nothing starts, and a refused run writes no
// file and exits 1.
func TestRun(t *testing.T) {
	env := goodEnv()
	get := func(k string) string { return env[k] }
	out := filepath.Join(t.TempDir(), "batch.json")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	file, err := os.Create(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for name, c := range map[string]struct {
		args  []string
		stdin *os.File
		code  int
		says  string
	}{
		"usage":         {nil, r, 2, "usage"},
		"key in a file": {goodArgs(out), file, 2, "pipe"},
		"refused":       {goodArgs(out), r, 1, "refused: "},
	} {
		var so, se bytes.Buffer
		if code := run(c.args, get, c.stdin, &so, &se); code != c.code || !strings.Contains(se.String(), c.says) {
			t.Errorf("%s: code %d, %q", name, code, se.String())
		}
		if _, err := os.Lstat(out); !os.IsNotExist(err) {
			t.Errorf("%s: a file was written", name)
		}
	}
}
