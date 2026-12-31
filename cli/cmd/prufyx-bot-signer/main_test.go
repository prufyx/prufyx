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
		"nothing": nil, "no mode": good[1:], "admit with the flags of sign": append([]string{"admit"}, good[1:]...),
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

func goodAdmitArgs(out string) []string {
	return []string{"admit", "--batch", "ob-20261231-1", "--checkout", "co", "--objects", "ob.git", "--daily-commits", "d.json",
		"--observed-at", "2026-12-31T12:00:00Z", "--out", out}
}

func TestParseAdmit(t *testing.T) {
	env := goodEnv()
	get := func(k string) string { return env[k] }
	o, err := parse(goodAdmitArgs("o"), get)
	if err != nil {
		t.Fatal(err)
	}
	if o.mode != "admit" || o.in.Batch != "ob-20261231-1" || o.checkout != "co" || o.objects != "ob.git" || o.daily != "d.json" ||
		o.observed.UTC().Format("2006-01-02T15:04:05Z") != "2026-12-31T12:00:00Z" || o.out != "o" || o.token != "t" ||
		o.in.Paused != "true" || o.in.PausedKinds != "rule" || o.in.KeysDigest != "sha256:x" || o.in.FrameDigest != "" {
		t.Fatalf("%+v", o)
	}
}

// admit takes no key and asks nothing: it has no flag for either.
func TestParseAdmitRefuses(t *testing.T) {
	env := goodEnv()
	get := func(k string) string { return env[k] }
	good := goodAdmitArgs("o")
	with := func(more ...string) []string { return append(append([]string{}, good...), more...) }
	cases := map[string][]string{
		"a key file": with("--key", "k"), "a key on standard input": with("--key-stdin"), "a confirmation": with("--confirm", "x"),
		"a frame": with("--frame-dir", "f"), "a trailing word": with("x"),
		"a time that is none": with("--observed-at", "yesterday"),
		"a time with a zone":  with("--observed-at", "2026-12-31T12:00:00+01:00"),
	}
	for i := 1; i < len(good); i += 2 {
		cases["without "+good[i]] = append(append([]string{}, good[:i]...), good[i+2:]...)
	}
	for name, args := range cases {
		if _, err := parse(args, get); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A refused admission writes nothing and prints no digest. Standard input is
// not looked at: a file there changes nothing.
func TestRunAdmit(t *testing.T) {
	env := goodEnv()
	out := filepath.Join(t.TempDir(), "frame.json")
	file, err := os.Create(filepath.Join(t.TempDir(), "in"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var so, se bytes.Buffer
	code := run(goodAdmitArgs(out), func(k string) string { return env[k] }, file, &so, &se)
	if code != 1 || !strings.Contains(se.String(), "refused: build revision") || so.Len() != 0 {
		t.Fatalf("code %d, %q, %q", code, so.String(), se.String())
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("a frame was written")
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
