// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"reflect"
	"testing"
)

// The image and the subcommand are read, and a value from a variable makes the
// line unreadable.
func TestContainerProgramReadsImageAndSubcommand(t *testing.T) {
	t.Parallel()
	digest := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	program := readProgram(map[string]any{
		"image":   "quay.io/thanos/thanos:v0.42.4@" + digest,
		"command": []any{"/bin/thanos", "tools"},
		"args": []any{"bucket", "--log.level=info", "-empty=", "--wait", "--data-dir", "/var/thanos",
			"--objstore.config=$(OBJSTORE)", "--region=$(REGION)"},
		"env": []any{map[string]any{"name": "OBJSTORE", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "s", "key": "k"}}}},
	})
	if program.Tag != "v0.42.4" || program.Digest != digest || program.Image != "quay.io/thanos/thanos:v0.42.4@"+digest {
		t.Fatalf("image %+v", program)
	}
	if !reflect.DeepEqual(program.Subcommand, []string{"tools", "bucket"}) {
		t.Fatalf("subcommand %q", program.Subcommand)
	}
	if program.Unreadable == "" {
		t.Fatal("a line with a positional word and variables is marked readable")
	}
}

func TestContainerProgramUnreadableLines(t *testing.T) {
	t.Parallel()
	shell := readProgram(map[string]any{"image": "x/cortex:v1", "command": []any{"/bin/sh", "-c"}, "args": []any{"cortex -a=b"}})
	if shell.Unreadable != argsShell || len(shell.Subcommand) != 0 {
		t.Fatalf("shell %+v", shell)
	}
	for why, args := range map[string]any{
		argsFile:     []any{"@flags.txt"},
		argsNotWords: []any{1},
		argsPosition: []any{"-a=b", "word"},
	} {
		if got := readProgram(map[string]any{"args": args}).Unreadable; got != why {
			t.Fatalf("args %v: %q, want %q", args, got, why)
		}
	}
	plain := readProgram(map[string]any{"image": "x/cortex", "args": []any{"-target=all"}})
	if plain.Unreadable != "" || plain.Tag != "" || plain.Digest != "" || len(plain.Subcommand) != 0 {
		t.Fatalf("plain %+v", plain)
	}
}
