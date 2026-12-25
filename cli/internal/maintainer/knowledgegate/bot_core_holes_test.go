// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each run below is a bot approval, complete in every other control, that must
// not be admitted.

// Nothing but the run's own switch may open the bot path to core files.
func TestBotCoreIsClosedWithoutItsOwnSwitch(t *testing.T) {
	t.Parallel()
	newCoreRun(t).refused(t, "KNOWLEDGE_BOT_CORE", func(o *Options) { o.BotCore = false })
}

func TestBotCoreSwitchValue(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{"on": true, "": false, "ON": false, "On": false, "true": false, "1": false, " on": false, "on ": false, "off": false} {
		if got := botCoreOn(value); got != want {
			t.Errorf("botCoreOn(%q) = %v", value, got)
		}
	}
}

// One account writes both readings and makes up the two reader names.
func TestBotCoreReadingsOfTheOwnerLoginDoNotCount(t *testing.T) {
	t.Parallel()
	c := newCoreRun(t)
	c.evidence.Comments[1].Login, c.evidence.Comments[2].Login = obOwner, obOwner
	c.refused(t, "KNOWLEDGE_BOT_READER_LOGIN", nil)
}

// The configured reader must be an account of its own, even when it wrote both
// readings.
func TestBotCoreReaderLoginControl(t *testing.T) {
	t.Parallel()
	for name, login := range map[string]string{
		"unset":                     "",
		"the owner":                 obOwner,
		"the owner in another case": strings.ToUpper(obOwner),
		"the default owner":         DefaultOwnerLogin,
		"the bot login":             DefaultBotLogin,
		"the bot login, other case": strings.ToUpper(DefaultBotLogin),
		"a bot of the key file":     botA,
		"the Actions app":           announcerLogin,
		"padded":                    " " + testReader,
		"two logins":                testReader + "," + obOwner,
		"not a login":               "a b",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCoreRun(t)
			c.evidence.Comments[1].Login, c.evidence.Comments[2].Login = login, login
			c.refused(t, "KNOWLEDGE_BOT_READER_LOGIN", func(o *Options) { o.BotReaderLogin = login })
		})
	}
	t.Run("the run's own owner and bot logins", func(t *testing.T) {
		t.Parallel()
		newCoreRun(t).refused(t, "KNOWLEDGE_BOT_READER_LOGIN", func(o *Options) { o.Owner = testReader })
		newCoreRun(t).refused(t, "KNOWLEDGE_BOT_READER_LOGIN", func(o *Options) { o.BotLogin = testReader })
	})
}

// The change rewrites the workflow that reports its required checks, or
// anything else under .github/.
func TestBotCoreRefusesAChangeOfItsOwnChecks(t *testing.T) {
	t.Parallel()
	for _, p := range []string{".github/workflows/ci.yml", ".github/workflows/merge-policy.yml", ".github/CODEOWNERS", ".github/dependabot.yml", ".GitHub/workflows/x.yml"} {
		t.Run(p, func(t *testing.T) {
			t.Parallel()
			c := newCoreRun(t, func(_, head Tree) {
				writeFile(t, filepath.Join(head.Root, filepath.FromSlash(p)), []byte("name: rewritten\n"))
			})
			c.refused(t, "touches .github/", nil)
		})
	}
	t.Run("a removed workflow", func(t *testing.T) {
		t.Parallel()
		c := newCoreRun(t, func(base, _ Tree) {
			writeFile(t, filepath.Join(base.Root, ".github", "workflows", "old.yml"), []byte("name: old\n"))
		})
		c.refused(t, "touches .github/", nil)
	})
	t.Run("a change of mode only", func(t *testing.T) {
		t.Parallel()
		c := newCoreRun(t, func(base, head Tree) {
			for _, tr := range []Tree{base, head} {
				writeFile(t, filepath.Join(tr.Root, ".github", "workflows", "same.yml"), []byte("name: same\n"))
			}
			if err := os.Chmod(filepath.Join(head.Root, ".github", "workflows", "same.yml"), 0o755); err != nil {
				t.Fatal(err)
			}
		})
		if err := botCoreOwnChecksControl(nil, []TreeChange{{Path: ".github/workflows/same.yml"}}); err == nil {
			t.Fatal("a change only git lists was not refused")
		}
		c.refused(t, "touches .github/", func(o *Options) {
			o.TreeChanges = append(o.TreeChanges, TreeChange{Path: ".github/workflows/same.yml", BaseMode: "100644", HeadMode: "100755"})
		})
	})
}

// The change rewrites a script its required checks run, or anything else under
// scripts/: by either file list, whatever the entry is.
func TestBotCoreRefusesAChangeOfItsOwnScripts(t *testing.T) {
	t.Parallel()
	write := func(tr Tree, p string) {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(p)), []byte("#!/bin/sh\nexit 0\n"))
	}
	for _, p := range []string{"scripts/merge-policy-pr.sh", "scripts/ci-test-shard.sh", "scripts/action/run.sh", "Scripts/x.sh", "SCRIPTS/x.sh"} {
		t.Run(p, func(t *testing.T) {
			t.Parallel()
			newCoreRun(t, func(_, head Tree) { write(head, p) }).refused(t, "touches scripts/", nil)
		})
	}
	t.Run("a removed script", func(t *testing.T) {
		t.Parallel()
		newCoreRun(t, func(base, _ Tree) { write(base, "scripts/old.sh") }).refused(t, "touches scripts/", nil)
	})
	for name, move := range map[string][2]string{
		"a script renamed away": {"scripts/old.sh", "tools/bot-signer/old.sh"},
		"a script renamed in":   {"tools/bot-signer/old.sh", "scripts/old.sh"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			newCoreRun(t, func(base, head Tree) {
				write(base, move[0])
				write(head, move[1])
			}).refused(t, "touches scripts/", nil)
		})
	}
	// Entries the exported trees do not show: git's list alone names them.
	for name, c := range map[string]TreeChange{
		"a change of mode only":   {Path: "scripts/same.sh", BaseMode: "100644", HeadMode: "100755"},
		"a symbolic link":         {Path: "scripts/link.sh", BaseMode: "000000", HeadMode: "120000"},
		"scripts as a link":       {Path: "scripts", BaseMode: "000000", HeadMode: "120000"},
		"scripts as a submodule":  {Path: "scripts", BaseMode: "000000", HeadMode: "160000"},
		"a submodule in scripts/": {Path: "scripts/action", BaseMode: "000000", HeadMode: "160000"},
		"a link in another case":  {Path: "Scripts", BaseMode: "000000", HeadMode: "120000"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			newCoreRun(t).refused(t, "touches scripts/", func(o *Options) { o.TreeChanges = append(o.TreeChanges, c) })
		})
	}
	// Only the top directory of that name is meant.
	for _, p := range []string{"scriptsx/a.sh", "docs/scripts/a.sh", "scripts.md"} {
		if err := botCoreOwnChecksControl([]string{p}, []TreeChange{{Path: p}}); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// The two repository variables reach the gate: the workflow hands them over, the
// switch only as the word "on".
func TestBotCoreVariablesReachTheGate(t *testing.T) {
	t.Parallel()
	env := gateWorkflow(t).Jobs["gate"].Env
	if env["BOT_CORE"] != "${{ vars.KNOWLEDGE_BOT_CORE }}" || env["BOT_READER_LOGIN"] != "${{ vars.KNOWLEDGE_BOT_READER_LOGIN }}" {
		t.Fatalf("env %q %q", env["BOT_CORE"], env["BOT_READER_LOGIN"])
	}
	script := "args=()\n" + markedScript(t, "bot-core") + `printf '[%s]' "${args[@]}"` + "\n"
	for _, tc := range []struct{ core, reader, want string }{
		{"", "", "[]"},
		{"ON", "", "[]"},
		{"true", "", "[]"},
		{"on ", "", "[]"},
		{"on", "", "[--bot-core][on]"},
		{"", "a-reader", "[--bot-reader-login][a-reader]"},
		{"on", "a b", "[--bot-core][on][--bot-reader-login][a b]"},
	} {
		if got := runScript(t, script, t.TempDir(), "BOT_CORE="+tc.core, "BOT_READER_LOGIN="+tc.reader); got != tc.want {
			t.Errorf("%q %q: %s, want %s", tc.core, tc.reader, got, tc.want)
		}
	}
	var out strings.Builder
	f := flag.NewFlagSet("t", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	// The command knows both flags: it gets as far as the missing trees.
	if _, err := cmdVerify([]string{"--bot-core", "on", "--bot-reader-login", "a-reader"}, DefaultLayout(), os.Getenv, &out); err == nil || strings.Contains(err.Error(), "not defined") {
		t.Fatalf("flags: %v", err)
	}
}
