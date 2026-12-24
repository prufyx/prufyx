// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// pageFences are the blocks of one language of a "how do I put it into my
// repository" page.
func pageFences(t *testing.T, page, language string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", page))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, found := range regexp.MustCompile("(?s)\n```"+language+"\n(.*?)\n```\n").FindAllStringSubmatch(string(raw), -1) {
		out = append(out, found[1])
	}
	return out
}

var localPages = []struct{ page, placeholder string }{
	{"put-in-your-repository-github.md", "https://github.com/OWNER/REPO"},
	{"put-in-your-repository-gitlab.md", "https://gitlab.example.com/GROUP/PROJECT"},
}

// localCommand runs the commands of a page for one's own machine over a made-up
// repository, and gives what they print and what the CI step of the page reports
// for the same two commits.
func localCommand(t *testing.T, c change, page, placeholder string) (string, string) {
	t.Helper()
	var commands string
	for _, block := range pageFences(t, page, "sh") {
		if strings.Contains(block, "prufyx compare --before") {
			commands = block
		}
	}
	if !strings.Contains(commands, placeholder) {
		t.Fatalf("%s holds no local command with %s:\n%s", page, placeholder, commands)
	}
	repo, base, head := c.commitFolders(t)
	asCheckedOut(t, repo)
	var ci skinRun
	if strings.Contains(page, "github") {
		ci = c.github(t, repo, base, head)
	} else {
		ci = c.gitlab(t, repo, base, head, nil)
	}
	if ci.code != 0 || ci.report == "" {
		t.Fatalf("CI step: exit %d\n%s", ci.code, ci.log)
	}
	for _, args := range [][]string{{"checkout", "-q", "--detach", head}, {"branch", "-q", "-f", "main", base}, {"remote", "add", "origin", "."}} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	writeFile(t, filepath.Join(c.dir, "path", "prufyx"), wrapperPrufyx, 0o700)
	script := filepath.Join(c.dir, "local.sh")
	writeFile(t, script, strings.Replace(commands, placeholder, projectURL, 1)+"\n", 0o600)
	log, code := c.skin(t, script, repo, nil)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, log)
	}
	for _, left := range []string{"prufyx-before", "prufyx-after"} {
		if _, err := os.Stat(filepath.Join(c.dir, left)); !os.IsNotExist(err) {
			t.Errorf("%s is left behind: %v\n%s", left, err, log)
		}
	}
	return log, ci.report
}

// The local command of each page gives the report of its CI step for the same two
// commits.
func TestPagesLocalCommandGivesTheReportOfTheStep(t *testing.T) {
	for _, one := range localPages {
		t.Run(one.page, func(t *testing.T) {
			log, report := localCommand(t, twoFolders(t, "flux", fluxEdit), one.page, one.placeholder)
			if !strings.Contains(log, report) || !strings.Contains(report, "6.5.0 -> 6.6.0") || !strings.Contains(report, "Checks done:") {
				t.Errorf("the local report differs:\n%s\nthe step:\n%s", log, report)
			}
			t.Run("with helm", func(t *testing.T) {
				log, report := localCommand(t, pageExample(t), one.page, one.placeholder)
				if !strings.Contains(log, report) || !strings.Contains(report, "2.2.0") {
					t.Errorf("the local report differs:\n%s\nthe step:\n%s", log, report)
				}
				t.Log(log)
			})
		})
	}
}

// The words the pages quote for a change with no chart to read are the words of
// the report.
func TestPagesQuoteTheAnswerWithoutAChart(t *testing.T) {
	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: settings}\ndata:\n  version: 1.0.0\n"
	var reports []string
	for _, one := range []struct{ file, text, old, new string }{
		{"web.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec:\n  replicas: 1\n", "replicas: 1", "replicas: 2"},
		{"settings.yaml", configMap, "1.0.0", "1.1.0"},
	} {
		dir := t.TempDir()
		c := change{dir: dir, before: filepath.Join(dir, "before"), after: filepath.Join(dir, "after")}
		writeFile(t, filepath.Join(c.before, one.file), one.text, 0o600)
		writeFile(t, filepath.Join(c.after, one.file), strings.Replace(one.text, one.old, one.new, 1), 0o600)
		report, note, code := c.check(t, declared()...)
		// Only a change with no upgrade step ends with 0.
		if wantStep := one.file == "web.yaml"; report == "" || (code == 0) != wantStep {
			t.Fatalf("%s: %d\n%s\n%s", one.file, code, report, note)
		}
		reports = append(reports, strings.TrimRight(report, "\n"))
	}
	for _, one := range localPages {
		quoted := pageFences(t, one.page, "text")
		if len(quoted) != len(reports) {
			t.Fatalf("%s quotes %d reports", one.page, len(quoted))
		}
		for i := range quoted {
			if quoted[i] != reports[i] {
				t.Errorf("%s quotes\n%s\nthe report is\n%s", one.page, quoted[i], reports[i])
			}
		}
	}
}
