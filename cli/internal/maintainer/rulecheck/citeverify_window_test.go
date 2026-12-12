// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

const windowFile = "intro\n| widget | kubernetes |\n| 3.5 | 1.27 - 1.30 |\nwidget 3.5 does not support 1.27\n"

type windowCase struct {
	name       string
	file       string
	path       string
	owner      string
	repo       string
	quote      []string
	header     []string
	start, end int
	repos      []string
	noHeader   bool
	wantCheck  string
}

func runWindowCase(t *testing.T, c windowCase) CitationReport {
	t.Helper()
	if c.owner == "" {
		c.owner, c.repo = "acme", "widget"
	}
	if c.path == "" {
		c.path = "docs/compat.md"
	}
	if c.file == "" {
		c.file = windowFile
	}
	if c.start == 0 {
		c.start, c.end = 3, 3
	}
	if c.quote == nil {
		c.quote = []string{"| 3.5 | 1.27 - 1.30 |"}
	}
	if c.header == nil {
		c.header = []string{"| widget | kubernetes |"}
	}
	if c.repos == nil {
		c.repos = []string{"acme/widget"}
	}
	digest := digestOf([]byte(c.file))
	url := "https://github.com/" + c.owner + "/" + c.repo + "/blob/" + citeCommit + "/" + c.path
	raw := "https://raw.githubusercontent.com/" + c.owner + "/" + c.repo + "/" + citeCommit + "/" + c.path
	sources := []constraintengine.SourceEvidence{
		{ID: "src-1-header", URL: url, Revision: citeCommit, ContentDigest: digest, StartLine: 2, EndLine: 2},
		{ID: "src-2-row", URL: url, Revision: citeCommit, ContentDigest: digest, StartLine: c.start, EndLine: c.end},
	}
	quotes := []WindowQuote{{SourceID: "src-2-row", Lines: c.quote}, {SourceID: "src-1-header", Lines: c.header}}
	if c.noHeader {
		quotes = quotes[:1]
	}
	verifier := &CitationVerifier{
		Resolver: citeResolver{c.owner + "/" + c.repo + "@" + citeCommit: {Commit: true}},
		Fetcher:  citeFetcher{raw: []byte(c.file)},
	}
	report, err := verifier.VerifyItems(context.Background(), []CitationItem{{ID: "widget-3-5", Sources: sources, Window: &WindowCitation{Quotes: quotes, Repositories: c.repos}}})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func hasCheck(report CitationReport, check string) bool {
	for _, f := range report.Findings {
		if f.Check == check {
			return true
		}
	}
	return false
}

// The positive control: the row, its header, the canonical repository and a
// plain path pass; every adversarial case below differs from it in one thing.
func TestWindowCitationPositiveControl(t *testing.T) {
	report := runWindowCase(t, windowCase{})
	if !report.Pass || len(report.Findings) != 0 {
		t.Fatalf("the plain row must pass: %+v", report.Findings)
	}
}

func TestWindowCitationAdversarialSet(t *testing.T) {
	crlf := strings.ReplaceAll(windowFile, "\n", "\r\n")
	cases := []windowCase{
		// A substring of the line is not the line.
		{name: "substring of a longer line", start: 4, end: 4, quote: []string{"does not support 1.27"}, wantCheck: CheckWindowQuote},
		{name: "quote of another line", start: 4, end: 4, wantCheck: CheckWindowQuote},
		{name: "quote has more lines than the span", quote: []string{"| 3.5 | 1.27 - 1.30 |", "x"}, wantCheck: CheckWindowQuote},
		{name: "wrong header", header: []string{"| widget | something else |"}, wantCheck: CheckWindowQuote},
		{name: "CRLF file: the quote cannot hold the CR", file: crlf, wantCheck: CheckWindowQuote},
		{name: "look-alike character in the quote", quote: []string{"| 3.5 | 1.27 – 1.30 |"}, wantCheck: CheckWindowQuote},
		{name: "look-alike letter in the quote", quote: []string{"| 3.5 | 1.27 - 1.30 |​"}, wantCheck: CheckWindowQuote},
		{name: "span past the end of the file", start: 9, end: 9, wantCheck: CheckWindowQuote},
		{name: "fork repository", owner: "mallory", repo: "widget", wantCheck: CheckWindowRepository},
		{name: "no repository admitted", repos: []string{}, wantCheck: CheckWindowRepository},
		{name: "vendored path", path: "vendor/github.com/acme/widget/compat.md", wantCheck: CheckWindowPath},
		{name: "third_party path", path: "third_party/compat.md", wantCheck: CheckWindowPath},
		{name: "testdata path", path: "pkg/testdata/compat.md", wantCheck: CheckWindowPath},
		{name: "fixtures path", path: "e2e/fixtures/compat.md", wantCheck: CheckWindowPath},
		{name: "header source without a quote", noHeader: true, wantCheck: CheckWindowQuoteMissing},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			report := runWindowCase(t, c)
			if report.Pass || !hasCheck(report, c.wantCheck) {
				t.Fatalf("want a %s finding, got pass=%v %+v", c.wantCheck, report.Pass, report.Findings)
			}
		})
	}
}

func TestWindowCitationQuoteNamesAnUncitedSource(t *testing.T) {
	digest := digestOf([]byte(windowFile))
	url := "https://github.com/acme/widget/blob/" + citeCommit + "/docs/compat.md"
	raw := "https://raw.githubusercontent.com/acme/widget/" + citeCommit + "/docs/compat.md"
	verifier := &CitationVerifier{Resolver: citeResolver{"acme/widget@" + citeCommit: {Commit: true}}, Fetcher: citeFetcher{raw: []byte(windowFile)}}
	item := CitationItem{ID: "widget-3-5", Sources: []constraintengine.SourceEvidence{{ID: "src-1", URL: url, Revision: citeCommit, ContentDigest: digest, StartLine: 3, EndLine: 3}},
		Window: &WindowCitation{Repositories: []string{"acme/widget"}, Quotes: []WindowQuote{{SourceID: "src-1", Lines: []string{"| 3.5 | 1.27 - 1.30 |"}}, {SourceID: "src-ghost", Lines: []string{"x"}}}}}
	report, err := verifier.VerifyItems(context.Background(), []CitationItem{item})
	if err != nil || report.Pass || !hasCheck(report, CheckWindowQuoteMissing) {
		t.Fatalf("a quote of an uncited source must fail: %v %+v", err, report)
	}
}

// A docs repository of the component passes only when the reviewed mapping
// lists it (the gate hands the verifier the allowed repositories).
func TestWindowCitationDocsRepositoryNeedsTheMapping(t *testing.T) {
	c := windowCase{owner: "acme", repo: "widget-docs"}
	c.repos = []string{"acme/widget"}
	if report := runWindowCase(t, c); report.Pass || !hasCheck(report, CheckWindowRepository) {
		t.Fatalf("a docs repository without a mapping entry must fail: %+v", report.Findings)
	}
	c.repos = []string{"acme/widget", "acme/widget-docs"}
	if report := runWindowCase(t, c); !report.Pass {
		t.Fatalf("a mapped docs repository must pass: %+v", report.Findings)
	}
}

// An item without a Window is checked as before: nothing changes for a rule
// that is not a window row.
func TestNonWindowItemIsUnchanged(t *testing.T) {
	good := digestOf(citeFileBytes)
	verifier := &CitationVerifier{Resolver: citeResolver{"acme/widget@" + citeCommit: {Commit: true}}, Fetcher: citeFetcher{citeRaw(citeCommit): citeFileBytes}}
	items, err := RuleCitationItems([]json.RawMessage{citeRule("r.ok", citeCommit, good)})
	if err != nil {
		t.Fatal(err)
	}
	report, err := verifier.VerifyItems(context.Background(), items)
	if err != nil || !report.Pass {
		t.Fatalf("a plain rule must pass as before: %v %+v", err, report)
	}
}
