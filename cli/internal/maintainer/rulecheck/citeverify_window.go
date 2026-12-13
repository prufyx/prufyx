// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// Citation finding checks of a Kubernetes window item. Every one fails closed.
const (
	// CheckWindowQuote: the quote is not the whole bytes of the cited lines.
	CheckWindowQuote = "window-quote-not-the-cited-lines"
	// CheckWindowQuoteMissing: a cited source has no quote, or a quote names
	// no cited source.
	CheckWindowQuoteMissing = "window-quote-missing"
	// CheckWindowRepository: the file is not in the component's own
	// repository or in a repository of its reviewed component-sources entry.
	CheckWindowRepository = "window-source-repository"
	// CheckWindowPath: the file is vendored, third party or test data.
	CheckWindowPath = "window-source-path"
)

// windowForbiddenPathParts are directories whose content is not an upstream
// statement about its own support (kept equal to the engine's list).
var windowForbiddenPathParts = map[string]struct{}{"vendor": {}, "third_party": {}, "testdata": {}, "fixtures": {}, "fixture": {}}

// WindowQuote is the whole of the cited lines of one source, one element per
// line, no line terminator inside an element.
type WindowQuote struct {
	SourceID string
	Lines    []string
}

// WindowCitation is what the verifier checks of a window item beyond the
// common source checks: the quotes are byte-equal to the cited lines of the
// file at the pinned revision, and the file is in an admissible repository
// and path.
type WindowCitation struct {
	// Quotes are the quote and, for a table row, the header quote.
	Quotes []WindowQuote
	// Repositories are the "owner/repo" values a source may be in: the
	// component's own repository and the repositories its reviewed
	// component-sources entry lists. An empty list admits nothing.
	Repositories []string
}

// itemFindings are the findings that do not depend on the fetched file.
func (w *WindowCitation) itemFindings(id string, sources []constraintengine.SourceEvidence) []CitationFinding {
	var out []CitationFinding
	fail := func(source, format string, args ...any) {
		out = append(out, CitationFinding{RuleID: id, SourceID: source, Check: CheckWindowQuoteMissing, Message: fmt.Sprintf(format, args...)})
	}
	known := map[string]int{}
	for _, source := range sources {
		known[source.ID] = 0
	}
	for _, quote := range w.Quotes {
		if _, ok := known[quote.SourceID]; !ok {
			fail(quote.SourceID, "a quote names source %q, which the item does not cite", quote.SourceID)
			continue
		}
		known[quote.SourceID]++
	}
	for _, source := range sources {
		if known[source.ID] != 1 {
			fail(source.ID, "source %s carries %d quotes; every cited source carries exactly one", source.ID, known[source.ID])
		}
	}
	return out
}

// sourceFindings compare the quotes of one source with the fetched file.
func (w *WindowCitation) sourceFindings(id string, source constraintengine.SourceEvidence, rawURL string, body []byte) []CitationFinding {
	var out []CitationFinding
	add := func(check, format string, args ...any) {
		out = append(out, CitationFinding{RuleID: id, SourceID: source.ID, Check: check, Message: fmt.Sprintf(format, args...)})
	}
	owner, repo, path, ok := windowBlobParts(source.URL)
	switch {
	case !ok:
		add(CheckWindowRepository, "source url %q is not a pinned github blob URL", source.URL)
	case !w.repositoryAllowed(owner + "/" + repo):
		add(CheckWindowRepository, "%s/%s is neither the component's repository nor a repository of its reviewed component-sources entry", owner, repo)
	}
	if ok {
		for _, part := range strings.Split(strings.ToLower(path), "/") {
			if _, forbidden := windowForbiddenPathParts[part]; forbidden {
				add(CheckWindowPath, "the file %s is under a vendored, third party, test data or fixtures directory", path)
				break
			}
		}
	}
	// Lines are separated by LF alone: a CR at the end of a line of the file
	// is a byte the quote cannot hold, so the quote then differs.
	lines := strings.Split(string(body), "\n")
	for _, quote := range w.Quotes {
		if quote.SourceID != source.ID {
			continue
		}
		if source.StartLine < 1 || source.EndLine < source.StartLine || source.EndLine > len(lines) || len(quote.Lines) != source.EndLine-source.StartLine+1 {
			add(CheckWindowQuote, "the quote has %d lines but the cited lines %d-%d do not match it in the file", len(quote.Lines), source.StartLine, source.EndLine)
			continue
		}
		for index, line := range quote.Lines {
			if lines[source.StartLine-1+index] != line {
				add(CheckWindowQuote, "line %d of the quote is not the bytes of line %d of %s", index+1, source.StartLine+index, rawURL)
				break
			}
		}
	}
	return out
}

func (w *WindowCitation) repositoryAllowed(repository string) bool {
	for _, allowed := range w.Repositories {
		if allowed == repository {
			return true
		}
	}
	return false
}

// windowBlobParts returns the owner, repository and file path of a pinned
// github blob URL (or its raw form).
func windowBlobParts(value string) (owner, repo, path string, ok bool) {
	if _, _, _, valid := githubBlobURL(value); !valid {
		return "", "", "", false
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "", "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/")
	if parsed.Host == "github.com" {
		if len(parts) < 5 {
			return "", "", "", false
		}
		return parts[0], parts[1], strings.Join(parts[4:], "/"), true
	}
	if len(parts) < 4 {
		return "", "", "", false
	}
	return parts[0], parts[1], strings.Join(parts[3:], "/"), true
}
