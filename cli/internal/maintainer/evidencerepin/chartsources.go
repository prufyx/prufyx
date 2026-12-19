// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecapture"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
)

const (
	// ChartSourceLeaseDuration is the review lease granted when a chart-source
	// row is renewed (90 days, matching the table's existing lease window).
	ChartSourceLeaseDuration = 90 * 24 * time.Hour

	chartSourceTimeLayout = "2006-01-02T15:04:05Z"
	pinNoReleases         = "NO_RELEASES"

	ChartReasonWithdrawn             = "RECORD_WITHDRAWN"
	ChartReasonNoPinnedLines         = "NO_PINNED_RELEASE_LINES"
	ChartReasonLatestBaseline        = "LATEST_BASELINE_NOT_RENEWABLE"
	ChartReasonNoNewerCommit         = "NO_NEWER_COMMIT_ON_LINE"
	ChartReasonReleaseLineUnresolved = "RELEASE_LINE_UNRESOLVED"
	ChartReasonNoReleases            = "NO_RELEASES"
	ChartReasonPending               = "CITATION_PENDING"
	ChartReasonSpanChanged           = "SPAN_CHANGED"
	ChartReasonSpanOutOfBounds       = "SPAN_OUT_OF_BOUNDS"
	ChartReasonNotLaterThanCurrent   = "NOT_LATER_THAN_CURRENT"
	ChartReasonCorpusDigestMismatch  = "CORPUS_DIGEST_MISMATCH_IN_REPOSITORY"
	ChartReasonSourceNotRenewable    = "SOURCE_NOT_RENEWABLE"
)

// PinnedLines holds, per catalog project slug, the release lines ("1.19") a
// chart-source row of that project may be renewed on. The caller parses the
// pinned release-lines snapshot with its own strict parser and passes the
// result: this package deliberately does not read that file format, whose
// owner imports this package through the extractors.
type PinnedLines map[string][]string

// ChartSourceWorklist records the renewal evaluation of a chart-source table
// (cli/internal/chartidentity/data/chart-sources.json).
type ChartSourceWorklist struct {
	TablePath      string              `json:"tablePath,omitempty"`
	TotalRows      int                 `json:"totalRows"`
	RenewedRows    int                 `json:"renewedRows"`
	NotRenewedRows int                 `json:"notRenewedRows"`
	Rows           []ChartSourceResult `json:"rows"`
}

// ChartSourceResult is the renewal outcome of one chart-source table row.
type ChartSourceResult struct {
	RepoURL       string                    `json:"repoURL"`
	Chart         string                    `json:"chart"`
	Component     string                    `json:"component"`
	Project       string                    `json:"project"`
	State         string                    `json:"state"`
	Renewed       bool                      `json:"renewed"`
	Reason        string                    `json:"reason,omitempty"`
	Detail        string                    `json:"detail,omitempty"`
	OldReviewedAt string                    `json:"oldReviewedAt"`
	NewReviewedAt string                    `json:"newReviewedAt,omitempty"`
	OldValidUntil string                    `json:"oldValidUntil"`
	NewValidUntil string                    `json:"newValidUntil,omitempty"`
	Sources       []ChartSourceCitationInfo `json:"sources"`
}

// ChartSourceCitationInfo is one cited source's comparison outcome inside a
// chart-source row.
type ChartSourceCitationInfo struct {
	SourceID     string `json:"sourceId"`
	Owner        string `json:"owner"`
	Repo         string `json:"repo"`
	Path         string `json:"path"`
	OldCommit    string `json:"oldCommit"`
	NewCommit    string `json:"newCommit,omitempty"`
	OldDigest    string `json:"oldDigest"`
	NewDigest    string `json:"newDigest,omitempty"`
	StartLine    int    `json:"startLine"`
	EndLine      int    `json:"endLine"`
	BaselineLine string `json:"baselineLine,omitempty"`
	PinnedTag    string `json:"pinnedTag,omitempty"`
	BaselineTag  string `json:"baselineTag,omitempty"`
	Class        string `json:"class"`
	Reason       string `json:"reason,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// RenewChartSources evaluates every row of tableRaw against upstream releases
// bounded by pinnedLines, renews eligible rows, and returns the canonical
// next table bytes (equal to tableRaw when no row is renewed) together with
// the worklist report.
//
// A row is renewed only when:
//   - baselineMode is BaselineModeReleaseLine;
//   - its evidence state is active (withdrawn rows are never renewed);
//   - its project has at least one line in pinnedLines;
//   - every cited source's pinned commit resolves unambiguously to a published
//     non-draft, non-pre-release strict GitHub Release tag on one of that
//     project's pinned release lines, that line resolves unambiguously to a
//     strictly newer patch release (higher patch and different commit), and
//     the cited line span is byte-identical at the newer commit
//     (FILE_IDENTICAL or SPAN_IDENTICAL, with the old file digest verified and
//     the span in bounds);
//   - no source in the table for the same repository or project has
//     CORPUS_DIGEST_MISMATCH (a span that is out of bounds is a defect of its
//     own row only, reported as SPAN_OUT_OF_BOUNDS, and taints nothing else);
//   - the new validUntil (now + 90 days) is strictly later than the row's
//     current validUntil, and new reviewedAt is not before the row's current
//     reviewedAt.
//
// No row is added, removed or reordered, and no cited line span changes.
func RenewChartSources(
	ctx context.Context,
	tablePath string,
	tableRaw []byte,
	pinnedLines PinnedLines,
	apiFetcher APIFetcher,
	blobFetcher sourcecapture.Fetcher,
	now func() time.Time,
	maxAge time.Duration,
	baselineMode string,
) ([]byte, *ChartSourceWorklist, error) {
	return renewChartSourcesWithFreshness(ctx, tablePath, tableRaw, pinnedLines, apiFetcher, blobFetcher, now, maxAge, baselineMode, nil)
}

type chartSourceEval struct {
	info      ChartSourceCitationInfo
	renewable bool
	newCommit string
	newDigest string
	tainted   bool
}

type strictReleaseTag struct {
	tag string
	ver tagVersion
}

func renewChartSourcesWithFreshness(
	ctx context.Context,
	tablePath string,
	tableRaw []byte,
	pinnedLines PinnedLines,
	apiFetcher APIFetcher,
	blobFetcher sourcecapture.Fetcher,
	now func() time.Time,
	maxAge time.Duration,
	baselineMode string,
	repoFresh func(owner, repo string) (bool, string),
) ([]byte, *ChartSourceWorklist, error) {
	if baselineMode != BaselineModeLatest && baselineMode != BaselineModeReleaseLine {
		return nil, nil, fmt.Errorf("%w: unknown baseline mode", errRejected)
	}
	if now == nil {
		return nil, nil, fmt.Errorf("%w: clock is required", errRejected)
	}
	if pinnedLines == nil {
		return nil, nil, fmt.Errorf("%w: pinned release lines are required", errRejected)
	}
	table, err := chartidentity.ParseSources(tableRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: chart-source table: %v", errRejected, err)
	}

	nowTime := now().UTC().Truncate(time.Second)
	newReviewedAt := nowTime.Format(chartSourceTimeLayout)
	newValidUntilTime := nowTime.Add(ChartSourceLeaseDuration)
	newValidUntil := newValidUntilTime.Format(chartSourceTimeLayout)

	cachedBlobs := newCachingFetcher(blobFetcher)
	rateLimited := false
	resolver := newLineResolver(ctx, apiFetcher, newState(), now, maxAge, &rateLimited)

	taintedRepos := map[string]bool{}
	taintedProjects := map[string]bool{}

	rowEvals := make([][]chartSourceEval, len(table.Records))
	rowSkipReason := make([]string, len(table.Records))
	rowSkipDetail := make([]string, len(table.Records))

	// Pass 1: evaluate every row and collect any corpus-digest integrity findings.
	for i, record := range table.Records {
		evals := make([]chartSourceEval, 0, len(record.Evidence.Sources))
		switch {
		case record.Evidence.State != chartidentity.StateActive:
			rowSkipReason[i] = ChartReasonWithdrawn
			rowSkipDetail[i] = "withdrawn chart-source records are never renewed"
			for _, src := range record.Evidence.Sources {
				evals = append(evals, skippedChartSource(src, ChartReasonWithdrawn, rowSkipDetail[i]))
			}
		case baselineMode != BaselineModeReleaseLine:
			rowSkipReason[i] = ChartReasonLatestBaseline
			rowSkipDetail[i] = "chart-source rows renew only under --baseline release-line"
			for _, src := range record.Evidence.Sources {
				evals = append(evals, skippedChartSource(src, ChartReasonLatestBaseline, rowSkipDetail[i]))
			}
		default:
			lines, ok := pinnedLines[record.Project]
			if !ok || len(lines) == 0 {
				rowSkipReason[i] = ChartReasonNoPinnedLines
				rowSkipDetail[i] = "no pinned release lines recorded for project " + record.Project
				for _, src := range record.Evidence.Sources {
					evals = append(evals, skippedChartSource(src, ChartReasonNoPinnedLines, rowSkipDetail[i]))
				}
			} else {
				pinnedSet := make(map[string]bool, len(lines))
				for _, line := range lines {
					pinnedSet[line] = true
				}
				recordKey := record.RepoURL + " " + record.Chart
				for _, src := range record.Evidence.Sources {
					ev := evaluateChartSource(ctx, tablePath, recordKey, record.Project, src, pinnedSet, resolver, cachedBlobs, repoFresh)
					if ev.tainted {
						taintedProjects[record.Project] = true
						if ev.info.Owner != "" && ev.info.Repo != "" {
							taintedRepos[ev.info.Owner+"/"+ev.info.Repo] = true
						}
					}
					evals = append(evals, ev)
				}
			}
		}
		rowEvals[i] = evals
	}

	// Pass 2: commit only rows whose every source is cleanly renewable and untainted.
	wl := &ChartSourceWorklist{
		TablePath: tablePath,
		TotalRows: len(table.Records),
		Rows:      make([]ChartSourceResult, 0, len(table.Records)),
	}
	renewedRows := 0
	for i := range table.Records {
		record := &table.Records[i]
		evals := rowEvals[i]
		res := ChartSourceResult{
			RepoURL:       record.RepoURL,
			Chart:         record.Chart,
			Component:     record.Component,
			Project:       record.Project,
			State:         record.Evidence.State,
			OldReviewedAt: record.Evidence.ReviewedAt,
			OldValidUntil: record.Evidence.ValidUntil,
			Sources:       make([]ChartSourceCitationInfo, 0, len(evals)),
		}
		repoTainted := taintedProjects[record.Project]
		allRenewable := rowSkipReason[i] == "" && len(evals) > 0
		firstFailReason := rowSkipReason[i]
		firstFailDetail := rowSkipDetail[i]
		for _, ev := range evals {
			res.Sources = append(res.Sources, ev.info)
			if ev.info.Owner != "" && ev.info.Repo != "" && taintedRepos[ev.info.Owner+"/"+ev.info.Repo] {
				repoTainted = true
			}
			if !ev.renewable {
				allRenewable = false
				if firstFailReason == "" {
					firstFailReason = ev.info.Reason
					firstFailDetail = ev.info.Detail
				}
			}
		}

		if rowSkipReason[i] != "" {
			res.Reason = rowSkipReason[i]
			res.Detail = rowSkipDetail[i]
			wl.Rows = append(wl.Rows, res)
			continue
		}
		if repoTainted {
			res.Reason = ChartReasonCorpusDigestMismatch
			res.Detail = "corpus digest mismatch in project or cited repository"
			wl.Rows = append(wl.Rows, res)
			continue
		}
		if !allRenewable {
			if firstFailReason == "" {
				firstFailReason = ChartReasonSourceNotRenewable
			}
			res.Reason = firstFailReason
			res.Detail = firstFailDetail
			wl.Rows = append(wl.Rows, res)
			continue
		}

		oldReviewed, err1 := time.Parse(chartSourceTimeLayout, record.Evidence.ReviewedAt)
		oldUntil, err2 := time.Parse(chartSourceTimeLayout, record.Evidence.ValidUntil)
		if err1 != nil || err2 != nil || !newValidUntilTime.After(oldUntil) || nowTime.Before(oldReviewed) {
			res.Reason = ChartReasonNotLaterThanCurrent
			res.Detail = "renewal window does not advance validUntil beyond current expiry"
			wl.Rows = append(wl.Rows, res)
			continue
		}

		nextSources := make([]chartidentity.Source, len(record.Evidence.Sources))
		urlOK := true
		for j, src := range record.Evidence.Sources {
			ev := evals[j]
			nextURL, ok := rewriteCitationURL(src.URL, ev.info.Owner, ev.info.Repo, ev.newCommit, ev.info.Path)
			if !ok {
				urlOK = false
				break
			}
			src.URL = nextURL
			src.Revision = ev.newCommit
			src.ContentDigest = ev.newDigest
			nextSources[j] = src
		}
		if !urlOK {
			res.Reason = ChartReasonSourceNotRenewable
			res.Detail = "cannot rewrite source URL to an immutable commit URL"
			wl.Rows = append(wl.Rows, res)
			continue
		}

		record.Evidence.Sources = nextSources
		record.Evidence.ReviewedAt = newReviewedAt
		record.Evidence.ValidUntil = newValidUntil
		res.Renewed = true
		res.NewReviewedAt = newReviewedAt
		res.NewValidUntil = newValidUntil
		renewedRows++
		wl.Rows = append(wl.Rows, res)
	}

	wl.RenewedRows = renewedRows
	wl.NotRenewedRows = wl.TotalRows - renewedRows
	if renewedRows == 0 {
		return append([]byte(nil), tableRaw...), wl, nil
	}
	nextBytes, err := table.Marshal()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: marshal renewed chart-source table: %v", errRejected, err)
	}
	return nextBytes, wl, nil
}

func skippedChartSource(src chartidentity.Source, reason, detail string) chartSourceEval {
	owner, repo, _, path, _ := parseCitationURL(src.URL)
	return chartSourceEval{
		info: ChartSourceCitationInfo{
			SourceID:  src.ID,
			Owner:     owner,
			Repo:      repo,
			Path:      path,
			OldCommit: src.Revision,
			OldDigest: src.ContentDigest,
			StartLine: src.StartLine,
			EndLine:   src.EndLine,
			Reason:    reason,
			Detail:    detail,
		},
	}
}

func evaluateChartSource(
	ctx context.Context,
	tablePath, recordKey, project string,
	src chartidentity.Source,
	pinnedLines map[string]bool,
	resolver *lineResolver,
	blobs *cachingFetcher,
	repoFresh func(owner, repo string) (bool, string),
) chartSourceEval {
	owner, repo, commit, path, ok := parseCitationURL(src.URL)
	info := ChartSourceCitationInfo{
		SourceID:  src.ID,
		Owner:     owner,
		Repo:      repo,
		Path:      path,
		OldCommit: src.Revision,
		OldDigest: src.ContentDigest,
		StartLine: src.StartLine,
		EndLine:   src.EndLine,
	}
	if !ok || commit != src.Revision {
		info.Reason = ChartReasonSourceNotRenewable
		info.Detail = "citation URL does not match pinned revision"
		return chartSourceEval{info: info}
	}
	if repoFresh != nil {
		if fresh, detail := repoFresh(owner, repo); !fresh {
			info.Class = ClassPending
			info.Reason = ChartReasonPending
			info.Detail = detail
			return chartSourceEval{info: info}
		}
	}

	pin := pinChartSource(resolver, owner, repo, src.Revision, pinnedLines)
	switch pin.Status {
	case pinFound:
		info.PinnedTag = pin.Tag
		info.BaselineLine = pin.Line
	case pinNoReleases:
		info.Class = ClassNoReleaseBaseline
		info.Reason = ChartReasonNoReleases
		info.Detail = pin.Detail
		return chartSourceEval{info: info}
	case pinUnderivable:
		info.Reason = ChartReasonReleaseLineUnresolved
		info.Detail = pin.Detail
		return chartSourceEval{info: info}
	default:
		info.Class = ClassPending
		info.Reason = ChartReasonPending
		info.Detail = pin.Detail
		return chartSourceEval{info: info}
	}

	line := resolver.line(pin)
	switch line.Status {
	case lineResolved:
		info.BaselineTag = line.Tag
		info.NewCommit = line.Commit
	case lineUnderivable:
		info.Reason = ChartReasonReleaseLineUnresolved
		info.Detail = line.Detail
		return chartSourceEval{info: info}
	default:
		info.Class = ClassPending
		info.Reason = ChartReasonPending
		info.Detail = line.Detail
		return chartSourceEval{info: info}
	}

	pinnedVer, ok1 := parseStrictTag(pin.Tag)
	headVer, ok2 := parseStrictTag(line.Tag)
	if !ok1 || !ok2 || !LineBaselineConsistent(pin.Tag, line.Tag, line.Line) {
		info.Reason = ChartReasonReleaseLineUnresolved
		info.Detail = "release line tags are inconsistent"
		return chartSourceEval{info: info}
	}
	if headVer.Patch <= pinnedVer.Patch || line.Commit == src.Revision {
		info.Class = ClassNoNewRelease
		info.Reason = ChartReasonNoNewerCommit
		info.Detail = "the release line has no newer commit than " + pin.Tag
		return chartSourceEval{info: info}
	}

	cit := Citation{
		RulePack:  tablePath,
		RuleID:    recordKey,
		Project:   project,
		SourceID:  src.ID,
		Owner:     owner,
		Repo:      repo,
		Path:      path,
		OldCommit: src.Revision,
		OldDigest: src.ContentDigest,
		StartLine: src.StartLine,
		EndLine:   src.EndLine,
	}
	cls := Classify(ctx, cit, line.Commit, blobs)
	info.Class = cls.Class
	newPath := "/" + owner + "/" + repo + "/" + line.Commit + "/" + path
	oldPath := "/" + owner + "/" + repo + "/" + src.Revision + "/" + path

	switch cls.Class {
	case ClassFileIdentical:
		newFetch := blobs.Fetch(ctx, newPath)
		if newFetch.Kind != "HTTP_200" || sourcecorpus.SHA(newFetch.Body) != src.ContentDigest {
			info.Class = ClassPending
			info.Reason = ChartReasonPending
			info.Detail = "cannot verify fetched file digest"
			return chartSourceEval{info: info}
		}
		if _, inBounds := spanBytesAt(bytes.Split(newFetch.Body, []byte{'\n'}), src.StartLine, src.EndLine); !inBounds {
			info.Reason = ChartReasonSpanOutOfBounds
			info.Detail = "cited line span is out of bounds for the file"
			return chartSourceEval{info: info}
		}
		info.NewDigest = src.ContentDigest
		return chartSourceEval{info: info, renewable: true, newCommit: line.Commit, newDigest: src.ContentDigest}

	case ClassSpanIdentical:
		oldFetch := blobs.Fetch(ctx, oldPath)
		newFetch := blobs.Fetch(ctx, newPath)
		if oldFetch.Kind != "HTTP_200" || newFetch.Kind != "HTTP_200" {
			info.Class = ClassPending
			info.Reason = ChartReasonPending
			info.Detail = "cannot verify fetched span bytes"
			return chartSourceEval{info: info}
		}
		if sourcecorpus.SHA(oldFetch.Body) != src.ContentDigest {
			info.Class = ClassCorpusDigestMismatch
			info.Reason = ChartReasonCorpusDigestMismatch
			info.Detail = "file at pinned commit does not match recorded contentDigest"
			return chartSourceEval{info: info, tainted: true}
		}
		oldSpan, okOld := spanBytesAt(bytes.Split(oldFetch.Body, []byte{'\n'}), src.StartLine, src.EndLine)
		if !okOld {
			info.Reason = ChartReasonSpanOutOfBounds
			info.Detail = "span out of bounds at the pinned commit"
			return chartSourceEval{info: info}
		}
		newSpan, okNew := spanBytesAt(bytes.Split(newFetch.Body, []byte{'\n'}), src.StartLine, src.EndLine)
		if !okNew || !bytes.Equal(oldSpan, newSpan) {
			info.Class = ClassContentChanged
			info.Reason = ChartReasonSpanChanged
			info.Detail = "cited line span differs at newer release commit"
			return chartSourceEval{info: info}
		}
		newDigest := sourcecorpus.SHA(newFetch.Body)
		info.NewDigest = newDigest
		return chartSourceEval{info: info, renewable: true, newCommit: line.Commit, newDigest: newDigest}

	case ClassSpanMoved:
		info.Reason = ChartReasonSpanChanged
		info.Detail = fmt.Sprintf("cited span moved to lines %d-%d; chart-source renewal never changes a line span", cls.NewStart, cls.NewEnd)
		return chartSourceEval{info: info}

	case ClassContentChanged:
		if oldFetch := blobs.Fetch(ctx, oldPath); oldFetch.Kind == "HTTP_200" && sourcecorpus.SHA(oldFetch.Body) == src.ContentDigest {
			if _, okOld := spanBytesAt(bytes.Split(oldFetch.Body, []byte{'\n'}), src.StartLine, src.EndLine); !okOld {
				info.Reason = ChartReasonSpanOutOfBounds
				info.Detail = "span out of bounds at the pinned commit"
				return chartSourceEval{info: info}
			}
		}
		info.Reason = ChartReasonSpanChanged
		info.Detail = "cited line span differs at newer release commit"
		return chartSourceEval{info: info}

	case ClassPathGone:
		info.Reason = ChartReasonSpanChanged
		info.Detail = cls.Detail
		return chartSourceEval{info: info}

	case ClassCorpusDigestMismatch:
		info.Reason = ChartReasonCorpusDigestMismatch
		info.Detail = cls.Detail
		return chartSourceEval{info: info, tainted: true}

	default:
		info.Class = ClassPending
		info.Reason = ChartReasonPending
		info.Detail = cls.Detail
		return chartSourceEval{info: info}
	}
}

func pinChartSource(r *lineResolver, owner, repo, oldCommit string, pinnedLines map[string]bool) PinResolution {
	result := PinResolution{Owner: owner, Repo: repo, Commit: oldCommit}
	underivable := func(detail string) PinResolution {
		result.Status, result.Detail, result.ResolvedAt = pinUnderivable, detail, r.stamp()
		return result
	}
	pending := func(err error, detail string) PinResolution {
		result.Status = pendingStatus(err)
		if detail != "" {
			result.Detail = detail
		} else {
			result.Detail = "release tag for the pinned commit not yet resolved; re-run to retry"
		}
		return result
	}

	list, err := r.releaseList(owner, repo)
	if err != nil {
		return pending(err, "")
	}
	if list.notFound {
		return pending(errRejected, "releases endpoint returned 404; absence of releases not proven")
	}
	if list.none {
		result.Status, result.Detail, result.ResolvedAt = pinNoReleases, "the repository publishes no GitHub Releases", r.stamp()
		return result
	}
	if !list.complete {
		return underivable("the repository has more releases than the line scan covers")
	}

	seen := map[string]bool{}
	var allStrict []strictReleaseTag
	var onPinned []strictReleaseTag
	for _, entry := range list.entries {
		if entry.Draft || entry.Prerelease || seen[entry.Tag] {
			continue
		}
		seen[entry.Tag] = true
		v, ok := parseStrictTag(entry.Tag)
		if !ok {
			continue
		}
		item := strictReleaseTag{tag: entry.Tag, ver: v}
		allStrict = append(allStrict, item)
		if pinnedLines[v.line()] {
			onPinned = append(onPinned, item)
		}
	}
	sortStrictDesc := func(items []strictReleaseTag) {
		sort.Slice(items, func(i, j int) bool {
			a, b := items[i].ver, items[j].ver
			if a.Major != b.Major {
				return a.Major > b.Major
			}
			if a.Minor != b.Minor {
				return a.Minor > b.Minor
			}
			if a.Patch != b.Patch {
				return a.Patch > b.Patch
			}
			return items[i].tag < items[j].tag
		})
	}
	sortStrictDesc(allStrict)
	sortStrictDesc(onPinned)

	var candidates []string
	if source, ok := r.fetcher.(GitRefSource); ok {
		listing, err := r.refListing(source, owner, repo)
		switch {
		case errors.Is(err, errRefListingMalformed) || errors.Is(err, errRefListingTooLarge):
			return underivable("git ref listing unusable: " + err.Error())
		case err != nil:
			return pending(err, "git ref listing not available; re-run to retry")
		}
		var allAtCommit []string
		for _, item := range allStrict {
			ref, exists := listing.Tags[item.tag]
			if !exists || ref.Commit != oldCommit {
				continue
			}
			allAtCommit = append(allAtCommit, item.tag)
			if pinnedLines[item.ver.line()] {
				candidates = append(candidates, item.tag)
			}
		}
		if len(allAtCommit) > 1 {
			first, _ := parseStrictTag(allAtCommit[0])
			for _, tag := range allAtCommit[1:] {
				other, _ := parseStrictTag(tag)
				if other.Prefix != first.Prefix || other.Major != first.Major || other.Minor != first.Minor {
					return underivable("the pinned commit is tagged with more than one release line")
				}
			}
			if !allSameVersion(allAtCommit) {
				return underivable("the pinned commit carries more than one release tag")
			}
		}
	} else {
		for _, item := range onPinned {
			candidates = append(candidates, item.tag)
		}
	}

	var matched []string
	budget := maxPinCandidates
	for _, tag := range candidates {
		if budget == 0 {
			break
		}
		budget--
		commit, err := r.tagCommit(owner, repo, tag)
		if err != nil {
			return pending(err, "")
		}
		if commit == oldCommit {
			matched = append(matched, tag)
		}
	}
	if len(matched) == 0 {
		return underivable("no published release tag on a pinned release line points at the pinned commit")
	}
	first, _ := parseStrictTag(matched[0])
	for _, tag := range matched[1:] {
		other, _ := parseStrictTag(tag)
		if other.Prefix != first.Prefix || other.Major != first.Major || other.Minor != first.Minor {
			return underivable("the pinned commit is tagged with more than one release line")
		}
	}
	if len(matched) > 1 && !allSameVersion(matched) {
		return underivable("the pinned commit carries more than one release tag")
	}
	result.Status, result.Tag, result.Prefix, result.Line, result.ResolvedAt = pinFound, matched[0], first.Prefix, first.line(), r.stamp()
	return result
}

func addChartSourcePinnedWants(wants *mirrorWantsCollector, tableRaw []byte) {
	table, err := chartidentity.ParseSources(tableRaw)
	if err != nil {
		return
	}
	for _, record := range table.Records {
		if record.Evidence.State != chartidentity.StateActive {
			continue
		}
		for _, src := range record.Evidence.Sources {
			if owner, repo, commit, path, ok := parseCitationURL(src.URL); ok && commit == src.Revision {
				wants.addPinned(owner, repo, commit, path)
			}
		}
	}
}

func rewriteCitationURL(oldURL, owner, repo, newCommit, path string) (string, bool) {
	var next string
	switch {
	case strings.HasPrefix(oldURL, "https://github.com/"):
		next = "https://github.com/" + owner + "/" + repo + "/blob/" + newCommit + "/" + path
	case strings.HasPrefix(oldURL, "https://raw.githubusercontent.com/"):
		next = "https://raw.githubusercontent.com/" + owner + "/" + repo + "/" + newCommit + "/" + path
	default:
		return "", false
	}
	gotOwner, gotRepo, gotCommit, gotPath, ok := parseCitationURL(next)
	if !ok || gotOwner != owner || gotRepo != repo || gotCommit != newCommit || gotPath != path {
		return "", false
	}
	return next, true
}
