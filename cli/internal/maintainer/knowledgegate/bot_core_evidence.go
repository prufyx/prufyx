// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// The evidence the hosted job reads from GitHub for a core change, and the
// controls over it. The job writes the file with code of the base branch; the
// gate reads nothing about GitHub from the change.
const (
	BotCoreEvidenceSchema = "prufyx.io/bot-core-evidence/v1"
	maxBotEvidenceBytes   = 8 << 20

	// BotCoreWaitingTime is how long the hosted announcement of a content
	// digest must have stood before a bot approval of it is admitted.
	BotCoreWaitingTime = 12 * time.Hour

	// githubActionsAppID is GitHub's own Actions app, the one the ruleset
	// accepts the required checks from.
	githubActionsAppID = 15368
	announcerLogin     = "github-actions[bot]"

	readingHeader      = "bot-gate-reading v1"
	announcementHeader = "bot-gate-announcement v1"
)

// botRequiredCheck is one check the ruleset requires, with the workflow file and
// event its run must come from. A check of the same name from any other
// workflow or event does not count.
type botRequiredCheck struct{ name, workflow, event, conclusion string }

// The Knowledge gate check of the unsigned head must have failed: the change is
// waiting for this approval.
var botRequiredChecks = []botRequiredCheck{
	{"Build, vet, test", ".github/workflows/ci.yml", "pull_request", "success"},
	{"Secret scan (gitleaks)", ".github/workflows/ci.yml", "pull_request", "success"},
	{"Merge policy", ".github/workflows/merge-policy.yml", "pull_request", "success"},
	{"Knowledge gate", ".github/workflows/knowledge-gate.yml", "pull_request_target", "failure"},
}

// BotCoreEvidence is the evidence file.
type BotCoreEvidence struct {
	Schema string `json:"schema"`
	PR     int    `json:"pr"`
	// Head is the unsigned head the checks and the report belong to.
	Head      string        `json:"head"`
	CheckRuns []BotCheckRun `json:"checkRuns"`
	// CheckRunsTotal is GitHub's own count; a shorter list is incomplete.
	CheckRunsTotal int `json:"checkRunsTotal"`
	// GateReport is the gate report of the unsigned head's Knowledge gate run.
	GateReport json.RawMessage `json:"gateReport"`
	Comments   []BotComment    `json:"comments"`
	// CommentsTotal is the pull request's own comment count.
	CommentsTotal int `json:"commentsTotal"`
}

// BotCheckRun is one check run of the unsigned head with its workflow run.
type BotCheckRun struct {
	Name       string `json:"name"`
	HeadSHA    string `json:"headSha"`
	AppID      int64  `json:"appId"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	Workflow   string `json:"workflow"`
	Event      string `json:"event"`
}

// BotComment is one comment of the pull request.
type BotComment struct {
	Login     string `json:"login"`
	UserType  string `json:"userType"`
	AppID     int64  `json:"appId"`
	Body      string `json:"body"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
}

func decodeBotCoreEvidence(raw []byte) (*BotCoreEvidence, error) {
	if len(raw) == 0 {
		return nil, errors.New("no evidence from GitHub was collected")
	}
	if len(raw) > maxBotEvidenceBytes || strictjson.Check(raw) != nil {
		return nil, errors.New("the evidence file is unreadable")
	}
	var ev BotCoreEvidence
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil || dec.More() {
		return nil, errors.New("the evidence file is unreadable")
	}
	if ev.Schema != BotCoreEvidenceSchema {
		return nil, errors.New("the evidence file has another schema")
	}
	return &ev, nil
}

// botEvidenceBinding requires the evidence to be of this pull request and of the
// unsigned head.
func botEvidenceBinding(ev *BotCoreEvidence, candidateID, head string) error {
	if candidateID != fmt.Sprintf("pr-%d", ev.PR) || ev.Head != head {
		return errors.New("the evidence is not of this pull request at the unsigned head")
	}
	return nil
}

// botRequiredChecksControl requires every required check of the unsigned head:
// each run of a required name is from the expected app, is complete and has the
// expected conclusion, and at least one is from the expected workflow and event.
func botRequiredChecksControl(ev *BotCoreEvidence) error {
	if ev.CheckRunsTotal != len(ev.CheckRuns) || len(ev.CheckRuns) == 0 {
		return errors.New("the list of check runs is missing or incomplete")
	}
	for _, want := range botRequiredChecks {
		found := false
		for _, run := range ev.CheckRuns {
			if run.Name != want.name {
				continue
			}
			if run.HeadSHA != ev.Head || run.AppID != githubActionsAppID || run.Status != "completed" || run.Conclusion != want.conclusion {
				return fmt.Errorf("the unsigned head's check %q is not a completed %s", want.name, want.conclusion)
			}
			if run.Workflow != want.workflow || run.Event != want.event {
				return fmt.Errorf("the unsigned head has a check %q that does not come from %s on %s", want.name, want.workflow, want.event)
			}
			found = true
		}
		if !found {
			return fmt.Errorf("the unsigned head has no check %q", want.name)
		}
	}
	return nil
}

// botOnlyGateOpenControl requires the gate report of the unsigned head to have
// judged the same base and to fail on gate-paths and nothing else.
func botOnlyGateOpenControl(ev *BotCoreEvidence, baseSHA string) error {
	var rep struct {
		Schema  string `json:"schema"`
		Result  string `json:"result"`
		BaseSHA string `json:"baseSha"`
		HeadSHA string `json:"headSha"`
		Checks  []struct {
			Name string `json:"name"`
			OK   *bool  `json:"ok"`
		} `json:"checks"`
		Changes []struct {
			OK *bool `json:"ok"`
		} `json:"changes"`
	}
	if len(ev.GateReport) == 0 || string(ev.GateReport) == "null" || json.Unmarshal(ev.GateReport, &rep) != nil {
		return errors.New("the gate report of the unsigned head is missing or unreadable")
	}
	if rep.Schema != ReportSchema || rep.Result != "fail" || rep.HeadSHA != ev.Head || !shaRE.MatchString(baseSHA) || rep.BaseSHA != baseSHA {
		return errors.New("the gate report is not a failed run of the unsigned head on this base")
	}
	open := 0
	for _, c := range rep.Checks {
		switch {
		case c.OK == nil:
			return errors.New("the gate report has a check without a result")
		case *c.OK:
		case c.Name == checkGatePaths:
			open++
		default:
			return fmt.Errorf("the unsigned head also fails the check %q", logSafe(c.Name))
		}
	}
	for _, c := range rep.Changes {
		if c.OK == nil || !*c.OK {
			return errors.New("the unsigned head has a change the gate does not admit")
		}
	}
	if open != 1 {
		return errors.New("the gate report does not show gate-paths as the one open check")
	}
	return nil
}

var (
	readerNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	readingFieldRE = regexp.MustCompile(`^(statement|content|reader|writer|verdict): (\S+)$`)
)

// commentLines is a comment body as lines, without carriage returns.
func commentLines(body string) []string {
	return strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
}

func commentUnedited(c BotComment) bool { return c.CreatedAt != "" && c.CreatedAt == c.UpdatedAt }

// botReadingsControl requires two claimed readings of the statement by two
// different readers, neither of them the writer: the names are what the
// comments say. A reading is a comment that starts with the header and then, in
// any order, has one line each of statement, content, reader, writer and
// verdict. Only a comment of readerLogin (botReaderControl) counts as a pass;
// a comment of an owner login is read too, so that it can say no. A verdict
// other than "pass" on this content refuses, whatever commit it named, edited or
// not; so does a comment with the header that cannot be read.
func botReadingsControl(ev *BotCoreEvidence, keys *ApprovalKeys, readerLogin, statementDigest, contentDigest string) error {
	if ev.CommentsTotal != len(ev.Comments) {
		return errors.New("the list of comments is incomplete")
	}
	readers, writers := map[string]bool{}, map[string]bool{}
	for _, c := range ev.Comments {
		lines := commentLines(c.Body)
		if strings.TrimRight(lines[0], " \t") != readingHeader || !keys.isOwner(c.Login) && c.Login != readerLogin {
			continue
		}
		fields := map[string]string{}
		for _, l := range lines[1:] {
			l = strings.TrimRight(l, " \t")
			if l == "" && len(fields) == 5 {
				break
			}
			m := readingFieldRE.FindStringSubmatch(l)
			if m == nil {
				break
			}
			if _, dup := fields[m[1]]; dup {
				return errors.New("a reading repeats a field")
			}
			fields[m[1]] = m[2]
		}
		if len(fields) != 5 || !approvalDigestRE.MatchString(fields["statement"]) || !approvalDigestRE.MatchString(fields["content"]) {
			return errors.New("a reading cannot be read")
		}
		if fields["verdict"] != "pass" {
			if fields["content"] == contentDigest || fields["statement"] == statementDigest {
				return errors.New("a reading of this content says no")
			}
			continue
		}
		if fields["statement"] != statementDigest || fields["content"] != contentDigest {
			continue
		}
		reader, writer := strings.ToLower(fields["reader"]), strings.ToLower(fields["writer"])
		if !readerNameRE.MatchString(reader) || !readerNameRE.MatchString(writer) {
			return errors.New("a reading names no usable reader or writer")
		}
		writers[writer] = true
		if c.Login == readerLogin && commentUnedited(c) {
			readers[reader] = true
		}
	}
	for w := range writers {
		delete(readers, w)
	}
	if len(readers) < 2 {
		return fmt.Errorf("%d unedited readings of this statement from the KNOWLEDGE_BOT_READER_LOGIN account by readers other than the writer, two are needed", len(readers))
	}
	return nil
}

// botAnnouncer is who may post the announcement of a core change.
type botAnnouncer struct {
	// login is empty for the repository's own App: GitHub names the app of a
	// comment, and there is one App with a given id.
	login string
	appID int64
}

var announcerAppIDRE = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)

// botAnnouncerFor reads the app id the run was given. Without one the hosted
// job posts with the workflow token, as GitHub's Actions app. With one only
// that App counts, never the Actions app, which every workflow of every branch
// speaks as. A value that is not such an id refuses.
func botAnnouncerFor(configured string) (botAnnouncer, error) {
	if configured == "" {
		return botAnnouncer{login: announcerLogin, appID: githubActionsAppID}, nil
	}
	id, err := strconv.ParseInt(configured, 10, 64)
	if !announcerAppIDRE.MatchString(configured) || err != nil || id == githubActionsAppID {
		return botAnnouncer{}, errors.New("the announcer app id is not the id of an own app")
	}
	return botAnnouncer{appID: id}, nil
}

// ownAnnouncerAppID is what the report says of the run's app id: the own App it
// takes the announcement from, or nothing.
func ownAnnouncerAppID(configured string) string {
	by, err := botAnnouncerFor(configured)
	if err != nil || by.login != "" {
		return ""
	}
	return configured
}

func (a botAnnouncer) posted(c BotComment) bool {
	if c.UserType != "Bot" || c.AppID != a.appID {
		return false
	}
	if a.login != "" {
		return c.Login == a.login
	}
	return strings.HasSuffix(c.Login, "[bot]")
}

// botAnnouncements are the unedited comments of the hosted job whose whole body
// is the announcement text of this content. announced builds that text for the
// commit the comment names; no other byte may differ.
func botAnnouncements(ev *BotCoreEvidence, by botAnnouncer, announced func(commit string) (string, error)) []BotComment {
	var out []BotComment
	for _, c := range ev.Comments {
		lines := strings.Split(c.Body, "\n")
		if !by.posted(c) || !commentUnedited(c) || len(lines) < 3 {
			continue
		}
		commit, ok := strings.CutPrefix(lines[2], announcementCommitPrefix)
		if !ok {
			continue
		}
		if want, err := announced(commit); err != nil || c.Body != want {
			continue
		}
		out = append(out, c)
	}
	return out
}

// stoodLongEnough reports whether GitHub's creation time of the comment is at
// least the waiting time before now. No commit time is ever read.
func stoodLongEnough(c BotComment, now time.Time) bool {
	at, err := time.Parse(time.RFC3339, c.CreatedAt)
	return err == nil && !at.After(now.Add(-BotCoreWaitingTime))
}

// botAnnouncedControl requires an announcement of this content that has stood
// for the waiting time. The text mentions every owner, so one control holds
// both the waiting time and that the owner was told.
func botAnnouncedControl(ev *BotCoreEvidence, by botAnnouncer, contentDigest string, announced func(commit string) (string, error), now time.Time) error {
	if ev.CommentsTotal != len(ev.Comments) {
		return errors.New("the list of comments is incomplete")
	}
	for _, c := range botAnnouncements(ev, by, announced) {
		if stoodLongEnough(c, now) {
			return nil
		}
	}
	return fmt.Errorf("no announcement of content %s by the hosted job, unchanged, has stood for %s", contentDigest, BotCoreWaitingTime)
}
