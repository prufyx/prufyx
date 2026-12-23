// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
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
	readingFieldRE = regexp.MustCompile(`^(statement|reader|writer|verdict): (\S+)$`)
)

// commentLines is a comment body as lines, without carriage returns.
func commentLines(body string) []string {
	return strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
}

func commentUnedited(c BotComment) bool { return c.CreatedAt != "" && c.CreatedAt == c.UpdatedAt }

// botReadingsControl requires two readings of the statement by two different
// readers, neither of them the writer. A reading is a comment of an owner login
// that starts with the header and then, in any order, has one line each of
// statement, reader, writer and verdict. A reading of this statement whose
// verdict is not "pass" refuses, edited or not; so does a comment with the
// header that cannot be read.
func botReadingsControl(ev *BotCoreEvidence, keys *ApprovalKeys, statementDigest string) error {
	if ev.CommentsTotal != len(ev.Comments) {
		return errors.New("the list of comments is incomplete")
	}
	readers, writers := map[string]bool{}, map[string]bool{}
	for _, c := range ev.Comments {
		lines := commentLines(c.Body)
		if strings.TrimRight(lines[0], " \t") != readingHeader || !keys.isOwner(c.Login) {
			continue
		}
		fields := map[string]string{}
		for _, l := range lines[1:] {
			l = strings.TrimRight(l, " \t")
			if l == "" && len(fields) == 4 {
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
		if len(fields) != 4 || !approvalDigestRE.MatchString(fields["statement"]) {
			return errors.New("a reading cannot be read")
		}
		if fields["statement"] != statementDigest {
			continue
		}
		if fields["verdict"] != "pass" {
			return errors.New("a reading of this statement says no")
		}
		reader, writer := strings.ToLower(fields["reader"]), strings.ToLower(fields["writer"])
		if !readerNameRE.MatchString(reader) || !readerNameRE.MatchString(writer) {
			return errors.New("a reading names no usable reader or writer")
		}
		writers[writer] = true
		if commentUnedited(c) {
			readers[reader] = true
		}
	}
	for w := range writers {
		delete(readers, w)
	}
	if len(readers) < 2 {
		return fmt.Errorf("%d unedited readings of this statement by readers other than the writer, two are needed", len(readers))
	}
	return nil
}

// botAnnouncements are the unedited announcements of the content digest posted
// by the hosted job.
func botAnnouncements(ev *BotCoreEvidence, contentDigest string) []BotComment {
	var out []BotComment
	for _, c := range ev.Comments {
		lines := commentLines(c.Body)
		if c.Login != announcerLogin || c.UserType != "Bot" || c.AppID != githubActionsAppID || !commentUnedited(c) ||
			len(lines) < 2 || lines[0] != announcementHeader || lines[1] != "content: "+contentDigest {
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

// botWaitingControl requires an announcement of the content digest that has
// stood for the waiting time.
func botWaitingControl(ev *BotCoreEvidence, contentDigest string, now time.Time) error {
	if ev.CommentsTotal != len(ev.Comments) {
		return errors.New("the list of comments is incomplete")
	}
	for _, c := range botAnnouncements(ev, contentDigest) {
		if stoodLongEnough(c, now) {
			return nil
		}
	}
	return fmt.Errorf("no announcement of content %s by the hosted job has stood for %s", contentDigest, BotCoreWaitingTime)
}

// botOwnerToldControl requires an announcement that has stood for the waiting
// time to mention every owner of the key file.
func botOwnerToldControl(ev *BotCoreEvidence, keys *ApprovalKeys, contentDigest string, now time.Time) error {
	if len(keys.Owners) == 0 {
		return errors.New("the key file names no owner")
	}
next:
	for _, c := range botAnnouncements(ev, contentDigest) {
		if !stoodLongEnough(c, now) {
			continue
		}
		words := map[string]bool{}
		for _, w := range strings.Fields(c.Body) {
			words[strings.ToLower(strings.TrimRight(w, ".,:;"))] = true
		}
		for _, o := range keys.Owners {
			if !words["@"+strings.ToLower(o)] {
				continue next
			}
		}
		return nil
	}
	return errors.New("no announcement that has stood for the waiting time mentions the owner")
}
