// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgeauto"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

func (r runtime) externalCNCF(req cncfknowledge.Request, replayPath, format string) int {
	return r.externalCNCFGated(req, replayPath, format, nil)
}

// apiGate returns the API-version gaps of the checked resources at the
// evaluation time of the report (never the wall clock), nil when none.
type apiGate func(evaluatedAt time.Time) []string

// reportEvaluatedAt reads knowledge.evaluatedAt of a report; the zero time
// when it cannot be read, which no served list is current at.
func reportEvaluatedAt(report []byte) time.Time {
	var shape struct {
		Knowledge struct {
			EvaluatedAt string `json:"evaluatedAt"`
		} `json:"knowledge"`
	}
	if json.Unmarshal(report, &shape) != nil {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339, shape.Knowledge.EvaluatedAt)
	if err != nil {
		return time.Time{}
	}
	return at.UTC()
}

// gateExit turns an exit 0 into UNKNOWN when the gate names gaps at the
// evaluation time of the report; other exits and a nil gate pass through,
// except that "nothing was evaluated" is reported beside any exit code.
func gateExit(gate apiGate, exit int, report []byte) (int, []string) {
	if gate == nil {
		return exit, nil
	}
	gaps := gate(reportEvaluatedAt(report))
	switch {
	case len(gaps) == 0 || exit != 0 && !scanrun.NothingEvaluated(gaps):
		return exit, nil
	case exit == 0:
		return ExitUnknown, gaps
	}
	return exit, gaps
}

// apiGapPreamble is what precedes the human external-knowledge report: the
// UNKNOWN headline with the reasons, or the reasons alone beside another exit.
func apiGapPreamble(exit int, gaps []string) []string {
	if exit != ExitUnknown {
		return apiGapLines(gaps)
	}
	return apiGapHeadline(gaps)
}

// gateExitKubeletAside applies the gate to the exit code the report would have
// without the unstated kubelet skew (aside), so its reasons are still named,
// and never answers better than full.
func gateExitKubeletAside(gate apiGate, full, aside int, report []byte) (int, []string) {
	if gate == nil {
		return full, nil
	}
	exit, gaps := gateExit(gate, aside, report)
	if exit == ExitOK {
		exit = full
	}
	return exit, gaps
}

// externalCNCFGated is externalCNCF with an API-version gate: when the report
// would exit 0 and the gate names gaps, the result is UNKNOWN (exit 11) with
// the reasons in the same output. Only the Kubernetes native-resource route
// passes a gate; that route takes no kubelet version and says so.
func (r runtime) externalCNCFGated(req cncfknowledge.Request, replayPath, format string, gate apiGate) int {
	if replayPath != "" {
		expected, err := readCNCFPrivate(replayPath, 4<<20)
		if err != nil {
			return r.cncfError("external CNCF replay report failed local admission", err)
		}
		replay, err := cncfknowledge.ReplayHistorical(r.withTrustPolicy(req), expected)
		if err != nil {
			return r.cncfKnowledgeError("external CNCF historical replay failed", err)
		}
		raw, err := cncfknowledge.MarshalHistoricalReplay(replay)
		if err != nil {
			return r.fail("external CNCF replay integrity failure", ExitIntegrity)
		}
		// The clock of the original report, so a replay is deterministic.
		exit, gaps := gateExitKubeletAside(gate, cncfknowledge.HistoricalClaimExit(replay), cncfknowledge.HistoricalClaimExitKubeletAside(replay), replay.OriginalReport)
		note := ""
		if gate != nil && exit == ExitUnknown {
			note = nativeKubeletNote
		}
		if format == "json" {
			if len(gaps) > 0 {
				if raw, err = spliceAPIVersionGaps(raw, gaps); err != nil {
					return r.fail("external CNCF replay integrity failure", ExitIntegrity)
				}
			}
			_, err = fmt.Fprintln(r.stdout, string(raw))
			if note != "" && err == nil {
				_, err = fmt.Fprintln(r.stderr, note)
			}
		} else {
			for _, line := range apiGapPreamble(exit, gaps) {
				fmt.Fprintln(r.stdout, line)
			}
			_, err = fmt.Fprintf(r.stdout, "historical external CNCF replay: MATCH\noriginal report digest: %s\ncurrent non-revocation: not checked offline\nwhole-upgrade assessment: UNKNOWN\n", replay.OriginalReportDigest)
			if note != "" && err == nil {
				_, err = fmt.Fprintln(r.stdout, note)
			}
		}
		if err != nil {
			return ExitIntegrity
		}
		return exit
	}
	report, err := r.evaluateCurrent(req)
	if err != nil {
		return r.cncfKnowledgeError("external CNCF check failed", err)
	}
	raw, err := cncfknowledge.MarshalReport(report)
	if err != nil {
		return r.fail("external CNCF report integrity failure", ExitIntegrity)
	}
	exit, gaps := gateExitKubeletAside(gate, cncfknowledge.ClaimExit(report), cncfcheck.ClaimExitKubeletAside(report.Check), raw)
	note := cncfcheck.KubeletSkewNote(report.Check)
	if gate != nil {
		note = ""
		if exit == ExitUnknown {
			note = nativeKubeletNote
		}
	}
	if format == "json" {
		if len(gaps) > 0 {
			if raw, err = spliceAPIVersionGaps(raw, gaps); err != nil {
				return r.fail("external CNCF report integrity failure", ExitIntegrity)
			}
		}
		_, err = fmt.Fprintln(r.stdout, string(raw))
		if note != "" && err == nil {
			_, err = fmt.Fprintln(r.stderr, note)
		}
	} else {
		var output bytes.Buffer
		for _, line := range apiGapPreamble(exit, gaps) {
			fmt.Fprintln(&output, line)
		}
		fmt.Fprintf(&output, "%s source-constraint check\nwhole-upgrade assessment: UNKNOWN\nknowledge: external signed local revision %s\npurpose: %s\ntrust source: %s\nsource references: operator-declared; runtime behavior unverified\n", report.Check.Project, report.Knowledge.Revision, report.Knowledge.Purpose, report.Knowledge.TrustSource)
		if r.knowledgeSource != "" {
			fmt.Fprintf(&output, "knowledge source: %s\n", r.knowledgeSource)
		}
		claims := report.Check.Check.Claims
		if scanrun.NothingEvaluated(gaps) {
			claims = withoutPasses(claims)
		}
		_ = writeBasisHeadline(&output, claims, report.Check.TrustPolicy)
		_ = writeExternalClaims(&output, claims)
		fmt.Fprintf(&output, "input digest: %s\nbundle digest: %s\ntrust receipt digest: %s\nevaluated at: %s\ncurrent non-revocation: not checked offline\nnetwork used: false\nnext action: %s\n", report.Check.InputFileDigest, report.Knowledge.BundleDigest, report.Knowledge.TrustReceiptDigest, report.Knowledge.EvaluatedAt, report.Check.NextAction)
		if note != "" {
			fmt.Fprintln(&output, note)
		}
		if report.Knowledge.Purpose == "synthetic_test_only" {
			fmt.Fprintln(&output, "authority: synthetic test knowledge only; no official Prufyx signing root or compatibility proof")
		}
		_, err = r.stdout.Write(output.Bytes())
	}
	if err != nil {
		return ExitIntegrity
	}
	return exit
}

func (r runtime) cncfKnowledgeError(message string, err error) int {
	if errors.Is(err, constraintengine.ErrReplayOlderContract) {
		return r.fail(olderContractMessage, ExitUsage)
	}
	if errors.Is(err, knowledge.ErrNoSelection) {
		return r.fail(message+"; no verified CNCF revision selected", ExitUnknown)
	}
	if errors.Is(err, cncfknowledge.ErrInvalid) || errors.Is(err, cncfcheck.ErrInvalid) {
		return r.fail(message, ExitUsage)
	}
	if errors.Is(err, knowledge.ErrUnsupportedKnowledge) {
		// An explicit store is never replaced by the embedded knowledge. Only a
		// store that is too new and nothing else is exit 15; unsupported
		// knowledge joined with any other failure stays an integrity failure.
		if reason, _ := knowledgeauto.FallbackReason(err); reason == knowledgeauto.ReasonStoreTooNew {
			return r.fail(message+"; the knowledge is too new for this prufyx: upgrade prufyx"+tooNewVersionHint(err)+" or drop --knowledge-db; nothing was evaluated and the embedded knowledge was not used", ExitKnowledgeTooNew)
		}
		return r.fail(message, ExitIntegrity)
	}
	return r.knowledgeError(message, err)
}

// writeExternalClaims prints every claim of an external-knowledge report.
// External knowledge refuses one-way notices today; printing them with the
// notice wording is defence in depth.
func writeExternalClaims(out io.Writer, claims []constraintengine.Claim) error {
	for _, claim := range claims {
		printed, err := writeClaimHeadline(out, claim)
		if err != nil {
			return err
		}
		if !printed {
			continue
		}
		if line, ok := claim.MatchedMembersLine(); ok {
			if _, err := fmt.Fprintln(out, line); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(out, claim.EvidenceBasisLine()); err != nil {
			return err
		}
	}
	if err := writeNoVerdictLine(out, claims); err != nil {
		return err
	}
	return writeCustomResourceScope(out, claims)
}
