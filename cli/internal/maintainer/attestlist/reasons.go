// SPDX-License-Identifier: AGPL-3.0-only

package attestlist

import "strings"

// reasonRules map the texts of the gate's dry run to closed outcome words, in
// order: the first rule whose text the reason contains wins. A reason that
// matches none is refused:other. The text itself is never printed.
var reasonRules = []struct{ text, outcome string }{
	{"request budget", OutcomeBudgetStop},
	{"budget of", OutcomeBudgetStop},
	{"not the pair the proposal was made on", PrefixRefused + "pair-mismatch"},
	{"the newest pair is ", PrefixRefused + "pair-not-derived"},
	{"the scan finds", PrefixRefused + "scan-surprise"},
	{"does not attest its newest pair", PrefixRefused + "not-attested"},
	{"names no release pair", PrefixRefused + "no-pair"},
	{"recorded no line scan", PrefixRefused + "no-line-scan"},
	{"the dry run failed", PrefixRefused + "run-failed"},
	{"holds no row", PrefixRefused + "no-row"},
	{"the project entry is refused", PrefixRefused + "entry"},
	{"context canceled", PrefixRefused + "cancelled"},
	{"deadline exceeded", PrefixRefused + "cancelled"},
}

// ReasonCode maps a dry-run reason to one closed outcome word. Anything it
// does not know is refused:other, so a new or hostile text can only ever
// read as a refusal.
func ReasonCode(reason string) string {
	for _, r := range reasonRules {
		if strings.Contains(reason, r.text) {
			return r.outcome
		}
	}
	return PrefixRefused + "other"
}

// Help is the text of `attest-batch help`.
func Help() string {
	return `usage: prufyx-maintainer attest-batch list --base DIR --base-commit SHA --source github

Print-only. For every target of the base checkout whose attestation is off, ask
the gate's own onboarding dry run whether turning attestation on for that one
target would pass, and print one line per target. The command writes no file,
signs nothing, pushes nothing and opens no pull request. It reads upstream
only through the dry run's own source and budgets, and through the forecast
read below under its own stated budget. Exit code 0 is a finished report, 1 an
error; neither says anything about a gate result.

--base DIR          the base checkout (only read)
--base-commit SHA   the commit it holds, as declared by the caller (printed)
--source github     the only source that counts its requests; the fixture
                    reader has no counters, so any other source is refused
                    (source-without-stats). GITHUB_TOKEN or GH_TOKEN raises
                    the rate limit.

The first line is a header: base commit, digest of the targets directory,
source kind, tool build. It holds no time. Rows are in slug order; the slug is
printed in a log-safe form. Columns: slug, outcome, would attest, newest pair,
scan findings. The last line holds the sums; every target is counted once.

Outcomes (closed):
  would-pass                      the gate's dry run passed the one-target change
  refused:<code>                  the dry run refused it, or the forecast read failed
  budget-stop                     a budget ran out; nothing is guessed
  not-eligible:<code>             already-attesting, remote, has-exclusions, channels,
                                  no-table-row, bad-slug, target-unreadable, target-layout
  profile-unsupported             a target with a constructor profile, source grants or
                                  profile attestation; this is not a gate check, it is
                                  this tool's own advisory reading of the target file
The dry run's own text is never printed: it is mapped to a closed code.

would attest is a forecast: the number of pairs the extractor, run in process on
the flipped target under its own read, listing and request budget, attests. It
is for the lead's value gate only and never public text: it enters no site,
README, coverage report or pull request. A pair that is not read counts zero.

Honest gap: the dry run returns only a verdict, a reason and a request count.
The newest pair and the scan findings the draft needs come from the forecast
read, not from a second dry run, so a mismatch between the two reads shows up as
refused:pair-mismatch or refused:scan-surprise, never as a pass.

The write mode is not admitted.`
}
