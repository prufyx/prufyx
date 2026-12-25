// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	externalSecretsPURL   = "pkg:github/external-secrets/external-secrets"
	externalSecretsSource = "https://github.com/external-secrets/external-secrets/blob/bc543332d900/docs/guides/migration-3.0.md#L72"
	externalSecretsMust   = "below 0.16.0 must upgrade to 2.x first"
)

// Upstream states one limit for External Secrets Operator: below 0.16.0, 3.x
// is not one step. Nothing else is refused.
func TestRefusedStepExternalSecrets(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ from, to string }{
		{"0.15.0", "3.0.0"}, {"0.15.99", "3.0.0"}, {"v0.14.4", "v3.0.0"}, {"0.1.0", "3.2.1"}, {"0.9.20", "3.0.0-rc1"},
	} {
		why, refused := refusedStep(externalSecretsPURL, c.from, c.to)
		if !refused || !strings.Contains(why.sentence, externalSecretsMust) || why.source != externalSecretsSource {
			t.Errorf("%s -> %s: %t %q %q", c.from, c.to, refused, why.sentence, why.source)
		}
		// The gap keeps the whole sentence beside the source.
		if action := why.action(); len(action) > scanreport.MaxText || !strings.Contains(action, externalSecretsMust) || !strings.Contains(action, externalSecretsSource) {
			t.Errorf("%s -> %s: action %q", c.from, c.to, action)
		}
	}
	// The pages speak of 3.0 only: a later major is not confirmed, and no way
	// is named into it.
	why, refused := refusedStep(externalSecretsPURL, "0.15.0", "4.0.0")
	if !refused || !strings.Contains(why.sentence, "could not be confirmed") || strings.Contains(why.sentence, "2.x") || why.source != "" {
		t.Errorf("0.15.0 -> 4.0.0: %t %q %q", refused, why.sentence, why.source)
	}
	for _, c := range []struct{ from, to string }{
		// From 0.16.0 on the limit does not apply.
		{"0.16.0", "3.0.0"}, {"0.16.2", "3.0.0"}, {"0.20.4", "3.0.0"}, {"1.3.0", "3.0.0"}, {"2.15.0", "3.0.0"}, {"3.0.0", "3.1.0"},
		// Below 3 no limit is stated; one minor at a time is only advice. The
		// way the refusal names is itself not refused.
		{"0.15.0", "2.15.0"}, {"0.15.0", "0.16.0"}, {"0.9.0", "1.3.0"}, {"0.15.0", "0.20.0"}, {"2.0.0", "3.0.0"},
	} {
		if why, refused := refusedStep(externalSecretsPURL, c.from, c.to); refused {
			t.Errorf("%s -> %s: %q", c.from, c.to, why.sentence)
		}
	}
	// A version that cannot be compared is never taken as allowed, and no
	// limit is claimed for it.
	for _, c := range []struct{ from, to string }{
		{"", "3.0.0"}, {"0.15.0", ""}, {"", ""}, {"0.15", "3.0.0"}, {"latest", "3.0.0"}, {"0.15.0", "3"},
		{"0.x.0", "3.0.0"}, {"-1.0.0", "3.0.0"}, {"0.15.0.1", "3.0.0"}, {"helm-chart-0.15.0", "3.0.0"},
	} {
		why, refused := refusedStep(externalSecretsPURL, c.from, c.to)
		if !refused || !strings.Contains(why.sentence, "could not be compared") || strings.Contains(why.sentence, "2.x") {
			t.Errorf("%q -> %q: %t %q", c.from, c.to, refused, why.sentence)
		}
	}
}

// scan says it first, with the source, and gives the step no pass word.
func TestScanExternalSecretsBelow016IsNotOneStepInto3(t *testing.T) {
	t.Parallel()
	const sentence = "The direct step from 0.15.1 to 3.0.0 is not allowed by External Secrets; " + externalSecretsMust + "."
	result := refusedScan(t, settingsDoc, "external-secrets", "0.15.1", "3.0.0")
	if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
		t.Errorf("exit %d verdict %s", result.Exit, result.Report.Verdict)
	}
	text := jumpText(result.Report)
	markdown := string(scanreport.Markdown(result.Report, scanreport.MarkdownOptions{}))
	raw, err := json.Marshal(result.Report)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"text": text, "markdown": markdown, "json": string(raw)} {
		if strings.Contains(out, scanreport.JumpStepwisePass) || !strings.Contains(out, externalSecretsMust) {
			t.Errorf("%s:\n%s", name, out)
		}
	}
	gaps := limitGaps(result.Report)
	if len(gaps) != 1 || gaps[0].Component != "external-secrets" || !strings.Contains(gaps[0].Detail, strings.TrimSuffix(sentence, ".")) || !strings.Contains(gaps[0].Detail, externalSecretsSource) {
		t.Errorf("limit gaps %+v", gaps)
	}
	for _, pass := range result.Report.Passes {
		if pass.Component == "external-secrets" && pass.Hop.From == "0.15.1" && pass.Hop.To == "3.0.0" {
			t.Errorf("pass over the refused step: %+v", pass)
		}
	}

	// From 0.16.0 nothing is said of a limit.
	allowed := refusedScan(t, settingsDoc, "external-secrets", "0.16.0", "3.0.0")
	if gaps := limitGaps(allowed.Report); len(gaps) != 0 || strings.Contains(jumpText(allowed.Report), "is not allowed by") {
		t.Errorf("0.16.0: %+v", gaps)
	}
}

// Without a current version scan claims no limit and no pass.
func TestScanExternalSecretsWithoutCurrentVersion(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	_, paths := files(t, map[string]string{"a.yaml": settingsDoc})
	result := mustScan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--to", "external-secrets=3.0.0")...)
	raw, err := json.Marshal(result.Report)
	if err != nil {
		t.Fatal(err)
	}
	if result.Exit != scanreport.ExitUnknown || strings.Contains(string(raw), scanreport.JumpStepwisePass) || strings.Contains(string(raw), "is not allowed by") {
		t.Errorf("exit %d: %s", result.Exit, raw)
	}
}
