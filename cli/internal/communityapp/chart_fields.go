// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/prufyx/prufyx/cli/internal/chartstep/fixedfields"
	"github.com/prufyx/prufyx/cli/internal/currentbundle"
)

// check chart-fields compares two renders of a chart, made by the user's own
// tool, and names the fields that the API server does not allow to change. It
// has no pass: without a finding the answer is UNKNOWN.

const chartFieldsUsage = `Usage: prufyx check chart-fields --old FILE --old-again FILE --new FILE --kube-minor MINOR --rendered-for MINOR [--format human|json]

Names the fields that differ between the render of the installed chart version and the render of
the proposed one and that may not change in an update. You render both with your own tool, the
installed version twice, all for the cluster's Kubernetes minor (for example 1.33).
Nothing is rendered or fetched, and no value from the files is printed.
Exit: 10 BLOCKED (such a field differs), 11 UNKNOWN (none found, which is not a pass),
2 invalid input, 3 integrity failure.`

const (
	chartFieldsSchema    = "prufyx.io/chart-fields/v1alpha1"
	chartFieldsCondition = "a blocker holds only if the cluster holds what the old render shows and the new render is applied by a normal update, not by a replacement"
)

type chartFieldsReport struct {
	SchemaVersion    string             `json:"schemaVersion"`
	Decision         string             `json:"decision"`
	WholeUpgrade     string             `json:"wholeUpgrade"`
	TargetKubernetes string             `json:"targetKubernetes"`
	Condition        string             `json:"condition"`
	Inputs           chartFieldsDigests `json:"inputs"`
	Result           fixedfields.Result `json:"result"`
}

type chartFieldsDigests struct {
	Old      string `json:"oldDigest"`
	OldAgain string `json:"oldAgainDigest"`
	New      string `json:"newDigest"`
}

func (r runtime) chartFields(args []string) int {
	if hasHelp(args) {
		fmt.Fprintln(r.stdout, chartFieldsUsage)
		return ExitOK
	}
	fs := flag.NewFlagSet("check chart-fields", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	oldPath := fs.String("old", "", "render of the installed version")
	againPath := fs.String("old-again", "", "second render of the installed version")
	newPath := fs.String("new", "", "render of the proposed version")
	target := fs.String("kube-minor", "", "Kubernetes minor of the cluster")
	renderedFor := fs.String("rendered-for", "", "Kubernetes minor the renders were made for")
	format := fs.String("format", "human", "human or json")
	if duplicateFlags(args) || fs.Parse(args) != nil || fs.NArg() != 0 || *oldPath == "" || *againPath == "" || *newPath == "" || *target == "" || *renderedFor == "" || (*format != "human" && *format != "json") {
		return r.usage("invalid chart-fields arguments; use --help")
	}
	var streams [3][]byte
	var digests [3]string
	for i, path := range []string{*oldPath, *againPath, *newPath} {
		raw, err := currentbundle.ReadBoundedFile(path, fixedfields.MaxRenderBytes)
		if errors.Is(err, currentbundle.ErrIntegrity) {
			return r.fail("a render changed while it was read", ExitIntegrity)
		}
		// An empty second render must not read as no second render.
		if err != nil || len(raw) == 0 {
			return r.fail("a render file failed admission", ExitUsage)
		}
		sum := sha256.Sum256(raw)
		streams[i], digests[i] = raw, "sha256:"+hex.EncodeToString(sum[:])
	}
	result, err := fixedfields.Compare(fixedfields.Input{Old: streams[0], OldAgain: streams[1], New: streams[2], Target: *target, RenderedFor: *renderedFor})
	if err != nil {
		return r.fail(err.Error(), ExitUsage)
	}
	decision, code := "UNKNOWN", ExitUnknown
	if len(result.Findings) > 0 {
		decision, code = "BLOCKED", ExitBlocked
	}
	report := chartFieldsReport{
		SchemaVersion: chartFieldsSchema, Decision: decision, WholeUpgrade: "UNKNOWN",
		TargetKubernetes: *target, Condition: chartFieldsCondition,
		Inputs: chartFieldsDigests{Old: digests[0], OldAgain: digests[1], New: digests[2]},
		Result: listed(result),
	}
	if *format == "json" {
		if err := json.NewEncoder(r.stdout).Encode(report); err != nil {
			return ExitIntegrity
		}
		return code
	}
	writeChartFieldsHuman(r.stdout, report)
	return code
}

// listed makes every list of a result a list in JSON, never null.
func listed(result fixedfields.Result) fixedfields.Result {
	result.Checked = append([]fixedfields.Object{}, result.Checked...)
	result.NoFixedField = append([]fixedfields.Unfixed{}, result.NoFixedField...)
	result.Findings = append([]fixedfields.Finding{}, result.Findings...)
	result.NotCovered = append([]fixedfields.Object{}, result.NotCovered...)
	result.NotChecked = append([]fixedfields.Gap{}, result.NotChecked...)
	result.LeftOut = append([]fixedfields.Gap{}, result.LeftOut...)
	result.Added = append([]fixedfields.Object{}, result.Added...)
	result.Removed = append([]fixedfields.Object{}, result.Removed...)
	return result
}

// shown quotes text from a render that holds anything a terminal would act on.
func shown(text string) string {
	if quoted := strconv.QuoteToASCII(text); quoted != `"`+text+`"` {
		return quoted
	}
	return text
}

func shownObject(o fixedfields.Object) string {
	if o.Kind == "" {
		return ""
	}
	name := shown(o.Name)
	if o.Namespace != "" {
		name = shown(o.Namespace) + "/" + name
	}
	return shown(o.Kind) + " " + shown(o.APIVersion) + " " + name
}

func writeChartFieldsHuman(w io.Writer, report chartFieldsReport) {
	result := report.Result
	headline := "no changed fixed field found among the fields compared"
	if len(result.Findings) > 0 {
		headline = fmt.Sprintf("%d field(s) differ that may not change", len(result.Findings))
	}
	fmt.Fprintf(w, "chart fields, Kubernetes %s: %s (%s)\nWhole upgrade: not proven.\n", report.TargetKubernetes, report.Decision, headline)
	for _, f := range result.Findings {
		fmt.Fprintf(w, "blocker: %s: %s (rule %s); old line %d, new line %d; refused by %s:%s at %s (%s)\n",
			shownObject(f.Object), shown(f.Path), f.Rule, f.Old.Line, f.New.Line, f.Evidence.File, f.Evidence.Line, f.Evidence.Tag, f.Evidence.Commit)
	}
	if len(result.Findings) > 0 {
		fmt.Fprintf(w, "note: %s.\n", report.Condition)
	}
	for _, o := range result.NotCovered {
		fmt.Fprintf(w, "not covered (custom resource): %s\n", shownObject(o))
	}
	gap := func(label string, g fixedfields.Gap) {
		line := label + ": " + string(g.Reason)
		if object := shownObject(g.Object); object != "" {
			line += " " + object
		}
		if g.Path != "" {
			line += " " + shown(g.Path)
		}
		if g.Side != "" {
			line += fmt.Sprintf(" (%s render, document %d)", g.Side, g.Document+1)
		}
		fmt.Fprintln(w, line)
	}
	for _, g := range result.NotChecked {
		gap("not checked", g)
	}
	for _, g := range result.LeftOut {
		gap("left out", g)
	}
	for _, o := range result.Added {
		fmt.Fprintf(w, "added: %s\n", shownObject(o))
	}
	for _, o := range result.Removed {
		fmt.Fprintf(w, "removed: %s\n", shownObject(o))
	}
	fmt.Fprintf(w, "compared objects: %d\n", len(result.Checked))
}
