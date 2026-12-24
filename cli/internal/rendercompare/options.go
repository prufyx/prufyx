// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/optionsrecord"
	"github.com/prufyx/prufyx/cli/internal/optionsrecord/shipped"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

// The options check holds each option set on a container against the record of
// the program in the new version, and of the old one. The records are those
// built into the program, or those of the directory the caller names; with no
// record at all it does not run, and "Not checked" says so. It never passes,
// never reads a value of an option or of a variable, and is done only when every
// option of every container of a recorded program is decided and each line was
// read in full. With the built-in records, a container of a program without one
// leaves it not done as well.

const (
	optionsID = "options"
	// recordPlatform is the only platform whose records are used.
	recordPlatform = "linux/amd64"
	directoryStep  = "add the record of that program and release to the --option-records directory, then run again"
	shippedStep    = "check the options of that program by hand against the help or the notes of its release, " +
		"or give your own records with --option-records DIR (they are used instead of the shipped ones)"
)

var environmentName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,253}$`)

// oneContainer is a container of the new render and, when there is one, the
// same container of the old render.
type oneContainer struct {
	object   Object
	name     string
	line     scanrun.OptionLine
	old      *scanrun.OptionLine
	newPlace *Place
	oldPlace *Place
}

// optionRecords are the records the check runs on: those of the directory, or
// else those built into the program. Built-in records that are not accepted stop
// the comparison.
func (c *comparison) optionRecords() ([]*optionsrecord.Record, error) {
	if c.in.OptionRecords != "" {
		set, err := optionsrecord.Load(c.in.OptionRecords)
		if err != nil {
			return nil, refusal("--option-records: " + err.Error())
		}
		c.recordsStep = directoryStep
		return set.Records(), nil
	}
	load := c.in.Shipped
	if load == nil {
		load = shipped.Load
	}
	set, err := load()
	if err != nil {
		return nil, err
	}
	c.shipped, c.recordsStep = set, shippedStep
	return set.Records(), nil
}

// noRecordBuiltIn reports that the built-in records are the ones used and there
// is none.
func (c *comparison) noRecordBuiltIn() bool {
	return c.shipped != nil && len(c.shipped.Records()) == 0
}

// basisOf says what a record that was used rests on.
func (c *comparison) basisOf(record *optionsrecord.Record) string {
	if c.shipped == nil {
		return "from --option-records, not signed, no basis or date stated"
	}
	seen, found := c.shipped.Seen(record)
	if !found {
		return "not signed, no basis or date stated"
	}
	return fmt.Sprintf("shipped with prufyx, not signed, %s on %s (%s) and %s (%s)",
		seen.Basis, seen.First.Platform, seen.First.Date, seen.Second.Platform, seen.Second.Date)
}

// sourceOf names a record as the source of a finding.
func (c *comparison) sourceOf(record *optionsrecord.Record) string {
	basis := "not signed"
	if c.shipped != nil {
		basis = c.basisOf(record)
	}
	return fmt.Sprintf("option record of %s %s (%s), %s", record.Project, record.Release, record.SHA256, basis)
}

// options adds the options check to the report.
func (c *comparison) options(report *Report) error {
	records, err := c.optionRecords()
	if err != nil || c.noRecordBuiltIn() {
		return err
	}
	check := Check{ID: optionsID, Name: "options of the program", Done: true}
	c.unreadReasons(&check, c.old, c.next)
	before, unpairedOld := c.old.byIdentity(isWorkload)
	after, unpairedNew := c.next.byIdentity(isWorkload)
	if unpairedOld || unpairedNew {
		check.notDone("keep one workload of each name in each render, then run again", "a render writes a workload twice or without a name")
	}
	recognised, others := 0, 0
	for _, key := range keys(nil, after) {
		next := after[key]
		if !containersListed(next) {
			check.notDone("give each container a name of its own, then run again", "the containers of %s cannot be listed", c.objectOf(next))
		}
		old, hasOld := before[key]
		for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
			for _, value := range containersOf(next, list) {
				name, _ := value["name"].(string)
				one := oneContainer{object: c.objectOf(next), name: c.private(name), line: scanrun.ContainerOptions(value), newPlace: placeOf(next)}
				if hasOld {
					for _, was := range containersOf(old, list) {
						if was["name"] == value["name"] {
							line := scanrun.ContainerOptions(was)
							one.old, one.oldPlace = &line, placeOf(old)
						}
					}
				}
				if !hasRecords(records, one.line, name) && (one.old == nil || !hasRecords(records, *one.old, name)) {
					others++
					continue
				}
				recognised++
				c.containerOptions(&check, records, one)
			}
		}
	}
	switch {
	case recognised == 0 && c.shipped != nil:
		check.notDone(c.recordsStep, "no container of the new render is of a program with a shipped record")
	case recognised == 0:
		check.notDone(c.recordsStep, "no container of the new render is of a program with a record")
	}
	switch {
	case others > 0 && c.shipped != nil:
		check.notDone(c.recordsStep, "%d container(s) are of no program with a shipped record: their options are not checked", others)
	case others > 0:
		check.Notes = append(check.Notes, strconv.Itoa(others)+" container(s) are of no program with a record: their options are not checked")
	}
	check.State = StateNotDone
	if check.Done {
		check.State = StateDone
		if len(check.Findings) == 0 {
			check.Notes = append(check.Notes, "nothing found for the options set; their values, options that exclude each other and the configuration file are not checked")
		}
	}
	check.Reasons = uniqueInOrder(check.Reasons)
	for index := range check.Findings {
		finding := &check.Findings[index]
		finding.Old, finding.New = c.in.Old.place(finding.Old, c.private), c.in.New.place(finding.New, c.private)
	}
	report.Checks = append(report.Checks, check)
	return nil
}

// optionsNotChecked is the line about options under "Not checked".
func (c *comparison) optionsNotChecked() string {
	if c.noRecordBuiltIn() {
		return "options, their values, defaults and image start settings against a record of each program (this version of prufyx carries no such record; --option-records DIR takes yours)"
	}
	return "values and defaults of options, options that exclude each other, environment variables and image start settings against the program's record"
}

func uniqueInOrder(values []string) []string {
	var out []string
	for _, value := range values {
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out
}

func containersOf(d intake.Document, list string) []map[string]any {
	body := d.Value
	for _, step := range podPath(d) {
		body, _ = body[step].(map[string]any)
	}
	entries, _ := body[list].([]any)
	var out []map[string]any
	for _, entry := range entries {
		if value, ok := entry.(map[string]any); ok {
			out = append(out, value)
		}
	}
	return out
}

// hasRecords reports a container that may run a recorded program: by the digest,
// by the repository or its last part (a mirror), or by the container's name.
// It only decides that the check must answer for the container.
func hasRecords(records []*optionsrecord.Record, line scanrun.OptionLine, name string) bool {
	return slices.ContainsFunc(records, func(r *optionsrecord.Record) bool {
		repository, _ := scanrun.ImageRepository(r.Repository)
		return line.Digest == r.Digest || name == r.Program ||
			line.Repository != "" && (line.Repository == repository || path.Base(line.Repository) == path.Base(repository))
	})
}

// ofImage are the records of the image a line names: the digest when one is
// written, else the same repository and the release as the tag.
func ofImage(records []*optionsrecord.Record, line scanrun.OptionLine) []*optionsrecord.Record {
	var out []*optionsrecord.Record
	for _, r := range records {
		if r.Platform != recordPlatform {
			continue
		}
		if line.Digest != "" {
			if line.Digest == r.Digest {
				out = append(out, r)
			}
			continue
		}
		repository, ok := scanrun.ImageRepository(r.Repository)
		if ok && line.Repository == repository && optionsrecord.Version(r.Project, line.Tag) == optionsrecord.Version(r.Project, r.Release) {
			out = append(out, r)
		}
	}
	return out
}

func mountedOver(line scanrun.OptionLine, file string) bool {
	return slices.ContainsFunc(line.MountPaths, func(at string) bool {
		return file == at || strings.HasPrefix(file, strings.TrimSuffix(at, "/")+"/")
	})
}

// startsProgram reports that the container starts the recorded program itself:
// its command is the program, or the image's entrypoint is the program alone
// and the command is that entrypoint or none is written. A launcher is not the
// program.
func startsProgram(line scanrun.OptionLine, r *optionsrecord.Record) bool {
	entry := ""
	if len(r.Entrypoint) > 0 {
		entry = r.Entrypoint[0]
	}
	if entry != "" && mountedOver(line, entry) || line.Command != "" && mountedOver(line, line.Command) {
		return false
	}
	alone := len(r.Entrypoint) == 1 && path.Base(entry) == r.Program
	if line.Command != "" {
		return line.Command == r.Program || alone && line.Command == entry
	}
	return alone
}

// containerOptions answers for one container of a recorded program.
func (c *comparison) containerOptions(check *Check, records []*optionsrecord.Record, one oneContainer) {
	line := one.line
	where := fmt.Sprintf("%s, container %s", one.object, one.name)
	decided := 0
	defer func() {
		note := fmt.Sprintf("%s: options: %d of %d checked", where, decided, len(line.Options))
		check.Notes = append(check.Notes, note+c.environmentOf(line))
	}()
	notDone := func(next, format string, args ...any) {
		check.notDone(next, "%s: "+format, append([]any{where}, args...)...)
	}
	ofThis := ofImage(records, line)
	if len(ofThis) == 0 {
		if line.Digest != "" {
			notDone(c.recordsStep, "no linux/amd64 record holds the digest this image is pinned to")
		} else {
			notDone(c.recordsStep, "no linux/amd64 record is of this image repository and version tag")
		}
		return
	}
	started := slices.DeleteFunc(slices.Clone(ofThis), func(r *optionsrecord.Record) bool { return !startsProgram(line, r) })
	if len(started) == 0 {
		notDone("run the program itself as the command of the container, or check the options by hand",
			"it is not seen to start a recorded program (a wrapper, another path, or a volume over it)")
		return
	}
	for _, why := range line.Loose {
		notDone("write each option as --name=value in command or args, then run again", "the command line was not read in full: %s", why)
	}
	if line.Command == "" && len(line.Options) == 0 && len(line.Subcommand) == 0 {
		return
	}
	subcommand := strings.Join(line.Subcommand, " ")
	matching := slices.DeleteFunc(slices.Clone(started), func(r *optionsrecord.Record) bool { return r.Subcommand != subcommand })
	if len(matching) != 1 {
		if len(matching) == 0 {
			notDone(c.recordsStep, "no record is of the subcommand the container runs")
		} else {
			next := "keep one record of each image, program and subcommand in the directory, then run again"
			if c.shipped != nil {
				next = c.recordsStep
			}
			notDone(next, "more than one record matches")
		}
		return
	}
	y := matching[0]
	var x *optionsrecord.Record
	if one.old != nil {
		olds := slices.DeleteFunc(ofImage(records, *one.old), func(r *optionsrecord.Record) bool {
			return r.Project != y.Project || r.Program != y.Program || r.Subcommand != y.Subcommand
		})
		if len(olds) == 1 {
			x = olds[0]
		}
	}
	matched := "by digest"
	if line.Digest == "" {
		matched = "by tag only: this holds for the image published as " + y.Release
	}
	check.Notes = append(check.Notes, fmt.Sprintf("%s: %s %s, record %s (%s, %s), image matched %s",
		where, y.Project, y.Release, y.SHA256, recordPlatform, c.basisOf(y), matched))
	if x == nil {
		check.Notes = append(check.Notes, where+": no record of the old version's program: nothing here can be BLOCKED")
	} else {
		check.Notes = append(check.Notes, fmt.Sprintf("%s: old version: %s %s, record %s (%s, %s)",
			where, x.Project, x.Release, x.SHA256, recordPlatform, c.basisOf(x)))
	}
	seen := map[string]bool{}
	// ended is set once the program may have stopped reading options: what
	// follows never blocks and is not decided.
	ended := false
	for _, option := range line.Options {
		ended = ended || option.AfterStray
		if c.oneOption(check, where, one, option, x, y, ended, seen) {
			decided++
		}
		// The word after an option ends them unless the new program is known to
		// take it as the value of that option.
		ended = ended || option.Word && (mayBeValue(line, option, x, y) || !takesNextWord(option, y))
	}
}

// mayBeValue reports a word that starts with a dash and may be the value of the
// option written before it.
func mayBeValue(line scanrun.OptionLine, option scanrun.LineOption, x, y *optionsrecord.Record) bool {
	if option.AfterBare < 0 {
		return false
	}
	takes, bare := arity(line.Options[option.AfterBare].Name, x, y)
	return takes || !bare
}

// spellingTaken reports that the record does not leave open whether the program
// takes this many dashes.
func spellingTaken(option scanrun.LineOption, y *optionsrecord.Record) bool {
	if option.Dashes == 1 && len(option.Name) > 1 && !flagIs(y.Forms.OneDash, true) {
		return false
	}
	return option.Dashes != 2 || !flagIs(y.Forms.TwoDashes, false)
}

// takesNextWord reports that the program of y is known to read the next word as
// the value of the option.
func takesNextWord(option scanrun.LineOption, y *optionsrecord.Record) bool {
	a, ok := y.Accepted(option.Name)
	return ok && a.TakesValue != nil && *a.TakesValue && flagIs(y.Forms.SeparateValue, true) && spellingTaken(option, y)
}

// arity is what the records say about an option taking a value: whether one of
// them says it does, and whether one says it does not.
func arity(name string, records ...*optionsrecord.Record) (takes, bare bool) {
	for _, r := range records {
		if r == nil {
			continue
		}
		if a, ok := r.Accepted(name); ok && a.TakesValue != nil {
			takes, bare = takes || *a.TakesValue, bare || !*a.TakesValue
		}
	}
	return takes, bare
}

// known reports that a record holds the name, so that it is no value of the
// user's.
func known(name string, records ...*optionsrecord.Record) bool {
	return slices.ContainsFunc(records, func(r *optionsrecord.Record) bool {
		if r == nil {
			return false
		}
		_, accepted := r.Accepted(name)
		_, refused := r.Refused(name)
		return accepted || refused || r.Deprecated(name)
	})
}

func flagIs(flag *bool, value bool) bool { return flag != nil && *flag == value }

// oneOption answers for one option and reports whether it was decided: accepted
// or refused in the new version. After ended it is never decided.
func (c *comparison) oneOption(check *Check, where string, one oneContainer, option scanrun.LineOption, x, y *optionsrecord.Record, ended bool, seen map[string]bool) bool {
	line := one.line
	const byHand = "write each option as --name=value, then run again, or check it by hand"
	notDone := func(next, format string, args ...any) {
		check.notDone(next, "%s: "+format, append([]any{where}, args...)...)
	}
	// Until the word is known to be an option, it may be a value and is not
	// printed.
	if !optionsrecord.ValidOptionName(option.Name) {
		notDone(byHand, "a word of the line is not an option name")
		return false
	}
	if mayBeValue(line, option, x, y) {
		notDone(byHand, "a word that starts with a dash follows an option written without = and may be its value")
		return false
	}
	name := option.Name
	if option.Dashes == 1 && len(name) > 1 && !flagIs(y.Forms.OneDash, true) {
		notDone(byHand, "an option is written with one dash and the record does not say the program takes that")
		return false
	}
	// A word of the line may be a value, even one that starts with a dash: it is
	// printed only when a record of this program holds it as an option name, and
	// else only its place is given, not even a digest of it.
	held := known(name, x, y)
	said := "an option of command or args"
	switch {
	case held:
		said = "the option " + option.Spelled
	case option.At > 0:
		said = "the option in word " + strconv.Itoa(option.At) + " of command and args"
	}
	if option.Dashes == 2 && flagIs(y.Forms.TwoDashes, false) || option.Equals && flagIs(y.Forms.Equals, false) {
		notDone(byHand, "the record says the program does not take the spelling of %s", said)
		return false
	}
	if option.Word && !takesNextWord(option, y) {
		notDone(byHand, "the command line was not read in full: the word after %s may not be its value", said)
	}
	if ended {
		notDone(byHand, "not done for %s: a word before it is not known to be a value, and the program may stop reading options there", said)
	}
	_, decided := y.Accepted(name)
	newName, refused := y.Refused(name)
	if !decided && !refused && flagIs(y.Forms.NoPrefix, true) {
		if base, found := strings.CutPrefix(name, "no-"); found {
			a, ok := y.Accepted(base)
			decided = ok && a.TakesValue != nil && !*a.TakesValue
		}
	}
	if seen[name] {
		return !ended && (decided || refused)
	}
	seen[name] = true
	// Only a name a record holds is refused or deprecated: it may be printed.
	shown := option.Spelled
	field := fmt.Sprintf("container %s, option %s", one.name, shown)
	source := c.sourceOf(y)
	finding := func(blocked bool, message, action string) {
		check.Findings = append(check.Findings, Finding{Blocked: blocked, Object: one.object, Field: field,
			Message: message, Old: one.oldPlace, New: one.newPlace, Source: source, Action: action})
	}
	switch {
	case refused:
		takeOut := "take " + shown + " out of the command or args of this container; no new name is known; render and run again"
		if newName != "" {
			takeOut = "write " + strings.Repeat("-", option.Dashes) + newName + " instead of " + shown + ", check its value, render and run again"
		}
		was := false
		if x != nil {
			_, was = x.Accepted(name)
		}
		switch {
		case ended:
			finding(false, fmt.Sprintf("%s %s does not take this option, but it may never be read: a word before it may end the options", y.Project, y.Release),
				"check how the program reads this line; "+takeOut)
		case was:
			// A BLOCKED rests on both records.
			source += "; the old version: " + c.sourceOf(x)
			finding(true, fmt.Sprintf("%s %s does not start with this option; %s, the old version, takes it", y.Project, y.Release, x.Release), takeOut)
		default:
			finding(false, fmt.Sprintf("%s %s does not start with this option, and the old version is not known to take it: is --old the version you run?", y.Project, y.Release),
				"check which version you run; "+takeOut)
		}
		return !ended
	case y.Deprecated(name):
		finding(false, fmt.Sprintf("%s %s marks this option as deprecated", y.Project, y.Release), "plan to stop setting "+shown)
	}
	if !decided {
		notDone(byHandStep(y), "not done for %s: the record of %s %s has it neither as accepted nor as refused", said, y.Project, y.Release)
	}
	return decided && !ended
}

// byHandStep is the next step for a name no record decides. No command is
// given: none that starts the image has been seen to work.
func byHandStep(y *optionsrecord.Record) string {
	return "check that option by hand: see whether the help or the notes of " + y.Project + " " + y.Release + " list it"
}

// environmentOf words the variables of a container, by name only. They are
// never counted with the options.
func (c *comparison) environmentOf(line scanrun.OptionLine) string {
	named := func(names []string) []string {
		var out []string
		for _, name := range names {
			switch {
			case !environmentName.MatchString(name):
				out = append(out, "(a name that cannot be shown)")
			default:
				out = append(out, c.private(name))
			}
		}
		return out
	}
	out := ""
	if len(line.Env) > 0 {
		out += fmt.Sprintf(". Environment variables: %d set, NOT checked: %s", len(line.Env), strings.Join(named(line.Env), ", "))
	}
	if len(line.EnvFrom) > 0 {
		out += ". Environment variables: all of " + strings.Join(named(line.EnvFrom), ", ") + ", not read"
	}
	return out
}
