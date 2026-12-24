// SPDX-License-Identifier: AGPL-3.0-only

// Package seenrecord reads records of what was seen on a test cluster and
// makes the words that would be printed for them. A record is an observation:
// never a verdict, never a PASS, never a BLOCKED. No command imports this
// package.
//
// The reader is closed: a member it does not know, a missing one, a word it
// does not know or a text outside its form refuses the whole record. It does
// not say who made a record; that is for whatever carries the records.
package seenrecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// ErrRefused reports a record that is not exactly of the known form.
var ErrRefused = errors.New("seen record refused")

const (
	schema     = "prufyx.io/kind-seen/v1"
	fileMax    = 64 << 10
	filesMax   = 20000
	messageMax = 300
	proofMax   = 32
	objectsMax = 64
	timeForm   = "2006-01-02T15:04:05Z"
)

// The members are all the record has. None is omitted when it is written back,
// except inside the two members that have more than one shape.
type wire struct {
	Schema             string     `json:"schema"`
	Component          component  `json:"component"`
	From               release    `json:"from"`
	To                 release    `json:"to"`
	Seen               string     `json:"seen"`
	Kubernetes         string     `json:"kubernetes"`
	StepScript         *string    `json:"stepScript"`
	Key                *string    `json:"key"`
	Values             string     `json:"values"`
	DefinitionsApplied *applied   `json:"definitionsApplied"`
	DefinitionsBy      *string    `json:"definitionsBy"`
	BeforeUpgrade      *before    `json:"beforeUpgrade"`
	Variant            *string    `json:"variant"`
	ObjectsCreated     string     `json:"objectsCreated"`
	Pods               string     `json:"pods"`
	Result             *string    `json:"result"`
	Message            *string    `json:"message"`
	Object             []object   `json:"object"`
	ObjectListComplete bool       `json:"objectListComplete"`
	AppliesWhen        *condition `json:"appliesWhen"`
	// Action has to be null: nobody's sentence is printed from a record yet.
	Action *struct{} `json:"action"`
	Proof  []proof   `json:"proof"`
	Status string    `json:"status"`
}

type component struct {
	Project string `json:"project"`
	Repo    string `json:"repo"`
}

type release struct {
	Version string `json:"version"`
	Source  source `json:"source"`
	Digest  string `json:"digest"`
}

type source struct {
	ChartRepository string `json:"chartRepository,omitempty"`
	ChartName       string `json:"chartName,omitempty"`
	ChartVersion    string `json:"chartVersion,omitempty"`
	ManifestURL     string `json:"manifestUrl,omitempty"`
	ChartArchive    string `json:"chartArchive,omitempty"`
}

type applied struct {
	When   string        `json:"when"`
	Source string        `json:"source"`
	Files  []appliedFile `json:"files"`
}

type appliedFile struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type before struct {
	Source string `json:"source"`
}

type object struct {
	Kind    string  `json:"kind"`
	Name    string  `json:"name"`
	Version *string `json:"version"`
}

type condition struct {
	When        string       `json:"when"`
	Holds       []held       `json:"holds,omitempty"`
	Unless      string       `json:"unless,omitempty"`
	Definitions []definition `json:"definitions,omitempty"`
}

type held struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

type definition struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type proof struct {
	Machine      string `json:"machine"`
	PinnedCommit string `json:"pinnedCommit"`
	Cluster      string `json:"cluster"`
	Started      string `json:"started"`
	Finished     string `json:"finished"`
	RunLog       string `json:"runLog"`
	VerdictLog   string `json:"verdictLog"`
}

var (
	versionForm    = regexp.MustCompile(`^v?\d{1,9}(\.\d{1,9}){1,3}([-+][0-9A-Za-z.+-]{1,64})?$`)
	digestForm     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hexForm        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitForm     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	projectForm    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	repoForm       = regexp.MustCompile(`^github\.com/[0-9A-Za-z_.-]{1,100}/[0-9A-Za-z_.-]{1,100}$`)
	addressForm    = regexp.MustCompile(`^(https|oci)://[A-Za-z0-9._~/%+:-]{1,500}$`)
	chartForm      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,100}$`)
	kubernetesForm = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}$`)
	timeShape      = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
	kindForm       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,62}$`)
	nameForm       = regexp.MustCompile(`^[a-z0-9]([a-z0-9._:-]{0,251}[a-z0-9])?$`)
	apiVersionForm = regexp.MustCompile(`^[a-z0-9.-]{1,253}/v[0-9a-z]{1,20}$`)
	servedForm     = regexp.MustCompile(`^v[0-9a-z]{1,20}$`)
	// what only the machine that ran a step knows
	localForm = regexp.MustCompile(`(^|[^0-9A-Za-z_.])/(home|tmp|var|root|opt|run|etc|Users|private)/|` +
		`kind-upgrade|127\.0\.0\.1|-----BEGIN |eyJ[A-Za-z0-9_-]{8,}\.`)
)

// Record is one record that passed Parse. Only Parse makes one that says
// anything.
type Record struct{ w wire }

// Parse returns the record of data, or ErrRefused.
func Parse(data []byte) (Record, error) {
	w, err := read(data)
	if err != nil {
		return Record{}, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	return Record{w: w}, nil
}

// ParseSet returns every record, or ErrRefused when any one is refused.
func ParseSet(files ...[]byte) ([]Record, error) {
	if len(files) > filesMax {
		return nil, fmt.Errorf("%w: too many records", ErrRefused)
	}
	records := make([]Record, 0, len(files))
	for _, data := range files {
		record, err := Parse(data)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func read(data []byte) (wire, error) {
	var w wire
	if len(data) > fileMax {
		return w, errors.New("too large")
	}
	if err := strictjson.Decode(data, &w); err != nil {
		return w, err
	}
	if err := exactMembers(data, w); err != nil {
		return w, err
	}
	return w, check(w)
}

// exactMembers refuses what decoding into a struct lets through: a member that
// is missing, one spelled in other letter case, a null or an empty value where
// none belongs. Written back, the record has to say what was read. Every text
// has to be printable.
func exactMembers(data []byte, w wire) error {
	back, err := json.Marshal(w)
	if err != nil {
		return err
	}
	var given, written any
	for _, one := range []struct {
		data []byte
		into *any
	}{{data, &given}, {back, &written}} {
		decoder := json.NewDecoder(bytes.NewReader(one.data))
		decoder.UseNumber()
		if err := decoder.Decode(one.into); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(given, written) {
		return errors.New("other members than the form has")
	}
	return texts(given)
}

func texts(value any) error {
	switch v := value.(type) {
	case string:
		for _, r := range v {
			if r == utf8.RuneError || !unicode.IsPrint(r) {
				return errors.New("a text holds a character that is not printed")
			}
		}
		if localForm.MatchString(v) {
			return errors.New("a text names something of the machine that ran it")
		}
	case []any:
		for _, one := range v {
			if err := texts(one); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, one := range v {
			if err := texts(one); err != nil {
				return err
			}
		}
	}
	return nil
}

// checker keeps the first thing found wrong.
type checker struct{ err error }

func (c *checker) need(holds bool, what string) {
	if !holds && c.err == nil {
		c.err = errors.New(what)
	}
}

func (c *checker) form(value string, form *regexp.Regexp, longest int, what string) {
	c.need(len(value) <= longest && form.MatchString(value), what+" has an unknown form")
}

func (c *checker) line(value *string, longest int, what string) {
	if value != nil {
		c.need(*value != "" && utf8.RuneCountInString(*value) <= longest, what+" is not one bounded line")
	}
}

func check(w wire) error {
	c := &checker{}
	c.need(w.Schema == schema, "unknown schema")
	c.form(w.Component.Project, projectForm, 64, "component.project")
	c.form(w.Component.Repo, repoForm, 600, "component.repo")
	c.release(w.From, "from")
	c.release(w.To, "to")
	c.form(w.Kubernetes, kubernetesForm, 20, "kubernetes")
	c.need(w.Values == "default", "not a step with default values")
	c.need(w.ObjectsCreated == "no", "not a step without objects")
	c.need(w.Action == nil, "an action is not read")
	if a := w.DefinitionsApplied; a != nil {
		c.need(a.When == "before" || a.When == "after", "definitionsApplied.when is unknown")
		c.form(a.Source, addressForm, 600, "definitionsApplied.source")
		c.need(a.Files != nil && len(a.Files) <= 100, "definitionsApplied.files is not a bounded list")
		for _, file := range a.Files {
			c.form(file.URL, addressForm, 600, "definitionsApplied.files.url")
			c.form(file.SHA256, digestForm, 71, "definitionsApplied.files.sha256")
		}
	}
	c.line(w.DefinitionsBy, 400, "definitionsBy")
	c.line(w.Variant, 200, "variant")
	if w.BeforeUpgrade != nil {
		c.form(w.BeforeUpgrade.Source, addressForm, 600, "beforeUpgrade.source")
	}
	c.need(w.Variant == nil || w.BeforeUpgrade != nil, "a variant without its documented step")
	c.proof(w)
	switch w.Status {
	case "disputed", "withdrawn", "in-doubt":
		c.need(w.Result == nil && w.Message == nil && w.Object != nil && len(w.Object) == 0 && !w.ObjectListComplete &&
			w.AppliesWhen == nil && w.StepScript == nil && w.Key == nil && w.Pods == "unknown",
			"an entry that claims nothing has a claim")
	case "seen", "one-run":
		c.claim(w)
	default:
		c.need(false, "unknown status")
	}
	return c.err
}

func (c *checker) release(r release, what string) {
	c.form(r.Version, versionForm, 100, what+".version")
	c.form(r.Digest, digestForm, 71, what+".digest")
	s := r.Source
	var address string
	switch {
	case s.ManifestURL == "" && s.ChartArchive == "":
		address = s.ChartRepository
		c.form(s.ChartName, chartForm, 101, what+".source.chartName")
		c.form(s.ChartVersion, versionForm, 100, what+".source.chartVersion")
	case s == source{ManifestURL: s.ManifestURL}:
		address = s.ManifestURL
	case s == source{ChartArchive: s.ChartArchive}:
		address = s.ChartArchive
	default:
		c.need(false, what+".source has an unknown form")
	}
	c.form(address, addressForm, 600, what+".source")
	c.need(!invalidHost.MatchString(address), what+".source is no real address")
}

var invalidHost = regexp.MustCompile(`\.invalid`)

// proof holds the rule of two runs: a record is seen only with a run of each of
// two machines that wrote logs of their own.
func (c *checker) proof(w wire) {
	c.need(len(w.Proof) >= 1 && len(w.Proof) <= proofMax, "proof is not a bounded list")
	runs := map[[3]string]bool{}
	latest := ""
	twice := false
	for i, p := range w.Proof {
		c.need(p.Machine == "lane-1" || p.Machine == "lane-2", "proof.machine is not a known label")
		c.form(p.PinnedCommit, commitForm, 40, "proof.pinnedCommit")
		c.need(p.Cluster == "shared" || p.Cluster == "alone" || p.Cluster == "unknown", "proof.cluster is unknown")
		for _, at := range []string{p.Started, p.Finished} {
			_, err := time.Parse(timeForm, at)
			c.need(timeShape.MatchString(at) && err == nil, "proof has no time")
		}
		c.form(p.RunLog, digestForm, 71, "proof.runLog")
		c.form(p.VerdictLog, digestForm, 71, "proof.verdictLog")
		run := [3]string{p.Started, p.RunLog, p.VerdictLog}
		c.need(!runs[run], "a run is named twice")
		runs[run] = true
		c.need(i == 0 || !runBefore(p, w.Proof[i-1]), "the runs are out of order")
		latest = max(latest, p.Finished)
		for _, other := range w.Proof[:i] {
			twice = twice || other.Machine != p.Machine && other.RunLog != p.RunLog
		}
	}
	c.need(len(latest) >= 10 && w.Seen == latest[:min(10, len(latest))], "seen is not the latest run's date")
	c.need(w.Status != "seen" || twice, "seen without two runs of two machines")
	c.need(w.Status != "one-run" || !twice, "two machines ran it")
}

func runBefore(a, b proof) bool {
	for _, pair := range [][2]string{{a.Finished, b.Finished}, {a.Started, b.Started}, {a.Machine, b.Machine},
		{a.RunLog, b.RunLog}} {
		if pair[0] != pair[1] {
			return pair[0] < pair[1]
		}
	}
	return false
}

func (c *checker) claim(w wire) {
	if w.StepScript == nil || w.Key == nil || w.Result == nil || w.AppliesWhen == nil || w.Object == nil {
		c.need(false, "a claim with a part missing")
		return
	}
	c.form(*w.StepScript, hexForm, 64, "stepScript")
	c.form(*w.Key, hexForm, 64, "key")
	c.need(w.Pods == "ran" || w.Pods == "none" || w.Pods == "unknown", "pods is unknown")
	result := *w.Result
	switch result {
	case "apply-refused":
		c.need(w.Message != nil, "a refusal without the server's words")
	case "not-ready":
	case "version-not-served":
		c.need(w.Message == nil, "this result carries no message")
		c.need(len(w.Object) > 0, "no object is named")
	case "install-ok":
		c.need(w.Message == nil, "this result carries no message")
		c.need(w.Pods == "ran", "accepted without pods seen to run")
	default:
		c.need(false, "unknown result")
	}
	c.line(w.Message, messageMax, "message")
	c.need(len(w.Object) <= objectsMax, "object is not a bounded list")
	for _, o := range w.Object {
		c.form(o.Kind, kindForm, 63, "object.kind")
		c.form(o.Name, nameForm, 253, "object.name")
		if o.Version != nil {
			c.form(*o.Version, servedForm, 21, "object.version")
		}
		c.need(result == "apply-refused" || result == "version-not-served" || result == "not-ready" && w.Message != nil,
			"this result names no object")
	}
	c.condition(*w.AppliesWhen, result)
}

func (c *checker) condition(when condition, result string) {
	switch when.When {
	case "always":
		c.need(when.Holds == nil && when.Unless == "" && when.Definitions == nil, "appliesWhen has an unknown form")
		c.need(result != "version-not-served", "a version that is not served is shown only for a file that holds it")
	case "file-holds":
		c.need(result == "version-not-served" && when.Unless == "" && when.Definitions == nil,
			"file-holds belongs to version-not-served")
		c.need(len(when.Holds) >= 1 && len(when.Holds) <= objectsMax, "appliesWhen.holds is not a bounded list")
		for _, h := range when.Holds {
			c.form(h.APIVersion, apiVersionForm, 280, "appliesWhen.holds.apiVersion")
			c.form(h.Kind, kindForm, 63, "appliesWhen.holds.kind")
		}
	case "unless":
		c.need(when.Unless == "stored-versions-lack" && result == "apply-refused" && when.Holds == nil,
			"appliesWhen has an unknown form")
		c.need(len(when.Definitions) >= 1 && len(when.Definitions) <= objectsMax,
			"appliesWhen.definitions is not a bounded list")
		for _, d := range when.Definitions {
			c.form(d.Name, nameForm, 253, "appliesWhen.definitions.name")
			c.form(d.Version, servedForm, 21, "appliesWhen.definitions.version")
		}
	default:
		c.need(false, "appliesWhen has an unknown form")
	}
}
