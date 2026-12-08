// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// validateAddonHop checks an addon-hop claim. Its id is a file name, since
// the record of a decided claim is written as <id>.json.
func validateAddonHop(c Claim) error {
	s := c.Subject
	if !isFileID(c.ID) {
		return fmt.Errorf("id is a file name of at most %d characters: a letter or digit, then letters, digits, '.', '-' and '_'", MaxID)
	}
	// The subject is the union of the members of every kind: an addon-hop
	// claim carries none of another kind.
	if name := otherKindMember(s); name != "" {
		return fmt.Errorf("subject.%s is a member of a claim of another kind", name)
	}
	owner, name, ok := githubName(s.Repo)
	if !isSlug(s.Project) || !ok {
		return errors.New("needs a project slug and repo github.com/<owner>/<name>")
	}
	if s.Component != "pkg:github/"+owner+"/"+name {
		return fmt.Errorf("component %q is not pkg:github/%s/%s, the owner and name of repo", s.Component, owner, name)
	}
	if !isSlug(s.Profile) || !isLabel(s.ReleaseName) || !isLabel(s.Namespace) || s.Release != nil {
		return errors.New("needs a profile slug and release and namespace as DNS-1123 labels")
	}
	control := strings.HasPrefix(c.ID, "control.")
	from, err := hopEnd(s.From)
	if err != nil {
		return fmt.Errorf("from: %v", err)
	}
	if err = from.check("from", control); err != nil {
		return err
	}
	to, err := hopEnd(s.To)
	if err != nil {
		return fmt.Errorf("to: %v", err)
	}
	if err = to.check("to", control); err != nil {
		return err
	}
	if normalizeAppVersion(from.AppVersion) == normalizeAppVersion(to.AppVersion) {
		return errors.New("from and to name the same appVersion")
	}
	if len(s.Values) == 0 || !json.Valid(s.Values) || !bytes.HasPrefix(bytes.TrimSpace(s.Values), []byte("{")) {
		return errors.New("values is one JSON object")
	}
	if _, err := canonicalJSON(s.Values); err != nil {
		return fmt.Errorf("values cannot be digested: %v", err)
	}
	if s.TimeoutSeconds != 0 && (s.TimeoutSeconds < MinHopTimeout || s.TimeoutSeconds > MaxHopTimeout) {
		return fmt.Errorf("timeoutSeconds is %d to %d", MinHopTimeout, MaxHopTimeout)
	}
	if err = checkPredicates(s.Predicates, s.Values); err != nil {
		return err
	}
	if sc := s.SourceCommit; sc != nil && (!commitRef.MatchString(sc.From) || !commitRef.MatchString(sc.To)) {
		return errors.New("sourceCommit is two full lowercase hex commits")
	}
	seed, err := seedHeads(s.Seed)
	if err != nil {
		return err
	}
	if len(seed) > MaxSeedObjects {
		return fmt.Errorf("seed holds at most %d objects", MaxSeedObjects)
	}
	seen := map[string]bool{}
	for i := range seed {
		if err = seed[i].check(); err != nil {
			return fmt.Errorf("seed %d: %v", i, err)
		}
		if holdsMember(s.Seed[i], "data", "stringData") {
			return fmt.Errorf("seed %d holds a member named data or stringData: a seed carries no data that could be a credential", i)
		}
		// One object is seeded once: an after-seed of the same identity
		// would exist already, and a second before-seed is a repetition.
		namespace, name := s.Namespace, ""
		if seed[i].Metadata != nil {
			name = seed[i].Metadata.Name
			if seed[i].Metadata.Namespace != "" {
				namespace = seed[i].Metadata.Namespace
			}
		}
		key := seed[i].APIVersion + "\x00" + seed[i].Kind + "\x00" + namespace + "\x00" + name
		if seen[key] {
			return fmt.Errorf("seed %d names an object an earlier seed names already: %s %s %s", i, seed[i].Kind, name, namespace)
		}
		seen[key] = true
	}
	for i, p := range s.Probes {
		if err = checkProbe(p, s.Namespace, seed); err != nil {
			return fmt.Errorf("probe %d: %v", i, err)
		}
	}
	switch c.Expect {
	case ExpectHopBlocked:
		if !hopBlockers[s.Blocker] {
			return fmt.Errorf("needs blocker: one of %s, %s, %s, %s", BlockerHelmRejected, BlockerApplyRejected, BlockerCrashLoop, BlockerProbeRejected)
		}
	case ExpectHopReady:
		if s.Blocker != "" {
			return errors.New("blocker goes with expect blocked")
		}
	default:
		return fmt.Errorf("expect is %s or %s", ExpectHopReady, ExpectHopBlocked)
	}
	// The claim digests as a whole: a member the canonical form refuses
	// would make the claim another claim to the run.
	if claimDigest(c) == "" {
		return errors.New("the claim cannot be digested as a whole: a member holds text, a number or a member name the canonical form refuses")
	}
	return nil
}

// otherKindMember names the first member of the subject that belongs to a
// claim of another kind, or "".
func otherKindMember(s Subject) string {
	switch {
	case s.Line != "":
		return "line"
	case s.Group != "":
		return "group"
	case s.Version != "":
		return "version"
	case s.Kind != "":
		return "kind"
	case s.RuleID != "":
		return "ruleId"
	case s.Release != nil:
		return "release"
	case s.CRD != "":
		return "crd"
	case s.Served != nil:
		return "served"
	case s.Storage != nil:
		return "storage"
	case s.Path != "":
		return "path"
	case s.Change != "":
		return "change"
	case len(s.Value) > 0:
		return "value"
	}
	return ""
}

// checkPredicates requires every predicate to name a member or an element
// of values whose value is JSON-equal to the predicate's.
func checkPredicates(predicates []HopPredicate, values json.RawMessage) error {
	if len(predicates) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(values))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return fmt.Errorf("values: %v", err)
	}
	for i, p := range predicates {
		if err := checkPredicate(p, decoded); err != nil {
			return fmt.Errorf("predicate %d: %v", i, err)
		}
	}
	return nil
}

// checkPredicate checks one predicate against the decoded values.
func checkPredicate(p HopPredicate, values any) error {
	if !strings.HasPrefix(p.Pointer, "/") {
		return fmt.Errorf("pointer %q is a JSON pointer into values, starting with /", p.Pointer)
	}
	got, ok := valueAt(values, p.Pointer)
	if !ok {
		return fmt.Errorf("pointer %q names no member or element of values", p.Pointer)
	}
	if len(p.Value) == 0 || !json.Valid(p.Value) {
		return errors.New("value is one JSON value")
	}
	if bytes.Equal(bytes.TrimSpace(p.Value), []byte("null")) {
		return errors.New("value is not null")
	}
	dec := json.NewDecoder(bytes.NewReader(p.Value))
	dec.UseNumber()
	var want any
	if err := dec.Decode(&want); err != nil {
		return errors.New("value is one JSON value")
	}
	if !jsonEqual(got, want) {
		return fmt.Errorf("the value at %s is not JSON-equal to the predicate's value", p.Pointer)
	}
	return nil
}

// checkProbe checks one probe. A writable probe must name a before-seed:
// the dry run starts from the declared seed manifest, never from the live
// object.
func checkProbe(p HopProbe, namespace string, seed []seedHead) error {
	if p.When != "" && p.When != WhenFrom && p.When != WhenAfter {
		return fmt.Errorf("when %q is from or after", p.When)
	}
	if p.APIVersion == "" || p.Kind == "" || p.Name == "" || (p.Namespace != "" && !isLabel(p.Namespace)) {
		return errors.New("needs apiVersion, kind and name, and a namespace that is a DNS-1123 label when set")
	}
	switch p.Probe {
	case ProbeReadable, ProbeWritable:
		if p.Condition != nil {
			return fmt.Errorf("a %s probe carries no condition", p.Probe)
		}
	case ProbeCondition:
		if p.Condition == nil {
			return errors.New("needs condition {type, status, timeoutSeconds}")
		}
		if p.Condition.Type == "" || (p.Condition.Status != ConditionTrue && p.Condition.Status != ConditionFalse) {
			return fmt.Errorf("condition needs a type and status %s or %s", ConditionTrue, ConditionFalse)
		}
		if p.Condition.TimeoutSeconds < MinConditionTimeout || p.Condition.TimeoutSeconds > MaxConditionTimeout {
			return fmt.Errorf("condition timeoutSeconds is %d to %d", MinConditionTimeout, MaxConditionTimeout)
		}
	default:
		return fmt.Errorf("probe %q is %s, %s or %s", p.Probe, ProbeReadable, ProbeWritable, ProbeCondition)
	}
	if p.Probe != ProbeWritable {
		return nil
	}
	ns := p.Namespace
	if ns == "" {
		ns = namespace
	}
	for _, h := range seed {
		seedNS := h.Metadata.Namespace
		if seedNS == "" {
			seedNS = namespace
		}
		if !h.After && h.APIVersion == p.APIVersion && h.Kind == p.Kind && h.Metadata.Name == p.Name && seedNS == ns {
			return nil
		}
	}
	return errors.New("a writable probe names a before-seed: the dry run starts from the declared seed manifest, never from the live object")
}

// controlSpec is one hop control: its id suffix, what it expects, the
// blocker a blocked control names, the appVersion of its to release,
// whether its after-seed is the object the server refuses, and whether it
// names a probe at to, which a decision on ready needs.
type controlSpec struct {
	// id completes control.addon-hop.
	id string
	// control is true, false or undetermined.
	control string
	// blocker of a blocked control; "" for one that expects ready.
	blocker string
	// to is the appVersion of the to release.
	to string
	// afterSeed marks the control whose after-seed the server refuses.
	afterSeed bool
	// toProbe marks a control that names a readable probe at to.
	toProbe bool
}

// hopControlSpecs are the eight controls of the add-on upgrade hop kind:
// one per class the harness can tell apart, one that expects an
// undetermined claim, and two that expect a blocked claim and come ready.
var hopControlSpecs = []controlSpec{
	{"ready", ControlTrue, "", "0.2.0", false, true},
	{"helm-rejected", ControlTrue, BlockerHelmRejected, "0.3.0", false, false},
	{"apply-rejected", ControlTrue, BlockerApplyRejected, "0.4.0", false, false},
	{"crash-loop", ControlTrue, BlockerCrashLoop, "0.5.0", false, false},
	{"probe-rejected", ControlTrue, BlockerProbeRejected, "0.6.0", true, false},
	{"webhook-unavailable", ControlUndetermined, "", "0.7.0", false, false},
	{"not-helm-rejected", ControlFalse, BlockerHelmRejected, "0.8.0", false, true},
	{"not-crash-loop", ControlFalse, BlockerCrashLoop, "0.9.0", false, true},
}

// addonHopControls are the controls of the add-on upgrade hop kind. They
// are made here, not read from controls.json, and join every v4 claims file
// that holds an addon-hop claim. One control per class the harness can
// tell apart: a hop that must come ready, one per deterministic blocker,
// one that ends undetermined, and two that must not see their blocker. The
// charts they name are carried by the tool; how a run installs them is
// decided with the subcommand that runs hops.
func addonHopControls() []Claim {
	evidence := rawObject(map[string]string{"source": "kindval: synthetic control; the chart is carried by the tool"})
	controls := make([]Claim, 0, len(hopControlSpecs))
	for _, spec := range hopControlSpecs {
		subject := Subject{}
		subject.Project, subject.Repo, subject.Component, subject.Profile = "control-addon-hop", "github.com/prufyx/prufyx", "pkg:github/prufyx/prufyx", "default"
		subject.From = rawObject(HopEnd{Chart: HopChart{Repository: embeddedChartRepository, Name: "kindval-control", Version: "0.1.0"}, AppVersion: "0.1.0"})
		subject.To = rawObject(HopEnd{Chart: HopChart{Repository: embeddedChartRepository, Name: "kindval-control", Version: spec.to}, AppVersion: spec.to})
		subject.ReleaseName, subject.Namespace, subject.Values = "kindval-control", "kindval-control", json.RawMessage(`{}`)
		if spec.afterSeed {
			subject.Seed = []json.RawMessage{json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"kindval-control-after"}}`)}
		}
		if spec.toProbe {
			subject.Probes = []HopProbe{{Probe: ProbeReadable, APIVersion: "v1", Kind: "Service", Name: "kindval-control"}}
		}
		expect := ExpectHopReady
		if spec.blocker != "" {
			expect, subject.Blocker = ExpectHopBlocked, spec.blocker
		}
		controls = append(controls, Claim{ID: "control.addon-hop." + spec.id, Kind: KindAddonHop, Subject: subject, Expect: expect, Control: spec.control, Evidence: evidence})
	}
	return controls
}

// reviewedControls is every control a claims file of these lines and kinds
// must hold: the reviewed entries of controls.json expanded for the lines
// and, for a file with an addon-hop claim, the hop controls made in code,
// in id order.
func reviewedControls(entries []controlEntry, lines []string, kinds map[string]bool) []Claim {
	out := ExpandControls(entries, lines, kinds)
	if kinds[KindAddonHop] {
		out = append(out, addonHopControls()...)
		sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	}
	return out
}
