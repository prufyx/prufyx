// SPDX-License-Identifier: AGPL-3.0-only

// Package updatepr answers an update pull request: it reads, from a unified
// diff alone, which component moves from which version to which, and asks the
// existing scan about that step against the base revision's files.
//
// The diff is untrusted. It is bounded, no path it names is ever opened, and
// whatever cannot be read exactly gives no reading: nothing is guessed.
package updatepr

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// Bounds on the diff.
const (
	MaxDiffBytes = 256 << 10
	maxLineBytes = 4096
	maxFiles     = 100
)

// Source kinds of a step.
const (
	KindHelmDependency = "helm-dependency"
	KindArgoCD         = "argocd-application"
	KindHelmRelease    = "flux-helmrelease"
	KindOCIRepository  = "flux-ocirepository"
	KindImage          = "image"
)

// Step is one version change the diff makes. A chart step has Name and, when
// the diff shows it, Repo, and its versions are chart versions. An image step
// has the image repository in Repo and both references.
type Step struct {
	Kind, Name, Repo, OldRef, Ref, From, To string
}

// Reading is what a diff says. OtherChanges is true when it also changes
// something that is not one of the steps.
type Reading struct {
	Steps        []Step
	OtherChanges bool
}

// Unreadable is a diff that gives no reading. Reason is fixed text: it never
// carries anything from the diff.
type Unreadable struct{ Reason string }

func (u *Unreadable) Error() string { return u.Reason }

func refuse(reason string) error { return &Unreadable{Reason: reason} }

const (
	reasonTooLarge   = "the diff is larger than the reader accepts"
	reasonMalformed  = "the diff is not a unified diff the reader accepts"
	reasonRename     = "the diff renames, copies or changes a binary file"
	reasonVersion    = "a changed version is not of the form X.Y.Z"
	reasonContext    = "a changed version line cannot be tied to one component"
	reasonUnpaired   = "a version line was added or removed, not updated"
	reasonSteps      = "one component has several different version steps"
	reasonNoVersions = "the diff holds no version update the reader knows"
)

var (
	keyRE   = regexp.MustCompile(`^([A-Za-z0-9_./-]+|"[A-Za-z0-9_./-]+"|'[A-Za-z0-9_./-]+'):(?:[ \t]+(.*))?$`)
	hunkRE  = regexp.MustCompile(`^@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@`)
	nameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	imageRE = regexp.MustCompile(`^[a-z0-9][A-Za-z0-9._-]*(:[0-9]{1,5})?(/[a-z0-9._-]+)*$`)
	tagRE   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}(@sha256:[0-9a-f]{64})?$`)
)

// versionKeys are the keys whose change is a version change: each changed one
// must be read, or there is no reading.
var versionKeys = []string{"version", "targetRevision", "tag", "image", "newTag", "digest", "semver"}

// line is one YAML-looking line. indent counts a list dash, and item marks
// the first line of a list item.
type line struct {
	text, key, value string
	indent           int
	item, blank      bool
}

func parseLine(text string) line {
	l := line{text: text}
	rest := strings.TrimLeft(text, " ")
	if strings.TrimSpace(rest) == "" || strings.HasPrefix(rest, "#") {
		l.blank = true
		return l
	}
	l.indent = len(text) - len(rest)
	for strings.HasPrefix(rest, "- ") {
		trimmed := strings.TrimLeft(rest[2:], " ")
		l.indent += len(rest) - len(trimmed)
		rest, l.item = trimmed, true
	}
	m := keyRE.FindStringSubmatch(rest)
	if m == nil {
		return l
	}
	l.key = strings.Trim(m[1], `"'`)
	value := strings.TrimSpace(m[2])
	if strings.HasPrefix(value, "#") {
		value = ""
	} else if i := strings.Index(value, " #"); i >= 0 {
		value = strings.TrimSpace(value[:i])
	}
	if n := len(value); n >= 2 && (value[0] == '"' || value[0] == '\'') && value[n-1] == value[0] {
		value = value[1 : n-1]
	}
	l.value = value
	return l
}

func boundary(l line) bool { return l.text == "---" || strings.HasPrefix(l.text, "--- ") }

// sibling returns the value of key in the mapping that holds side[i], and how
// many lines of that mapping name it.
func sibling(side []line, i int, key string) (string, int) {
	indent, value, count := side[i].indent, "", 0
	take := func(l line) {
		if l.indent == indent && l.key == key {
			value, count = l.value, count+1
		}
	}
	for j := i; j >= 0; j-- {
		if side[j].blank {
			continue
		}
		if boundary(side[j]) || side[j].indent < indent {
			break
		}
		take(side[j])
		if side[j].item && side[j].indent == indent {
			break
		}
	}
	for j := i + 1; j < len(side); j++ {
		if side[j].blank {
			continue
		}
		if boundary(side[j]) || side[j].indent < indent || side[j].item && side[j].indent == indent {
			break
		}
		take(side[j])
	}
	return value, count
}

// parent is the index of the nearest line above with a smaller indent, or -1.
func parent(side []line, i int) int {
	for j := i - 1; j >= 0; j-- {
		if side[j].blank {
			continue
		}
		if boundary(side[j]) {
			break
		}
		if side[j].indent < side[i].indent {
			return j
		}
	}
	return -1
}

func inBlockScalar(side []line, i int) bool {
	for j := parent(side, i); j >= 0; j = parent(side, j) {
		if strings.HasPrefix(side[j].value, "|") || strings.HasPrefix(side[j].value, ">") {
			return true
		}
	}
	return false
}

// same returns the value of key beside the changed line when both sides name
// it exactly once with the same value.
func same(oldSide []line, i int, newSide []line, j int, key string) (string, bool) {
	a, n := sibling(oldSide, i, key)
	b, m := sibling(newSide, j, key)
	return a, n == 1 && m == 1 && a == b && a != ""
}

func versions(from, to string) (string, string, error) {
	a, okA := chartidentity.NormalizeVersion(from)
	b, okB := chartidentity.NormalizeVersion(to)
	if !okA || !okB {
		return "", "", refuse(reasonVersion)
	}
	return a, b, nil
}

func chartStep(kind, name, repo, from, to string) (Step, error) {
	if !nameRE.MatchString(name) {
		return Step{}, refuse(reasonContext)
	}
	if repo != "" {
		normal, err := chartidentity.NormalizeRepoURL(repo)
		if err != nil {
			return Step{}, refuse(reasonContext)
		}
		repo = normal
	}
	from, to, err := versions(from, to)
	return Step{Kind: kind, Name: name, Repo: repo, From: from, To: to}, err
}

func imageStep(oldRef, newRef string) (Step, error) {
	split := func(ref string) (string, string, bool) {
		name, digest, pinned := strings.Cut(ref, "@")
		colon := strings.LastIndexByte(name, ':')
		if colon < 0 || colon < strings.LastIndexByte(name, '/') {
			return "", "", false
		}
		repo, tag := name[:colon], name[colon+1:]
		full := tag
		if pinned {
			full += "@" + digest
		}
		return repo, tag, imageRE.MatchString(repo) && tagRE.MatchString(full)
	}
	oldRepo, oldTag, okOld := split(oldRef)
	newRepo, newTag, okNew := split(newRef)
	if !okOld || !okNew {
		return Step{}, refuse(reasonVersion)
	}
	if oldRepo != newRepo {
		return Step{}, refuse(reasonContext)
	}
	from, to, err := versions(oldTag, newTag)
	return Step{Kind: KindImage, Repo: newRepo, OldRef: oldRef, Ref: newRef, From: from, To: to}, err
}

// classify names the step of one updated version line, oldSide[i] to
// newSide[j], of the file base. ok is false for a line that is not a step of
// a component (a chart's own version, a lock file).
func classify(base string, oldSide []line, i int, newSide []line, j int) (Step, bool, error) {
	a, b := oldSide[i], newSide[j]
	if base == "Chart.lock" || base == "Chart.yaml" && a.indent == 0 && !a.item && a.key == "version" {
		return Step{}, false, nil
	}
	none := func(reason string) (Step, bool, error) { return Step{}, false, refuse(reason) }
	if inBlockScalar(oldSide, i) || inBlockScalar(newSide, j) {
		return none(reasonContext)
	}
	var step Step
	var err error
	switch a.key {
	case "version":
		name, okName := same(oldSide, i, newSide, j, "name")
		repo, okRepo := same(oldSide, i, newSide, j, "repository")
		chart, okChart := same(oldSide, i, newSide, j, "chart")
		_, refs := sibling(newSide, j, "sourceRef")
		up := parent(newSide, j)
		switch {
		case base == "Chart.yaml" && okName && okRepo && (up < 0 || newSide[up].key == "dependencies"):
			step, err = chartStep(KindHelmDependency, name, repo, a.value, b.value)
		case base != "Chart.yaml" && okChart && refs == 1:
			step, err = chartStep(KindHelmRelease, chart, "", a.value, b.value)
		default:
			return none(reasonContext)
		}
	case "targetRevision":
		chart, okChart := same(oldSide, i, newSide, j, "chart")
		repo, okRepo := same(oldSide, i, newSide, j, "repoURL")
		if !okChart || !okRepo {
			return none(reasonContext)
		}
		if !strings.Contains(repo, "://") {
			repo = "oci://" + repo // Argo CD names an OCI chart repository without a scheme.
		}
		step, err = chartStep(KindArgoCD, chart, repo, a.value, b.value)
	case "tag":
		// A digest beside the tag pins what runs; the tag then says nothing.
		if digest, n := sibling(newSide, j, "digest"); n > 1 || digest != "" {
			return none(reasonContext)
		}
		if repo, ok := same(oldSide, i, newSide, j, "repository"); ok {
			if _, n := sibling(newSide, j, "registry"); n > 0 {
				registry, okRegistry := same(oldSide, i, newSide, j, "registry")
				if !okRegistry {
					return none(reasonContext)
				}
				repo = registry + "/" + repo
			}
			step, err = imageStep(repo+":"+a.value, repo+":"+b.value)
			break
		}
		upOld, upNew := parent(oldSide, i), parent(newSide, j)
		if upOld < 0 || upNew < 0 || oldSide[upOld].key != "ref" || newSide[upNew].key != "ref" {
			return none(reasonContext)
		}
		url, ok := same(oldSide, upOld, newSide, upNew, "url")
		slash := strings.LastIndexByte(url, '/')
		if !ok || !strings.HasPrefix(url, "oci://") || slash <= len("oci://") {
			return none(reasonContext)
		}
		step, err = chartStep(KindOCIRepository, url[slash+1:], url[:slash], a.value, b.value)
	case "image":
		step, err = imageStep(a.value, b.value)
	default:
		return none(reasonContext)
	}
	return step, err == nil, err
}

// hunk reads the body of one hunk into the reading.
func (r *Reading) hunk(base string, body []string) error {
	var oldSide, newSide []line
	var removed, added []int
	flush := func() error {
		used := make([]bool, len(added))
		for _, i := range removed {
			a, paired := oldSide[i], false
			for n, j := range added {
				b := newSide[j]
				if used[n] || b.key != a.key || b.indent != a.indent || b.item != a.item || a.key == "" {
					continue
				}
				used[n], paired = true, true
				if a.value == b.value || !slices.Contains(versionKeys, a.key) {
					r.OtherChanges = true
					break
				}
				step, ok, err := classify(base, oldSide, i, newSide, j)
				if err != nil {
					return err
				}
				if !ok {
					r.OtherChanges = true
				} else if !slices.Contains(r.Steps, step) {
					r.Steps = append(r.Steps, step)
				}
				break
			}
			if !paired {
				if slices.Contains(versionKeys, a.key) {
					return refuse(reasonUnpaired)
				}
				// Comment and blank lines count too: inside a block scalar
				// they are content, and a hunk cannot show that it is not in one.
				r.OtherChanges = true
			}
		}
		for n, j := range added {
			if used[n] {
				continue
			}
			if slices.Contains(versionKeys, newSide[j].key) {
				return refuse(reasonUnpaired)
			}
			r.OtherChanges = true
		}
		removed, added = nil, nil
		return nil
	}
	// The whole hunk is split into both sides first: a sibling of a changed
	// line may follow it.
	type block struct{ removed, added []int }
	var blocks []block
	var current block
	for _, raw := range body {
		parsed := parseLine(raw[1:])
		switch raw[0] {
		case '-':
			current.removed = append(current.removed, len(oldSide))
			oldSide = append(oldSide, parsed)
		case '+':
			current.added = append(current.added, len(newSide))
			newSide = append(newSide, parsed)
		default:
			blocks, current = append(blocks, current), block{}
			oldSide, newSide = append(oldSide, parsed), append(newSide, parsed)
		}
	}
	for _, b := range append(blocks, current) {
		removed, added = b.removed, b.added
		if err := flush(); err != nil {
			return err
		}
	}
	return nil
}

// Read reads the version steps of a unified diff. Its error is always an
// *Unreadable, and the reading is then empty.
func Read(diff []byte) (Reading, error) {
	reading, err := read(diff)
	if err == nil && len(reading.Steps) == 0 {
		err = refuse(reasonNoVersions)
	}
	if err != nil {
		return Reading{}, err
	}
	for i, a := range reading.Steps {
		for _, b := range reading.Steps[:i] {
			if a.Name == b.Name && a.Repo == b.Repo && (!constraintengine.SameVersion(a.From, b.From) || !constraintengine.SameVersion(a.To, b.To)) {
				return Reading{}, refuse(reasonSteps)
			}
		}
	}
	return reading, nil
}

func read(diff []byte) (Reading, error) {
	var r Reading
	if len(diff) > MaxDiffBytes {
		return r, refuse(reasonTooLarge)
	}
	if !utf8.Valid(diff) || slices.Contains(diff, 0) {
		return r, refuse(reasonMalformed)
	}
	lines := strings.Split(strings.TrimSuffix(string(diff), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
		if len(lines[i]) > maxLineBytes {
			return r, refuse(reasonTooLarge)
		}
	}
	// oldName and newName only classify a file; nothing opens them.
	oldName, newName, files := "", "", 0
	// noHunk is true while a file section has shown no hunk: what such a
	// section changes (a mode, an empty file) is not one of the steps.
	noHunk := false
	for i := 0; i < len(lines); i++ {
		text := lines[i]
		has := func(prefixes ...string) bool {
			return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(text, p) })
		}
		switch {
		case has("diff --git "):
			oldName, newName = "", ""
			r.OtherChanges = r.OtherChanges || noHunk
			noHunk = true
			if files++; files > maxFiles {
				return r, refuse(reasonTooLarge)
			}
			if strings.Contains(text, `"`) {
				return r, refuse(reasonMalformed)
			}
		case has("rename ", "copy ", "Binary files ", "GIT binary patch"):
			return r, refuse(reasonRename)
		case has("--- "):
			// A new pair of names ends a section that had names and no hunk.
			r.OtherChanges = r.OtherChanges || noHunk && newName != ""
			noHunk = true
			oldName, newName = strings.TrimPrefix(text, "--- "), ""
		case has("+++ ") && oldName != "":
			newName = strings.TrimPrefix(text, "+++ ")
		case has("new file mode ", "deleted file mode ", "old mode ", "new mode "):
			// A mode change is never a step, with or without a hunk.
			r.OtherChanges = true
		case has("index ", "similarity index ", "dissimilarity index ", `\ `):
		case has("@@ "):
			m := hunkRE.FindStringSubmatch(text)
			if m == nil || newName == "" {
				return r, refuse(reasonMalformed)
			}
			noHunk = false
			count := func(s string) int {
				if s == "" {
					return 1
				}
				n, err := strconv.Atoi(s)
				if err != nil || n > MaxDiffBytes {
					return -1
				}
				return n
			}
			oldLeft, newLeft := count(m[1]), count(m[2])
			if oldLeft < 0 || newLeft < 0 {
				return r, refuse(reasonMalformed)
			}
			var body []string
			for oldLeft > 0 || newLeft > 0 {
				if i++; i >= len(lines) {
					return r, refuse(reasonMalformed)
				}
				raw := lines[i]
				if raw == "" {
					raw = " "
				}
				switch raw[0] {
				case '-':
					oldLeft--
				case '+':
					newLeft--
				case ' ':
					oldLeft, newLeft = oldLeft-1, newLeft-1
				case '\\':
					continue
				default:
					return r, refuse(reasonMalformed)
				}
				body = append(body, raw)
			}
			if oldLeft != 0 || newLeft != 0 {
				return r, refuse(reasonMalformed)
			}
			base := path.Base(strings.TrimSuffix(newName, "\t"))
			yaml := strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") || base == "Chart.lock"
			// A new or deleted file updates nothing.
			if !yaml || oldName == "/dev/null" || newName == "/dev/null" {
				r.OtherChanges = true
				continue
			}
			if err := r.hunk(base, body); err != nil {
				return r, err
			}
		default:
			return r, refuse(reasonMalformed)
		}
	}
	r.OtherChanges = r.OtherChanges || noHunk
	return r, nil
}
