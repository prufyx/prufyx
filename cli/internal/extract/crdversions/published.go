// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/chartapisurface"
)

// Published artifacts.
//
// A target may name, per release, the artifacts its project publishes for
// installing that release. Extractor.PublishedStep then answers whether those
// artifacts say which definitions every release of both lines of a step has:
// for each release the artifacts' definitions must be the ones of the release's
// own listed files, so the findings of the full-tree scan have nothing to add
// and are not asked. Anything the artifacts do not settle withholds the step.
// Nothing is rendered or fetched here, and nothing else in this package reads
// a target's published artifacts: no rule, attestation or command changes, and
// no caller of PublishedStep exists yet.

// Kinds of a published artifact.
const (
	ArtifactManifest = "manifest"
	ArtifactChart    = "chart"
)

// maxArtifactsPerRelease bounds the artifacts one release may name.
const maxArtifactsPerRelease = 8

// PublishedRelease is the published artifacts of one release.
type PublishedRelease struct {
	Version   string
	Artifacts []PublishedArtifact
}

// PublishedArtifact is one artifact, pinned by the sha256 of its bytes.
// Chart and ChartVersion are set for a chart and only for a chart.
type PublishedArtifact struct {
	Kind         string `json:"kind"`
	URL          string `json:"url"`
	SHA256       string `json:"sha256"`
	Chart        string `json:"chart,omitempty"`
	ChartVersion string `json:"chartVersion,omitempty"`
}

type publishedJSON struct {
	Version   string              `json:"version"`
	Artifacts []PublishedArtifact `json:"artifacts"`
}

// Reasons a published step is withheld.
const (
	PublishedNotDeclared        = "not-declared"
	PublishedUnsupportedTarget  = "unsupported-target"
	PublishedUnknownStep        = "unknown-step"
	PublishedLineIncomplete     = "line-incomplete"
	PublishedSourceUnread       = "source-unread"
	PublishedArtifactMissing    = "artifact-missing"
	PublishedDigestMismatch     = "digest-mismatch"
	PublishedChartUnreadable    = "chart-unreadable"
	PublishedChartIdentity      = "chart-identity"
	PublishedDependencyMissing  = "dependency-missing"
	PublishedTemplated          = "templated-template"
	PublishedValuesGated        = "values-gated"
	PublishedUndecodable        = "artifact-undecodable"
	PublishedEmbedded           = "embedded-definition"
	PublishedDuplicate          = "duplicate-definition"
	PublishedEmpty              = "artifact-empty"
	PublishedSetDiffers         = "set-differs"
	PublishedCRDWriteGrant      = "definition-write-grant"
	PublishedEscalationGrant    = "escalation-grant"
	PublishedRoleOutside        = "role-outside-artifact"
	PublishedRightsUnread       = "rights-unread"
	PublishedProgramUnread      = "program-unread"
	PublishedDefinitionRemoved  = "definition-removed"
	PublishedServedDroppedPatch = "served-dropped-within-line"
)

// ArtifactSource returns the bytes of the artifact with the given digest.
type ArtifactSource func(sha256 string) ([]byte, error)

// PublishedProof is what one release's artifacts were found to hold.
type PublishedProof struct {
	Version string   `json:"version"`
	Tag     string   `json:"tag"`
	Commit  string   `json:"commit"`
	SHA256  []string `json:"sha256"`
	// CRDs are the release's own inventory, to which the definitions of the
	// artifacts are equal; Foreign names the artifacts' definitions of
	// another project by the reviewed table.
	CRDs    []CRD    `json:"crds"`
	Foreign []string `json:"foreign,omitempty"`
}

// PublishedDecision answers whether the published artifacts decide a step.
// The zero value decides nothing; a withheld decision carries no release.
type PublishedDecision struct {
	Decided  bool             `json:"decided"`
	Reason   string           `json:"reason,omitempty"`
	Detail   string           `json:"detail,omitempty"`
	Releases []PublishedProof `json:"releases,omitempty"`
}

var (
	publishedVersionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,5})$`)
	publishedDigestRE  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// published validates and copies the target file's published artifacts.
func (tj targetJSON) published(t *Target) error {
	if tj.Published == nil {
		return nil
	}
	if len(tj.Published) == 0 {
		return errors.New("empty list: omit the field")
	}
	seen := map[string]bool{}
	for _, r := range tj.Published {
		if !publishedVersionRE.MatchString(r.Version) || seen[r.Version] {
			return fmt.Errorf("version %q is not a release X.Y.Z named once", r.Version)
		}
		seen[r.Version] = true
		if len(r.Artifacts) == 0 || len(r.Artifacts) > maxArtifactsPerRelease {
			return fmt.Errorf("%s: one to %d artifacts", r.Version, maxArtifactsPerRelease)
		}
		for _, a := range r.Artifacts {
			u, err := url.Parse(a.URL)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
				return fmt.Errorf("%s: url %q is not a plain https address", r.Version, a.URL)
			}
			if !publishedDigestRE.MatchString(a.SHA256) {
				return fmt.Errorf("%s: sha256 %q", r.Version, a.SHA256)
			}
			switch a.Kind {
			case ArtifactManifest:
				if a.Chart != "" || a.ChartVersion != "" {
					return fmt.Errorf("%s: a manifest names no chart", r.Version)
				}
			case ArtifactChart:
				if a.Chart == "" || a.ChartVersion == "" {
					return fmt.Errorf("%s: a chart needs chart and chartVersion", r.Version)
				}
			default:
				return fmt.Errorf("%s: kind %q", r.Version, a.Kind)
			}
		}
		t.Published = append(t.Published, PublishedRelease{Version: r.Version, Artifacts: slices.Clone(r.Artifacts)})
	}
	return nil
}

// publishedRefusal withholds a step.
type publishedRefusal struct{ reason, detail string }

func (e publishedRefusal) Error() string { return e.reason + ": " + e.detail }

func withhold(reason, format string, args ...any) error {
	return publishedRefusal{reason, fmt.Sprintf(format, args...)}
}

// PublishedStep answers whether the target's published artifacts decide the
// step of pair: two consecutive lines of the release index, every final release
// of both. An error is a fault of reading the repository; everything else that
// does not decide is a withheld decision with its reason. The derivation's
// scan and its findings are untouched.
func (x *Extractor) PublishedStep(r extract.PinnedReader, repo extract.RepoRef, index extract.ReleaseIndex, pair extract.VersionPair, fetch ArtifactSource) (PublishedDecision, error) {
	proofs, err := x.publishedStep(r, repo, index, pair, fetch)
	var refusal publishedRefusal
	if errors.As(err, &refusal) {
		return PublishedDecision{Reason: refusal.reason, Detail: refusal.detail}, nil
	}
	if err != nil {
		return PublishedDecision{}, err
	}
	return PublishedDecision{Decided: true, Releases: proofs}, nil
}

func (x *Extractor) publishedStep(r extract.PinnedReader, repo extract.RepoRef, index extract.ReleaseIndex, pair extract.VersionPair, fetch ArtifactSource) ([]PublishedProof, error) {
	t := x.target
	if len(t.Published) == 0 {
		return nil, withhold(PublishedNotDeclared, "the target names no published artifact")
	}
	// Definitions of a second channel, of the program's code, of another
	// repository or of a mode profile are not what one artifact set says.
	if len(t.Channels) > 0 || t.DeclaredChannel != "" || t.ConstructorProfile != "" || t.Remote != nil || t.Component == antreaComponent {
		return nil, withhold(PublishedUnsupportedTarget, "a target with channels, a constructor profile, a remote source or a mode profile is not decided by an artifact")
	}
	if !x.Applies(repo) {
		return nil, withhold(PublishedUnknownStep, "%s is not the target's repository", repo.Key)
	}
	from, to, err := x.publishedLines(index, pair)
	if err != nil {
		return nil, err
	}
	at := x.attribution()
	var proofs []PublishedProof
	for _, line := range []*releaseLine{from, to} {
		for i, tag := range line.Tags {
			version := line.Versions[i]
			inv, err := x.inventory(r, repo, tag.Name, tag.Commit, version)
			if p, ok := asProblem(err); ok {
				return nil, withhold(PublishedSourceUnread, "%s: %s", tag.Name, p.msg)
			}
			if err != nil {
				return nil, err
			}
			if inv == nil || !inv.Complete || len(inv.CRDs) == 0 {
				return nil, withhold(PublishedSourceUnread, "%s: no complete inventory", tag.Name)
			}
			proof, err := publishedRelease(t.Published, version, fetch, at)
			if err != nil {
				return nil, err
			}
			if diff := definitionDifference(inv.CRDs, proof.CRDs); diff != "" {
				return nil, withhold(PublishedSetDiffers, "%s: %s", version, diff)
			}
			proof.Tag, proof.Commit, proof.CRDs = tag.Name, tag.Commit, inv.CRDs
			proofs = append(proofs, *proof)
		}
	}
	if err := keptAlong(proofs, len(from.Tags)); err != nil {
		return nil, err
	}
	return proofs, nil
}

// publishedLines returns the two lines of pair, refusing a pair that is not two
// consecutive lines at or after minFrom, and a line whose releases are not all
// known.
func (x *Extractor) publishedLines(index extract.ReleaseIndex, pair extract.VersionPair) (*releaseLine, *releaseLine, error) {
	lines := x.releaseLines(index)
	anchored := func(l *releaseLine, version, tag, commit string) bool {
		return l.Versions[0] == version && l.Tags[0].Name == tag && l.Tags[0].Commit == commit
	}
	for i := 1; i < len(lines); i++ {
		from, to := lines[i-1], lines[i]
		if !anchored(from, pair.From, pair.FromTag, pair.FromCommit) || !anchored(to, pair.To, pair.ToTag, pair.ToCommit) {
			continue
		}
		if from.Major < x.target.MinFrom[0] || (from.Major == x.target.MinFrom[0] && from.Minor < x.target.MinFrom[1]) {
			break
		}
		if from.Problem != "" || to.Problem != "" {
			return nil, nil, withhold(PublishedLineIncomplete, "%s%s", from.Problem, to.Problem)
		}
		// The line grouping passes over a tag without a commit; a release
		// that cannot be read is still a release of its line.
		for _, tag := range index.Tags {
			version, _, _, ok := x.target.releaseOf(tag.Name)
			if ok && !extract.IsCommitSHA(tag.Commit) && (strings.HasPrefix(version, from.key()+".") || strings.HasPrefix(version, to.key()+".")) {
				return nil, nil, withhold(PublishedLineIncomplete, "tag %s names no commit", tag.Name)
			}
		}
		return from, to, nil
	}
	return nil, nil, withhold(PublishedUnknownStep, "%s -> %s is not a step of two consecutive release lines", pair.From, pair.To)
}

// publishedContent is what the artifacts of one release hold.
type publishedContent struct {
	crds []CRD
	// roles and bindings are every RBAC object; programs counts the workloads
	// that are installed whatever the values are.
	roles    []map[string]any
	bindings []map[string]any
	programs int
}

// publishedRelease reads every artifact the target names for version. The
// proof's CRDs are the artifacts' own definitions of this project.
func publishedRelease(declared []PublishedRelease, version string, fetch ArtifactSource, at attribution) (*PublishedProof, error) {
	var artifacts []PublishedArtifact
	for _, d := range declared {
		if d.Version == version {
			artifacts = d.Artifacts
		}
	}
	if len(artifacts) == 0 || fetch == nil {
		return nil, withhold(PublishedArtifactMissing, "%s: no artifact", version)
	}
	proof := &PublishedProof{Version: version}
	var c publishedContent
	for _, a := range artifacts {
		raw, err := fetch(a.SHA256)
		if err != nil || len(raw) == 0 {
			return nil, withhold(PublishedArtifactMissing, "%s: %s cannot be had", version, a.SHA256)
		}
		sum := sha256.Sum256(raw)
		if "sha256:"+hex.EncodeToString(sum[:]) != a.SHA256 {
			return nil, withhold(PublishedDigestMismatch, "%s: the bytes are not %s", version, a.SHA256)
		}
		switch a.Kind {
		case ArtifactManifest:
			err = c.manifest(a.URL, raw, true)
		case ArtifactChart:
			err = c.chart(a, version, raw)
		default:
			err = withhold(PublishedUnsupportedTarget, "artifact kind %q", a.Kind)
		}
		if err != nil {
			return nil, err
		}
		proof.SHA256 = append(proof.SHA256, a.SHA256)
	}
	names, kinds := map[string]bool{}, map[string]bool{}
	for _, d := range c.crds {
		gk := d.Group + "/" + d.Kind
		if names[d.Name] || kinds[gk] {
			return nil, withhold(PublishedDuplicate, "%s: %s is defined twice", version, d.Name)
		}
		names[d.Name], kinds[gk] = true, true
		if at.foreign(d.Group, d.Kind) {
			proof.Foreign = append(proof.Foreign, d.Name)
			continue
		}
		proof.CRDs = append(proof.CRDs, d)
	}
	sort.Strings(proof.Foreign)
	// An artifact without definitions witnesses nothing, least of all that
	// every definition is gone.
	if len(proof.CRDs) == 0 {
		return nil, withhold(PublishedEmpty, "%s: the artifacts hold no definition of the project", version)
	}
	if err := c.rights(version); err != nil {
		return nil, err
	}
	return proof, nil
}

// manifest reads one YAML file of plain objects. always is false for a file
// whose objects the values may leave out.
func (c *publishedContent) manifest(name string, data []byte, always bool) error {
	_, crds, values, err := parseValues(name, data)
	if err != nil {
		return withhold(PublishedUndecodable, "%s", err)
	}
	if holdsMore(data, len(crds)) {
		return withhold(PublishedEmbedded, "%s may hold a definition inside another object or a string", name)
	}
	c.crds = append(c.crds, crds...)
	if len(c.crds) > MaxCRDsPerTag {
		return withhold(PublishedUndecodable, "more than %d definitions", MaxCRDsPerTag)
	}
	for _, v := range values {
		obj, _ := v.(map[string]any)
		switch str(obj, "kind") {
		case "Role", "ClusterRole":
			c.roles = append(c.roles, obj)
		case "RoleBinding", "ClusterRoleBinding":
			c.bindings = append(c.bindings, obj)
		case "Deployment", "StatefulSet", "DaemonSet":
			if always {
				c.programs++
			}
		}
	}
	return nil
}

// chart reads a chart package as text: its crds/ files and the templates that
// hold no template action. A chart with one that does is not read.
func (c *publishedContent) chart(a PublishedArtifact, version string, raw []byte) error {
	charts, err := chartapisurface.Unpack(raw)
	if err != nil {
		return withhold(PublishedChartUnreadable, "%s", err)
	}
	_, _, meta, err := parseValues("Chart.yaml", charts[0].Files["Chart.yaml"])
	if err != nil || len(meta) != 1 {
		return withhold(PublishedChartUnreadable, "Chart.yaml is not one plain document")
	}
	m, _ := meta[0].(map[string]any)
	if str(m, "name") != a.Chart || str(m, "version") != a.ChartVersion || strings.TrimPrefix(str(m, "appVersion"), "v") != version {
		return withhold(PublishedChartIdentity, "%s: the package says name %q, version %q, appVersion %q", version, str(m, "name"), str(m, "version"), str(m, "appVersion"))
	}
	for _, u := range charts {
		if len(u.Missing) > 0 {
			return withhold(PublishedDependencyMissing, "%sChart.yaml names %s, which the package does not hold", u.Dir, strings.Join(u.Missing, ", "))
		}
		files := make([]string, 0, len(u.Files))
		for f := range u.Files {
			files = append(files, f)
		}
		sort.Strings(files)
		for _, f := range files {
			data, name := u.Files[f], u.Dir+f
			switch {
			case strings.HasPrefix(f, "crds/"):
				// Helm installs these extensions of crds/ and no other.
				if ext := path.Ext(f); ext != ".yaml" && ext != ".yml" && ext != ".json" {
					continue
				}
				if u.Conditional {
					return withhold(PublishedValuesGated, "%s belongs to a subchart behind a condition or tags", name)
				}
			case strings.HasPrefix(f, "templates/"):
				// Neither prints an object of its own.
				if base := path.Base(f); base == "NOTES.txt" || strings.HasPrefix(base, "_") {
					continue
				}
				if bytes.Contains(data, []byte(templateMarker)) {
					return withhold(PublishedTemplated, "%s is a template", name)
				}
			default:
				continue
			}
			before := len(c.crds)
			if err := c.manifest(name, data, !u.Conditional); err != nil {
				return err
			}
			if u.Conditional && len(c.crds) != before {
				return withhold(PublishedValuesGated, "%s belongs to a subchart behind a condition or tags", name)
			}
		}
	}
	return nil
}

// rights refuses unless the artifacts show the program, show its roles, and no
// role lets it create or change a definition or take rights that would.
func (c *publishedContent) rights(version string) error {
	if c.programs == 0 {
		return withhold(PublishedProgramUnread, "%s: the artifacts hold no Deployment, StatefulSet or DaemonSet, so the program's rights were not read", version)
	}
	if len(c.roles) == 0 {
		return withhold(PublishedRightsUnread, "%s: the artifacts hold no role", version)
	}
	defined := map[string]bool{}
	for _, role := range c.roles {
		name := str(mapping(role, "metadata"), "name")
		defined[str(role, "kind")+"/"+name] = true
		if _, ok := role["aggregationRule"]; ok {
			return withhold(PublishedRightsUnread, "%s: role %q takes its rules from other roles", version, name)
		}
		var rules []any
		if v := role["rules"]; v != nil {
			list, ok := v.([]any)
			if !ok {
				return withhold(PublishedRightsUnread, "%s: the rules of role %q are not a list", version, name)
			}
			rules = list
		}
		for _, item := range rules {
			rule, ok := item.(map[string]any)
			groups, gok := optionalStrings(rule["apiGroups"])
			resources, rok := optionalStrings(rule["resources"])
			verbs, vok := optionalStrings(rule["verbs"])
			if !ok || !gok || !rok || !vok {
				return withhold(PublishedRightsUnread, "%s: a rule of role %q is not lists of strings", version, name)
			}
			has := func(list []string, wanted ...string) bool {
				return slices.ContainsFunc(list, func(s string) bool { return s == "*" || slices.Contains(wanted, s) })
			}
			if has(groups, "apiextensions.k8s.io") && has(resources, "customresourcedefinitions") && has(verbs, "create", "update", "patch") {
				return withhold(PublishedCRDWriteGrant, "%s: role %q may write definitions", version, name)
			}
			if has(groups, "", "authentication.k8s.io") && has(resources, "users", "groups", "serviceaccounts") && has(verbs, "impersonate") ||
				has(groups, "rbac.authorization.k8s.io") && has(resources, "roles", "clusterroles", "rolebindings", "clusterrolebindings") && has(verbs, "escalate", "bind") {
				return withhold(PublishedEscalationGrant, "%s: role %q may take rights it does not list", version, name)
			}
		}
	}
	for _, b := range c.bindings {
		ref := mapping(b, "roleRef")
		if !defined[str(ref, "kind")+"/"+str(ref, "name")] {
			return withhold(PublishedRoleOutside, "%s: a binding names the role %q, which the artifacts do not hold", version, str(ref, "name"))
		}
	}
	return nil
}

// optionalStrings reads an absent value or a list of strings.
func optionalStrings(v any) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	items, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(items))
	for i, item := range items {
		if out[i], ok = item.(string); !ok {
			return nil, false
		}
	}
	return out, true
}

// definitionShape is what two readings of a definition must agree on.
func definitionShape(c CRD) string {
	versions := make([]string, len(c.Versions))
	for i, v := range c.Versions {
		versions[i] = fmt.Sprintf("%s served=%t storage=%t", v.Name, v.Served, v.Storage)
	}
	sort.Strings(versions)
	return strings.Join([]string{c.Group, c.Kind, c.Plural, c.Scope, strings.Join(versions, ", ")}, "; ")
}

// definitionDifference names the first difference between the release's own
// definitions and the artifacts', or "".
func definitionDifference(own, art []CRD) string {
	shapes := map[string]string{}
	for _, c := range art {
		shapes[c.Name] = definitionShape(c)
	}
	for _, c := range own {
		shape, ok := shapes[c.Name]
		if !ok {
			return c.Name + " is in the release's files and not in the artifacts"
		}
		if shape != definitionShape(c) {
			return c.Name + " is defined otherwise in the artifacts"
		}
		delete(shapes, c.Name)
	}
	if len(shapes) > 0 {
		names := make([]string, 0, len(shapes))
		for n := range shapes {
			names = append(names, n)
		}
		sort.Strings(names)
		return names[0] + " is in the artifacts and not in the release's files"
	}
	return ""
}

// keptAlong walks the releases in order: a definition of one release is in the
// next, and within a line a served version stays served. The first later
// releases of proofs are the earlier line's.
func keptAlong(proofs []PublishedProof, later int) error {
	for i := 1; i < len(proofs); i++ {
		next := map[string]CRD{}
		for _, c := range proofs[i].CRDs {
			next[c.Name] = c
		}
		for _, c := range proofs[i-1].CRDs {
			n, ok := next[c.Name]
			if !ok {
				return withhold(PublishedDefinitionRemoved, "%s is in %s and not in %s", c.Name, proofs[i-1].Version, proofs[i].Version)
			}
			if i == later {
				continue // between the lines: the step's own change
			}
			for _, v := range c.Versions {
				if now, ok := n.version(v.Name); v.Served && (!ok || !now.Served) {
					return withhold(PublishedServedDroppedPatch, "%s serves %s in %s and not in %s", c.Name, v.Name, proofs[i-1].Version, proofs[i].Version)
				}
			}
		}
	}
	return nil
}
