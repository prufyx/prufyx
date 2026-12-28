// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/imageidentity"
	"github.com/prufyx/prufyx/cli/internal/intake"
)

// A label is a claim written by whoever rendered the manifests; the image
// is what the pod template runs. A label counts as the current version only
// when the regular containers of the same pod template do not contradict it
// and do confirm it, and when no other workload of the manifests runs an
// image of the same project at another version. Init containers are never
// read, and no version is ever taken from an image alone.

// labelOutcome is what the images of a pod template say about a label.
type labelOutcome int

const (
	// labelNoEvidence: the images neither confirm nor contradict the label.
	labelNoEvidence labelOutcome = iota
	// labelConfirmed: the images carry exactly the label's version.
	labelConfirmed
	// labelContradicted: the images carry another version.
	labelContradicted
)

// labelJudgement is the outcome of weighing the images of one pod template
// against one label.
type labelJudgement struct {
	outcome labelOutcome
	// image is the version the images carry when they contradict the label.
	image string
	// repos are the repositories of the containers that confirmed the label
	// by their tag alone (no image row names them), so that other workloads
	// of the same repositories can be held against the label too.
	repos []string
}

// regularImages returns the image of each regular container of the pod
// template of a workload, in order. A container without a readable image is
// listed with an empty reference. Init containers are not listed.
func regularImages(document intake.Document) []string {
	return containerImages(document.Value, "spec", "template", "spec", "containers")
}

// workloadImages returns the images a document names, whatever its kind
// (Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, Pod, Argo
// Rollout, ReplicationController, Knative Service, a custom resource): the
// regular containers at spec.template.spec.containers,
// spec.jobTemplate.spec.template.spec.containers and spec.containers, and a
// string at spec.image. Init containers and every other field are not read.
// Only the comparison uses this; the labels that give a version are read from
// a few kinds only.
func workloadImages(document intake.Document) []string {
	var images []string
	images = append(images, containerImages(document.Value, "spec", "template", "spec", "containers")...)
	images = append(images, containerImages(document.Value, "spec", "jobTemplate", "spec", "template", "spec", "containers")...)
	images = append(images, containerImages(document.Value, "spec", "containers")...)
	if spec, ok := document.Value["spec"].(map[string]any); ok {
		if image, ok := spec["image"].(string); ok {
			images = append(images, image)
		}
	}
	return images
}

// normalizeReference spells the registry host of an image reference one way:
// lower case, without the default port of https or http. A reference without
// a registry host (a Docker Hub name) is left as it is.
func normalizeReference(reference string) string {
	head, rest, found := strings.Cut(reference, "/")
	if !found || !(strings.ContainsAny(head, ".:") || strings.EqualFold(head, "localhost")) {
		return reference
	}
	host := strings.ToLower(head)
	host = strings.TrimSuffix(host, ":443")
	host = strings.TrimSuffix(host, ":80")
	return host + "/" + rest
}

// pathSuffix is the last two path segments of a repository ("a/b" of
// "host/x/a/b"), or "" when the path has fewer than two segments.
func pathSuffix(repository string) string {
	_, path, _ := strings.Cut(repository, "/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return ""
	}
	return strings.Join(parts[len(parts)-2:], "/")
}

// projectHasRows reports whether the image table has a row for the project,
// whatever the row's state. An unreadable table has rows for everything.
func projectHasRows(slug string) bool {
	table, err := imageidentity.Load()
	if err != nil {
		return true
	}
	for _, record := range table.Records {
		if record.Project == slug {
			return true
		}
	}
	return false
}

// listedRepositories are the repositories the image table lists for the
// project, whatever the row's state.
func listedRepositories(slug string) map[string]bool {
	out := map[string]bool{}
	table, err := imageidentity.Load()
	if err != nil {
		return out
	}
	for _, record := range table.Records {
		if record.Project != slug {
			continue
		}
		for _, image := range record.Images {
			out[image.Repo] = true
		}
	}
	return out
}

func containerImages(root map[string]any, path ...string) []string {
	var node any = root
	for _, key := range path {
		object, ok := node.(map[string]any)
		if !ok {
			return nil
		}
		node = object[key]
	}
	list, ok := node.([]any)
	if !ok {
		return nil
	}
	images := make([]string, 0, len(list))
	for _, item := range list {
		image := ""
		if container, ok := item.(map[string]any); ok {
			image, _ = container["image"].(string)
		}
		images = append(images, image)
	}
	return images
}

// repositoryOf is the repository of an image reference without tag and
// digest, with the registry host spelled out ("docker.io" and "library/" for
// a Docker Hub official image), as the image table spells it.
func repositoryOf(reference string) (string, bool) {
	name := normalizeReference(reference)
	if i := strings.IndexByte(name, '@'); i >= 0 {
		name = name[:i]
	}
	if slash, colon := strings.LastIndexByte(name, '/'), strings.LastIndexByte(name, ':'); colon > slash {
		name = name[:colon]
	}
	if name == "" || strings.ContainsAny(name, " \t\r\n") {
		return "", false
	}
	parts := strings.Split(name, "/")
	for _, part := range parts {
		if part == "" {
			return "", false
		}
	}
	host := "docker.io"
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		host, parts = parts[0], parts[1:]
	}
	if host == "index.docker.io" || host == "registry-1.docker.io" {
		host = "docker.io"
	}
	if host == "docker.io" && len(parts) == 1 {
		parts = []string{"library", parts[0]}
	}
	return host + "/" + strings.Join(parts, "/"), true
}

// unshownImage stands for an image address that is not printed.
const unshownImage = "(not an image reference)"

var addressDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// printableAddress reports an image reference of which parts may be printed:
// one without "?" or "#", and whose only "@" begins its digest. Anything else
// may hold a user, a password or a token.
func printableAddress(reference string) bool {
	_, digest, pinned := strings.Cut(reference, "@")
	return !strings.ContainsAny(reference, "?#") && (!pinned || addressDigest.MatchString(digest))
}

// inImageTable reports whether the image table lists the repository of the
// reference at all, whatever its project or state. An unreadable table lists
// everything: nothing is then taken from a tag.
func inImageTable(reference string) bool {
	repo, ok := repositoryOf(reference)
	if !ok {
		return true
	}
	table, err := imageidentity.Load()
	if err != nil {
		return true
	}
	for _, record := range table.Records {
		for _, image := range record.Images {
			if image.Repo == repo {
				return true
			}
		}
	}
	return false
}

// plainTagVersion is the strict X.Y.Z (one leading "v" allowed) of the tag of
// an image reference that no registry row describes. A reference without a
// tag, with a digest (alone or beside a tag), or with a tag that is not a
// plain version gives none: a tag beside a digest is not trusted without a
// row that says so.
func plainTagVersion(reference string) (string, bool) {
	if reference == "" || strings.ContainsAny(reference, "@ \t\r\n") {
		return "", false
	}
	slash, colon := strings.LastIndexByte(reference, '/'), strings.LastIndexByte(reference, ':')
	if colon <= slash {
		return "", false
	}
	return chartidentity.NormalizeVersion(reference[colon+1:])
}

// recognised returns the registry answers for the images of the pod template
// that the image table names as the project.
func recognised(slug string, images []string, now time.Time) []imageidentity.Result {
	var out []imageidentity.Result
	for _, reference := range images {
		if reference == "" {
			continue
		}
		if result := imageidentity.Match(normalizeReference(reference), now); result.Kind == imageidentity.KindMatched && result.Project == slug {
			out = append(out, result)
		}
	}
	return out
}

// judgeRecognised weighs images the table names as the project against the
// version a label gives: all must carry exactly that version.
func judgeRecognised(found []imageidentity.Result, version string) labelJudgement {
	other := map[string]bool{}
	unversioned := false
	for _, result := range found {
		switch result.Version {
		case "":
			unversioned = true
		case version:
		default:
			other[result.Version] = true
		}
	}
	if len(other) > 0 {
		return labelJudgement{outcome: labelContradicted, image: joinSorted(other)}
	}
	if unversioned {
		return labelJudgement{}
	}
	return labelJudgement{outcome: labelConfirmed}
}

// judgeAppLabel judges an application version label against the regular
// containers of its pod template: (a) the images the table names as the
// project must all carry that version; (b) for a project the table has no row
// for at all, and with no image named, every regular container must carry it
// as its tag, which trusts the name label to name the project. A project with
// rows is confirmed by a recognised image only: the same name can belong to
// another product, and a mirror is not recognised. In (b) an image the table
// lists for another project, an image whose row has expired or been
// withdrawn, and a provider build are no evidence.
func judgeAppLabel(slug, version string, images []string, now time.Time) labelJudgement {
	if found := recognised(slug, images, now); len(found) > 0 {
		return judgeRecognised(found, version)
	}
	if len(images) == 0 || projectHasRows(slug) {
		return labelJudgement{}
	}
	tags := map[string]bool{}
	var repos []string
	for _, reference := range images {
		tag, ok := plainTagVersion(reference)
		if !ok || inImageTable(reference) {
			return labelJudgement{}
		}
		if result := imageidentity.Match(normalizeReference(reference), now); result.Kind != imageidentity.KindUnknown {
			return labelJudgement{}
		}
		tags[tag] = true
		if repo, ok := repositoryOf(reference); ok {
			repos = append(repos, repo)
		}
	}
	if len(tags) == 1 && tags[version] {
		return labelJudgement{outcome: labelConfirmed, repos: repos}
	}
	if len(tags) == 1 {
		return labelJudgement{outcome: labelContradicted, image: joinSorted(tags)}
	}
	return labelJudgement{}
}

// judgeChartLabel judges the application version a chart label maps to: a
// regular container of the pod template must be an image the table names as
// the project, and every such container must carry exactly that version.
func judgeChartLabel(slug, version string, images []string, now time.Time) labelJudgement {
	found := recognised(slug, images, now)
	if len(found) == 0 {
		return labelJudgement{}
	}
	return judgeRecognised(found, version)
}

// otherWorkloadImages holds the images of every workload of the manifests
// against a version that a label gave and a pod confirmed. The registry host
// is spelled one way first. An image belongs to the project when the image
// table recognises it as the project, or when its repository is listed for
// the project whatever the row's state, or is one of repos (the repositories
// of containers that confirmed a label by tag), or has the same last two path
// segments as one of these (a mirror). An image the table assigns to another
// project, or a provider build, never belongs. Such an image at another
// version, or at no readable version, is a disagreement; a version is never
// taken from it. Init containers are never read.
func otherWorkloadImages(documents []intake.Document, slug, version string, repos map[string]bool, now time.Time) []Disagreement {
	var out []Disagreement
	listed := listedRepositories(slug)
	suffixes := projectSuffixes(listed, repos)
	add := func(d Disagreement) {
		for _, existing := range out {
			if existing == d {
				return
			}
		}
		out = append(out, d)
	}
	for _, document := range documents {
		for _, reference := range workloadImages(document) {
			if reference == "" {
				continue
			}
			// The address decides as written; it is named only when it holds no
			// part that may be a credential.
			printable := printableAddress(reference)
			reference = normalizeReference(reference)
			repo, imageVersion, belongs := imageOfProject(reference, slug, listed, repos, suffixes, now)
			if !belongs {
				continue
			}
			if !printable {
				repo = unshownImage
			}
			switch imageVersion {
			case version:
			case "":
				add(Disagreement{Label: version, Repo: repo, Unreadable: true})
			default:
				add(Disagreement{Label: version, Image: imageVersion, Repo: repo})
			}
		}
	}
	return out
}

// projectSuffixes are the last two path segments of the repositories.
func projectSuffixes(sets ...map[string]bool) map[string]bool {
	suffixes := map[string]bool{}
	for _, set := range sets {
		for repo := range set {
			if suffix := pathSuffix(repo); suffix != "" {
				suffixes[suffix] = true
			}
		}
	}
	return suffixes
}

// imageOfProject reports whether a normalized image reference is one of the
// project (see otherWorkloadImages), with its repository and the version it
// gives, "" when it gives none.
func imageOfProject(reference, slug string, listed, repos, suffixes map[string]bool, now time.Time) (repo, version string, belongs bool) {
	result := imageidentity.Match(reference, now)
	switch {
	case result.Kind == imageidentity.KindMatched && result.Project == slug:
		return result.Repo, result.Version, true
	case result.Kind == imageidentity.KindMatched, result.Kind == imageidentity.KindDistribution:
		return "", "", false
	}
	candidate, ok := repositoryOf(reference)
	if !ok || !(listed[candidate] || repos[candidate] || (pathSuffix(candidate) != "" && suffixes[pathSuffix(candidate)])) {
		return "", "", false
	}
	version, _ = plainTagVersion(reference)
	return candidate, version, true
}

func joinSorted(set map[string]bool) string {
	list := make([]string, 0, len(set))
	for item := range set {
		list = append(list, item)
	}
	sort.Strings(list)
	return strings.Join(list, ", ")
}
