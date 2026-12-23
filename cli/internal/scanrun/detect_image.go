// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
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

// workloadImages returns the images of the regular containers of any
// workload that runs a pod: apps Deployment, StatefulSet, DaemonSet and
// ReplicaSet, batch Job and CronJob, and a bare Pod. Init containers are not
// listed.
func workloadImages(document intake.Document) []string {
	group, _, _ := strings.Cut(document.APIVersion, "/")
	switch {
	case group == "apps" && (document.Kind == "Deployment" || document.Kind == "StatefulSet" || document.Kind == "DaemonSet" || document.Kind == "ReplicaSet"):
		return regularImages(document)
	case group == "batch" && document.Kind == "Job":
		return regularImages(document)
	case group == "batch" && document.Kind == "CronJob":
		return containerImages(document.Value, "spec", "jobTemplate", "spec", "template", "spec", "containers")
	case document.APIVersion == "v1" && document.Kind == "Pod":
		return containerImages(document.Value, "spec", "containers")
	}
	return nil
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
	name := reference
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
		if result := imageidentity.Match(reference, now); result.Kind == imageidentity.KindMatched && result.Project == slug {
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
// project must all carry that version; (b) with none named, every regular
// container must carry it as its tag. In (b) an image the table lists for
// another project, an image whose row has expired or been withdrawn, and a
// provider build are no evidence.
func judgeAppLabel(slug, version string, images []string, now time.Time) labelJudgement {
	if found := recognised(slug, images, now); len(found) > 0 {
		return judgeRecognised(found, version)
	}
	if len(images) == 0 {
		return labelJudgement{}
	}
	tags := map[string]bool{}
	var repos []string
	for _, reference := range images {
		tag, ok := plainTagVersion(reference)
		if !ok || inImageTable(reference) {
			return labelJudgement{}
		}
		if result := imageidentity.Match(reference, now); result.Kind != imageidentity.KindUnknown {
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
// against a version that a label gave and a pod confirmed. An image belongs
// to the project when the image table names it as the project, or when its
// repository is one of repos (the repositories of containers that confirmed
// a label by tag). Such an image at another version, or at no readable
// version, is a disagreement. Init containers are never read.
func otherWorkloadImages(documents []intake.Document, slug, version string, repos map[string]bool, now time.Time) []Disagreement {
	var out []Disagreement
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
			repo, imageVersion := "", ""
			if result := imageidentity.Match(reference, now); result.Kind == imageidentity.KindMatched && result.Project == slug {
				repo, imageVersion = result.Repo, result.Version
			} else if candidate, ok := repositoryOf(reference); ok && repos[candidate] {
				repo = candidate
				imageVersion, _ = plainTagVersion(reference)
			} else {
				continue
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

func joinSorted(set map[string]bool) string {
	list := make([]string, 0, len(set))
	for item := range set {
		list = append(list, item)
	}
	sort.Strings(list)
	return strings.Join(list, ", ")
}
