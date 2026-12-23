// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Detection reads the current version of a target project from the labels
// of the manifests the scan already holds. It adds no input and no network
// access, never overrides a declared version, and reads a version only from
// evidence that names the project exactly:
//
//   - app.kubernetes.io/name equal to the project name, with a strict X.Y.Z
//     app.kubernetes.io/version (one leading "v" allowed);
//   - helm.sh/chart "<chart>-<chart version>" where the chart is named like
//     the project (a project's other charts, such as a gateway chart, say
//     nothing about its control plane) and the reviewed chart table maps
//     that chart version to an application version.
//
// Only the labels of workloads (apps/v1 Deployment, StatefulSet, DaemonSet
// and their pod templates) are read; a CRD, ConfigMap or Job label is not
// evidence of what runs.
//
// A label is only a claim, so it counts only when the regular containers of
// the pod template of the same workload agree with it (see detect_image.go).
// Labels of the object and of its pod template are both judged against that
// pod template. Init containers are never read, and a version is never taken
// from an image alone.
//
// A chart label that the reviewed table cannot translate into an application
// version never confirms a version. It is silent only when the same label
// value (the whole helm.sh/chart string) also sits on a workload in which a
// signal was confirmed by its image: the other workloads of one installation
// (a webhook, a bundled redis) carry the chart label of the installation. Every
// other untranslated chart label is an unusable signal. The decision is made
// after all documents are read, so it does not depend on their order.
//
// Two different versions, a usable version beside an unusable signal
// (latest, a pre-release, a label no image confirms, an untranslated chart
// label that no confirmed workload carries), or a label an image contradicts,
// detect nothing and leave a gap: a version is never guessed.
const (
	labelAppName    = "app.kubernetes.io/name"
	labelAppVersion = "app.kubernetes.io/version"
	labelHelmChart  = "helm.sh/chart"

	signalAppLabel  = labelAppVersion + " label"
	signalHelmChart = labelHelmChart + " label"
)

// chartLookup is the reviewed chart knowledge detection reads.
type chartLookup interface {
	// Charts lists the usable chart names of the project.
	Charts(slug string, now time.Time) []string
	// Component is the single component the project's chart resolves to.
	Component(slug, chart string, now time.Time) (string, bool)
	// AppVersion is the application version the reviewed table gives for a
	// chart version.
	AppVersion(component, chart, chartVersion string, now time.Time) (string, bool)
}

type embeddedCharts struct {
	sources  *chartidentity.SourceTable
	versions *chartidentity.AppVersionTable
}

func loadEmbeddedCharts() (embeddedCharts, error) {
	sources, versions, err := chartidentity.LoadEmbedded()
	return embeddedCharts{sources: sources, versions: versions}, err
}

func (e embeddedCharts) Charts(slug string, now time.Time) []string {
	return e.sources.ProjectChart(slug, "", now).Charts
}

func (e embeddedCharts) Component(slug, chart string, now time.Time) (string, bool) {
	component := ""
	for _, row := range e.sources.ProjectChart(slug, chart, now).Usable {
		if component != "" && row.Component != component {
			return "", false
		}
		component = row.Component
	}
	return component, component != ""
}

func (e embeddedCharts) AppVersion(component, chart, chartVersion string, now time.Time) (string, bool) {
	version, ok, err := e.versions.AppVersionFor(component, chart, chartVersion, now)
	return version, ok && err == nil
}

// detection is what the manifests say about one project's current version.
type detection struct {
	// Version is the detected version; empty when none was detected.
	Version string
	// Signals names the signals that produced it, sorted.
	Signals []string
	// Seen counts the distinct label sets that carry usable evidence.
	Seen int
	// Conflict is true when evidence exists but is ambiguous: the usable
	// versions differ, or a usable version stands beside an unusable signal.
	Conflict bool
	// Versions lists the distinct usable versions seen (conflict only).
	Versions []string
	// Unusable counts the signals that name the project but give no usable
	// version, or whose version the container images do not confirm.
	Unusable int
	// Disagreements lists the labels the container image of the same pod
	// template contradicts.
	Disagreements []Disagreement
	// Unconfirmed lists the labels with a usable version that no container
	// image of the same pod template confirms.
	Unconfirmed []Unconfirmed
	// Read lists, in document order, the workloads with a confirmed signal
	// (a workload once, however many of its label sets confirm). Set only
	// when a version is detected.
	Read []scanreport.Location
}

// Disagreement is a label whose version differs from the version the
// container images carry: those of the same pod template, or, when Repo is
// set, an image of that repository in another workload.
type Disagreement struct {
	// Signal is the label that gave the version (empty for another workload).
	Signal string
	// Label is the version the label gives.
	Label string
	// Image is the version the image gives (several, joined, when they differ).
	Image string
	// Repo is the repository of an image in another workload.
	Repo string
	// Unreadable is true when that image has no readable version (a digest,
	// latest or no tag).
	Unreadable bool
}

// Unconfirmed is a label whose version the container images neither confirm
// nor contradict.
type Unconfirmed struct {
	Signal string
	Label  string
}

// workloadKinds are the kinds whose labels may carry a detection signal.
var workloadKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true}

// labelSets returns the labels of a workload's object and of its pod
// template. Only string values are read.
func labelSets(document intake.Document) []map[string]string {
	var sets []map[string]string
	if !workloadKinds[document.Kind] || !strings.HasPrefix(document.APIVersion, "apps/") {
		return nil
	}
	for _, path := range [][]string{{"metadata", "labels"}, {"spec", "template", "metadata", "labels"}} {
		var node any = document.Value
		for _, key := range path {
			object, ok := node.(map[string]any)
			if !ok {
				node = nil
				break
			}
			node = object[key]
		}
		raw, ok := node.(map[string]any)
		if !ok {
			continue
		}
		set := map[string]string{}
		for key, value := range raw {
			if text, ok := value.(string); ok {
				set[key] = text
			}
		}
		sets = append(sets, set)
	}
	return sets
}

// detectVersions detects the current version of each project from the
// documents. The result has an entry only for a project with evidence.
func detectVersions(documents []intake.Document, slugs []string, charts chartLookup, now time.Time) map[string]detection {
	out := map[string]detection{}
	for _, slug := range slugs {
		var names []string
		for _, name := range charts.Charts(slug, now) {
			if name == slug {
				names = append(names, name)
			}
		}
		sets := 0
		type seen struct{ version, signal string }
		var found []seen
		unusable := 0
		var disagreements []Disagreement
		var unconfirmed []Unconfirmed
		confirmedRepos := map[string]bool{}
		var read []scanreport.Location
		// untranslated lists the helm.sh/chart values of the chart labels the
		// reviewed table cannot translate; confirmedCharts holds the
		// helm.sh/chart values carried by workloads in which a signal was
		// confirmed by the image.
		var untranslated []string
		confirmedCharts := map[string]bool{}
		// judge decides what the images of the pod template say about a
		// version a label gives. Only a confirmed label is evidence; a
		// contradicted one is recorded; anything else is an unusable signal
		// that is also recorded, so the report can say why.
		judge := func(signal, version string, verdict labelJudgement) {
			switch verdict.outcome {
			case labelConfirmed:
				found = append(found, seen{version, signal})
				for _, repo := range verdict.repos {
					confirmedRepos[repo] = true
				}
			case labelContradicted:
				disagreement := Disagreement{Signal: signal, Label: version, Image: verdict.image}
				for _, existing := range disagreements {
					if existing == disagreement {
						return
					}
				}
				disagreements = append(disagreements, disagreement)
			default:
				unusable++
				entry := Unconfirmed{Signal: signal, Label: version}
				for _, existing := range unconfirmed {
					if existing == entry {
						return
					}
				}
				unconfirmed = append(unconfirmed, entry)
			}
		}
		for _, document := range documents {
			documentSets := labelSets(document)
			if len(documentSets) == 0 {
				continue
			}
			images := regularImages(document)
			foundBefore := len(found)
			var carried []string
			for _, labels := range documentSets {
				if chart := labels[labelHelmChart]; chart != "" {
					carried = append(carried, chart)
				}
				before := len(found)
				if labels[labelAppName] == slug {
					if text, present := labels[labelAppVersion]; present {
						if version, ok := chartidentity.NormalizeVersion(text); ok {
							judge(signalAppLabel, version, judgeAppLabel(slug, version, images, now))
						} else {
							unusable++
						}
					}
				}
				value := labels[labelHelmChart]
				for _, name := range names {
					rest, ok := strings.CutPrefix(value, name+"-")
					if !ok {
						continue
					}
					if _, valid := chartidentity.NormalizeVersion(rest); !valid {
						continue
					}
					component, resolved := charts.Component(slug, name, now)
					app, mapped := "", false
					if resolved {
						app, mapped = charts.AppVersion(component, name, rest, now)
					}
					// A chart label that is translated is judged like any other.
					// One that is not never confirms; whether it is silent or
					// unusable is decided after the loop.
					if mapped {
						judge(signalHelmChart, app, judgeChartLabel(slug, app, images, now))
					} else {
						untranslated = append(untranslated, value)
					}
					break
				}
				if len(found) > before {
					sets++
				}
			}
			if len(found) > foundBefore {
				read = append(read, scanreport.Location{File: document.Source.Display, Namespace: document.Namespace, Name: document.Name, Kind: document.Kind})
				for _, chart := range carried {
					confirmedCharts[chart] = true
				}
			}
		}
		// An untranslated chart label is silent only when the same value sits
		// on a workload in which a signal was confirmed by its image; any other
		// is unusable. This does not depend on the order of the documents.
		for _, value := range untranslated {
			if !confirmedCharts[value] {
				unusable++
			}
		}
		versions := map[string]bool{}
		signals := map[string]bool{}
		for _, item := range found {
			versions[item.version] = true
			signals[item.signal] = true
		}
		// A confirmed version is held against every workload of the manifests
		// that runs an image of the project, labelled or not.
		if len(versions) == 1 {
			for version := range versions {
				disagreements = append(disagreements, otherWorkloadImages(documents, slug, version, confirmedRepos, now)...)
			}
		}
		if len(found) == 0 && unusable == 0 && len(disagreements) == 0 {
			continue
		}
		result := detection{Seen: sets, Unusable: unusable, Unconfirmed: unconfirmed}
		switch {
		case len(found) == 0 && len(disagreements) == 0:
			// Only unusable signals: nothing is detected and nothing is
			// ambiguous; the version simply stays undeclared.
		case len(disagreements) > 0 || len(versions) > 1 || unusable > 0:
			result.Conflict = true
			result.Disagreements = disagreements
			for version := range versions {
				result.Versions = append(result.Versions, version)
			}
			sort.Strings(result.Versions)
		default:
			for version := range versions {
				result.Version = version
			}
			result.Read = read
			for signal := range signals {
				result.Signals = append(result.Signals, signal)
			}
			sort.Strings(result.Signals)
		}
		out[slug] = result
	}
	return out
}

// detectCurrent fills in the current version of target projects that
// declare none, from the manifests. A version given by a flag or the
// configuration file is never replaced, Kubernetes is never detected (its
// version is the cluster's, not a label's), and a declared chart hop keeps
// its chart versions. Each detection or ambiguity is stated in a note, and
// an ambiguity is also a gap. With redact the note that says where a version
// was read carries the digests of the file, namespace and name, as
// scanreport.Redact leaves notes alone.
func detectCurrent(effective *scanconfig.Effective, declaredCharts map[string]*chartDeclaration, documents []intake.Document, now time.Time, report *scanreport.Report, charts func() (chartLookup, error), redact bool) error {
	var slugs []string
	for slug := range effective.Target {
		if _, declared := effective.Current[slug]; declared || slug == kubernetesSlug || declaredCharts[slug] != nil {
			continue
		}
		// A project of the community identity list is never detected: a
		// workload label neither selects it nor gives its version, so the user
		// declares both.
		if _, listed := communityidentity.SlugOf(slug); listed || communityidentity.IsListed(slug) {
			continue
		}
		slugs = append(slugs, slug)
	}
	if len(slugs) == 0 || len(documents) == 0 {
		return nil
	}
	sort.Strings(slugs)
	lookup, err := charts()
	if err != nil {
		return ErrIntegrity
	}
	detected := detectVersions(documents, slugs, lookup, now)
	for _, slug := range slugs {
		result, ok := detected[slug]
		for _, u := range result.Unconfirmed {
			report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteVersionUnconfirmed, u.Signal, u.Label, slug))
		}
		switch {
		case !ok:
		case result.Conflict:
			if len(result.Versions) > 1 || result.Unusable > 0 {
				report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteVersionAmbiguous, slug, strings.Join(result.Versions, ", "), result.Unusable))
			}
			for _, d := range result.Disagreements {
				if redact && d.Repo != "" {
					d.Repo = scanreport.RedactShort(d.Repo)
				}
				switch {
				case d.Repo == "":
					report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteVersionImageDisagrees, d.Signal, d.Label, slug, d.Image))
				case d.Unreadable:
					report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteVersionOtherImageUnreadable, slug, d.Label, d.Repo))
				default:
					report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteVersionOtherImage, slug, d.Label, d.Repo, d.Image))
				}
			}
			report.Gaps = append(report.Gaps, scanreport.NewGap(slug, nil, scanreport.GapVersionConflict, slug))
		case result.Version != "":
			if effective.Current == nil {
				effective.Current = map[string]scanconfig.Value[string]{}
			}
			effective.Current[slug] = scanconfig.Value[string]{Value: result.Version, Set: true, Source: scanconfig.FromDetection}
			report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteVersionDetected, slug, result.Version, strings.Join(result.Signals, ", "), result.Seen, slug))
			if len(result.Read) > 0 {
				first := result.Read[0]
				if redact {
					first = scanreport.RedactLocation(first)
				}
				report.Notes = append(report.Notes,
					scanreport.Text(scanreport.NoteVersionDetectedAt, slug, scanreport.WorkloadText(first, len(result.Read))),
					scanreport.Text(scanreport.NoteVersionOtherInstallations, slug))
			}
		}
	}
	return nil
}

// dropShadowedNotDetected removes the "not detected" gap of a project whose
// manifests gave conflicting signals: the conflict gap already says why.
func dropShadowedNotDetected(report *scanreport.Report) {
	conflicted := map[string]bool{}
	for _, gap := range report.Gaps {
		if gap.Reason == scanreport.ReasonVersionConflict {
			conflicted[gap.Component] = true
		}
	}
	if len(conflicted) == 0 {
		return
	}
	kept := report.Gaps[:0]
	for _, gap := range report.Gaps {
		if gap.Reason == scanreport.ReasonVersionNotDetected && conflicted[gap.Component] {
			continue
		}
		kept = append(kept, gap)
	}
	report.Gaps = kept
}
