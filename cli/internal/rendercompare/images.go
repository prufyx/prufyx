// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"regexp"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// imageRef is an image reference: a name with an optional registry, tag and
// digest. Nothing else of a container is ever copied.
var imageRef = regexp.MustCompile(`^([A-Za-z0-9.-]+(:[0-9]+)?/)?[a-z0-9]+([._-]+[a-z0-9]+)*(/[a-z0-9]+([._-]+[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(@sha256:[0-9a-f]{64})?$`)

const notAReference = "(not an image reference)"

// podPaths leads, per built-in workload kind, to the pod specification.
var podPaths = map[string][]string{
	"/Pod":                   {"spec"},
	"/PodTemplate":           {"template", "spec"},
	"/ReplicationController": {"spec", "template", "spec"},
	"apps/Deployment":        {"spec", "template", "spec"},
	"apps/StatefulSet":       {"spec", "template", "spec"},
	"apps/DaemonSet":         {"spec", "template", "spec"},
	"apps/ReplicaSet":        {"spec", "template", "spec"},
	"extensions/Deployment":  {"spec", "template", "spec"},
	"extensions/DaemonSet":   {"spec", "template", "spec"},
	"extensions/ReplicaSet":  {"spec", "template", "spec"},
	"batch/Job":              {"spec", "template", "spec"},
	"batch/CronJob":          {"spec", "jobTemplate", "spec", "template", "spec"},
}

func podPath(d intake.Document) []string { return podPaths[groupOf(d.APIVersion)+"/"+d.Kind] }

func isWorkload(d intake.Document) bool { return podPath(d) != nil }

type container struct{ list, name string }

// containers returns the image of every container of a workload, and false
// when one cannot be read.
func containers(path []string, object map[string]any) (map[container]string, bool) {
	body := object
	for _, step := range path {
		body, _ = body[step].(map[string]any)
	}
	out, read := map[container]string{}, body != nil
	for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
		value, found := body[list]
		if !found {
			continue
		}
		entries, ok := value.([]any)
		read = read && ok
		for _, entry := range entries {
			fields, _ := entry.(map[string]any)
			name, _ := fields["name"].(string)
			image, _ := fields["image"].(string)
			key := container{list, name}
			if _, twice := out[key]; twice || name == "" || image == "" || strings.Contains(name, "{{") || strings.Contains(name, "${") {
				read = false
			}
			if len(image) > 512 || !imageRef.MatchString(image) {
				image, read = notAReference, false
			}
			out[key] = image
		}
	}
	return out, read
}

// images lists the image of each container before and after.
func images(c *comparison) (Check, error) {
	check := Check{ID: "images", Name: "container images", Done: true}
	c.unreadReasons(&check, c.renders()...)
	before, unpairedOld := c.old.byIdentity(isWorkload)
	after, unpairedNew := c.next.byIdentity(isWorkload)
	if unpairedOld || unpairedNew {
		check.notDone("keep one workload of each name in each render, then run again", "a render writes a workload twice or without a name")
	}
	if c.onlyAgain(before, isWorkload) {
		check.notDone("render the installed version twice with the same command, then run again", "two renders of the old version write different sets of workloads")
	}
	for _, key := range keys(before, after) {
		old, inOld := before[key]
		next, inNew := after[key]
		var was, is map[container]string
		object, read := Object{}, true
		if inOld {
			var ok bool
			was, ok = containers(podPath(old), old.Value)
			object, read = c.objectOf(old), read && ok
			part := func(value map[string]any) any { found, _ := containers(podPath(old), value); return found }
			if c.again != nil && !c.sameAs(old, part) {
				check.notDone("compare your two renders of the old version (diff OLDFILE OLDAGAINFILE), fix the image that differs and render again",
					"two renders of the old version write the images of %s differently", object)
			}
		}
		if inNew {
			var ok bool
			is, ok = containers(podPath(next), next.Value)
			object, read = c.objectOf(next), read && ok
		}
		if !read {
			check.notDone("give each container a name of its own and an image written as repository:tag or repository@sha256:DIGEST, then run again",
				"a container of %s cannot be read", object)
		}
		all := map[identity]container{}
		for _, side := range []map[container]string{was, is} {
			for found := range side {
				all[identity{kind: found.list, name: found.name}] = found
			}
		}
		for _, id := range keys(all, nil) {
			found := all[id]
			before, after := was[found], is[found]
			if c.in.Redact {
				before, after = scanreport.RedactValue(before), scanreport.RedactValue(after)
			}
			check.Images = append(check.Images, Image{Object: object, Container: c.private(found.name), Before: before, After: after})
		}
	}
	if len(check.Images) == 0 {
		check.notDone("check that --old and --new hold everything that is applied", "no render holds a container of a built-in workload")
	}
	return check, nil
}
