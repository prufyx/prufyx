// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

// runner executes one command and returns its output; tests substitute a
// fake. exit is the process exit status (-1 when it did not run).
type runner func(ctx context.Context, name string, args []string, stdin []byte) (stdout, stderr []byte, exit int)

// execRunner runs real processes.
func execRunner(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, int) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	err := cmd.Run()
	exit := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exit = ee.ExitCode()
		} else {
			exit = -1
			fmt.Fprintf(&errb, "%v", err)
		}
	}
	return out.Bytes(), errb.Bytes(), exit
}

// kube wraps kubectl against one kubeconfig.
type kube struct {
	run        runner
	kubeconfig string
}

func (k kube) args(more ...string) []string {
	return append([]string{"--kubeconfig", k.kubeconfig}, more...)
}

func (k kube) raw(ctx context.Context, path string) ([]byte, error) {
	out, errb, exit := k.run(ctx, "kubectl", k.args("get", "--raw", path), nil)
	if exit != 0 {
		return nil, fmt.Errorf("kubectl get --raw %s: exit %d: %s", path, exit, strings.TrimSpace(string(errb)))
	}
	return out, nil
}

// serverVersion reads the API server's gitVersion ("v1.32.11").
func (k kube) serverVersion(ctx context.Context) (string, error) {
	out, err := k.raw(ctx, "/version")
	if err != nil {
		return "", err
	}
	var v struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return "", fmt.Errorf("/version: %w", err)
	}
	return v.GitVersion, nil
}

// discover reads every served "group/version Kind" pair from discovery:
// /api and /apis for the group versions, then each group version's resource
// list. Subresources (a name with "/") are not APIs of their own.
func (k kube) discover(ctx context.Context) ([]string, error) {
	var groupVersions []string
	core, err := k.raw(ctx, "/api")
	if err != nil {
		return nil, err
	}
	var apiVersions struct {
		Versions []string `json:"versions"`
	}
	if err := json.Unmarshal(core, &apiVersions); err != nil {
		return nil, fmt.Errorf("/api: %w", err)
	}
	for _, v := range apiVersions.Versions {
		groupVersions = append(groupVersions, "/api/"+v)
	}
	groups, err := k.raw(ctx, "/apis")
	if err != nil {
		return nil, err
	}
	var groupList struct {
		Groups []struct {
			Name     string `json:"name"`
			Versions []struct {
				GroupVersion string `json:"groupVersion"`
			} `json:"versions"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(groups, &groupList); err != nil {
		return nil, fmt.Errorf("/apis: %w", err)
	}
	for _, g := range groupList.Groups {
		for _, v := range g.Versions {
			groupVersions = append(groupVersions, "/apis/"+v.GroupVersion)
		}
	}
	set := map[string]bool{}
	for _, path := range groupVersions {
		out, err := k.raw(ctx, path)
		if err != nil {
			return nil, err
		}
		var list struct {
			GroupVersion string `json:"groupVersion"`
			Resources    []struct {
				Name string `json:"name"`
				Kind string `json:"kind"`
			} `json:"resources"`
		}
		if err := json.Unmarshal(out, &list); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, r := range list.Resources {
			if strings.Contains(r.Name, "/") || r.Kind == "" {
				continue
			}
			set[list.GroupVersion+" "+r.Kind] = true
		}
	}
	out := make([]string, 0, len(set))
	for pair := range set {
		out = append(out, pair)
	}
	sort.Strings(out)
	return out, nil
}

// snapshot takes the served-API snapshot of the cluster.
func (k kube) snapshot(ctx context.Context, line, image string, observed []string, now time.Time) (Snapshot, error) {
	version, err := k.serverVersion(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	served, err := k.discover(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Schema: SnapshotSchema, Line: line, ServerVersion: version, Image: image, ObservedImageDigests: observed, TakenAt: now.UTC().Format(time.RFC3339), Served: served}, nil
}

// dryRunCreate submits a manifest with `kubectl create --dry-run=server`
// and classifies the server's answer.
func (k kube) dryRunCreate(ctx context.Context, manifest []byte) ServerTry {
	_, errb, exit := k.run(ctx, "kubectl", k.args("create", "--dry-run=server", "-f", "-"), manifest)
	return classify(exit, string(errb))
}

// classify maps a kubectl exit and message to a server outcome. The three
// messages are the ones kubectl prints when the server has no such API:
// the REST mapper's "no matches for kind", the resource-builder's "the
// server doesn't have a resource type" and the raw 404 "could not find the
// requested resource".
func classify(exit int, stderr string) ServerTry {
	msg := strings.TrimSpace(stderr)
	if exit == 0 {
		return ServerTry{Outcome: ServerAccepted}
	}
	if strings.Contains(msg, "no matches for kind") || strings.Contains(msg, "the server doesn't have a resource type") || strings.Contains(msg, "could not find the requested resource") {
		return ServerTry{Outcome: ServerNotServed, Message: firstLine(msg)}
	}
	if exit < 0 || transportFailure(msg) {
		return ServerTry{Outcome: ServerError, Message: firstLine(msg)}
	}
	return ServerTry{Outcome: ServerRejected, Message: firstLine(msg)}
}

// transportFailure reports kubectl messages that say the API server was not
// reached or not trusted, not that it answered with a refusal.
func transportFailure(msg string) bool {
	for _, needle := range []string{
		"connection refused", "Unable to connect to the server", "i/o timeout", "TLS handshake",
		"context deadline exceeded", "context canceled", "no such host", "connection reset",
		"EOF", "x509:", "kubeconfig", "no configuration has been provided", "executable file not found",
		"Client.Timeout", "the server is currently unable to handle the request",
		"ServiceUnavailable", "Service Unavailable", "etcdserver:",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}

// applyError is a failed apply: the kubectl exit and its stderr.
type applyError struct {
	exit   int
	stderr string
}

func (e *applyError) Error() string {
	return fmt.Sprintf("kubectl apply: exit %d: %s", e.exit, e.stderr)
}

// InstallErrorMaxLines caps the stderr lines kept in an InstallError.
const InstallErrorMaxLines = 50

// crdNameInError matches the two ways the API server names a definition:
// CustomResourceDefinition.apiextensions.k8s.io "name" and, for a server-side
// apply typed-patch failure, (/name; apiextensions.k8s.io/v1, Kind=CustomResourceDefinition).
var crdNameInError = regexp.MustCompile(`CustomResourceDefinition(?:\.apiextensions\.k8s\.io)? "([^"]+)"|typed patch object \(/([^;]+); apiextensions\.k8s\.io/[^,]+, Kind=CustomResourceDefinition\)`)

// installError returns the structured form of err when the API server
// refused the apply: exit 1 with an "Error from server" answer or a
// server-side-apply typed-patch failure, and no sign that the server was
// unreachable or busy. Any other failure (a killed or unavailable API
// server, a timeout, a missing binary) is not a rejection: nil.
func installError(err error) *InstallError {
	var ae *applyError
	if !errors.As(err, &ae) || ae.exit != 1 || transportFailure(ae.stderr) {
		return nil
	}
	lines, crds := []string{}, []string{}
	seen := map[string]bool{}
	rejected := false
	for _, l := range strings.Split(ae.stderr, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		if strings.HasPrefix(l, "Error from server") {
			for _, transient := range []string{"(Timeout)", "(ServerTimeout)", "(TooManyRequests)", "(InternalError)", "(ServiceUnavailable)"} {
				if strings.HasPrefix(l, "Error from server "+transient) {
					return nil
				}
			}
			rejected = true
		}
		if strings.Contains(l, "failed to create typed patch object") {
			rejected = true
		}
		if len(lines) < InstallErrorMaxLines {
			lines = append(lines, l)
		}
		for _, m := range crdNameInError.FindAllStringSubmatch(l, -1) {
			name := m[1] + m[2]
			if !seen[name] {
				seen[name] = true
				crds = append(crds, name)
			}
		}
	}
	if !rejected {
		return nil
	}
	return &InstallError{Phase: "apply", Exit: ae.exit, Lines: lines, CRDs: crds}
}

// apply applies manifests server-side and waits for CRDs to be established.
func (k kube) apply(ctx context.Context, manifest []byte) error {
	_, errb, exit := k.run(ctx, "kubectl", k.args("apply", "--server-side", "--force-conflicts", "-f", "-"), manifest)
	if exit != 0 {
		return &applyError{exit: exit, stderr: strings.TrimSpace(string(errb))}
	}
	return nil
}

// How long a version the definition serves may stay out of the server's own
// resource list before "not served" counts, how often the list is read and how
// long one read may take. servedSleep is a variable so a test does not wait.
var (
	servedWait  = 20 * time.Second
	servedRead  = 10 * time.Second
	servedPoll  = time.Second
	servedSleep = func(ctx context.Context, d time.Duration) {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
)

// listsVersion reports whether the server's own list of one group version
// (GET /apis/<group>/<version>) names the Kind. Only NotFound says the list is
// not there yet; a read without a usable answer is an error. Subresources (a
// name with "/") are not APIs of their own.
func (k kube) listsVersion(ctx context.Context, group, version, kind string) (bool, error) {
	path := "/apis/" + group + "/" + version
	out, err := k.raw(ctx, path)
	if err != nil {
		if strings.Contains(err.Error(), "Error from server (NotFound)") {
			return false, nil
		}
		return false, err
	}
	var list struct {
		Kind      string `json:"kind"`
		Resources []struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if list.Kind != "APIResourceList" {
		return false, fmt.Errorf("%s: not an APIResourceList", path)
	}
	for _, r := range list.Resources {
		if r.Kind == kind && !strings.Contains(r.Name, "/") {
			return true, nil
		}
	}
	return false, nil
}

// awaitListed reads the server's list of the group version until it names
// the Kind or servedWait has passed. That deadline is checked only between
// reads, so it never cuts off a read; each read has its own servedRead limit,
// and the wait ends within servedWait plus servedRead. A read that fails or
// exceeds its limit is an error, as is a canceled run. waited is the poll
// interval summed over the sleeps.
func (k kube) awaitListed(ctx context.Context, group, version, kind string) (listed bool, waited time.Duration, err error) {
	deadline, cancel := context.WithTimeout(ctx, servedWait)
	defer cancel()
	for {
		read, done := context.WithTimeout(ctx, servedRead)
		listed, err = k.listsVersion(read, group, version, kind)
		done()
		if err != nil || listed || waited >= servedWait {
			return listed, waited, err
		}
		servedSleep(deadline, servedPoll)
		waited += servedPoll
		if ctx.Err() != nil {
			return false, waited, ctx.Err()
		}
		// The deadline passed between two answered reads: still not listed.
		if deadline.Err() != nil {
			return false, waited, nil
		}
	}
}

// waitEstablished waits for the named CRDs to be established. A definition
// applied a moment ago may have no status.conditions yet, which kubectl
// wait reports as an accessor error instead of waiting; that is retried.
func (k kube) waitEstablished(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	args := append([]string{"wait", "--for=condition=Established", "--timeout=120s", "crd"}, names...)
	var errb []byte
	var exit int
	for attempt := 0; attempt < 30; attempt++ {
		_, errb, exit = k.run(ctx, "kubectl", k.args(args...), nil)
		if exit == 0 {
			return nil
		}
		if !strings.Contains(string(errb), "accessor error") {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("kubectl wait: exit %d: %s", exit, strings.TrimSpace(string(errb)))
}

// deleteCRDs removes the named CRDs and waits for them to go.
func (k kube) deleteCRDs(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	args := append([]string{"delete", "--ignore-not-found", "--wait=true", "--timeout=180s", "crd"}, names...)
	var errb []byte
	var exit int
	// Deleting many definitions at once can outlast the wait on a busy API
	// server; the second attempt only waits for what is still there.
	for attempt := 0; attempt < 2; attempt++ {
		_, errb, exit = k.run(ctx, "kubectl", k.args(args...), nil)
		if exit == 0 {
			return nil
		}
		if !strings.Contains(string(errb), "timed out") {
			break
		}
	}
	return fmt.Errorf("kubectl delete crd: exit %d: %s", exit, strings.TrimSpace(string(errb)))
}

// getCRDs reads the named CRDs back from the cluster.
func (k kube) getCRDs(ctx context.Context, names []string) ([]CRDDef, error) {
	if len(names) == 0 {
		return nil, nil
	}
	args := append([]string{"get", "-o", "json", "crd"}, names...)
	out, errb, exit := k.run(ctx, "kubectl", k.args(args...), nil)
	if exit != 0 {
		return nil, fmt.Errorf("kubectl get crd: exit %d: %s", exit, strings.TrimSpace(string(errb)))
	}
	var list struct {
		Items []json.RawMessage `json:"items"`
		Kind  string            `json:"kind"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("kubectl get crd: %w", err)
	}
	items := list.Items
	if list.Kind == "CustomResourceDefinition" {
		items = []json.RawMessage{out}
	}
	var defs []CRDDef
	for _, item := range items {
		var obj map[string]any
		if err := json.Unmarshal(item, &obj); err != nil {
			return nil, fmt.Errorf("kubectl get crd: %w", err)
		}
		def, ok := crdFromObject(obj)
		if !ok {
			return nil, fmt.Errorf("kubectl get crd: an item is not a CustomResourceDefinition")
		}
		defs = append(defs, def)
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].Name < defs[j].Name })
	return defs, nil
}

// maxFieldMessage bounds the server message kept for a crd-field dry run: the
// causes of a refusal can span several lines.
const maxFieldMessage = 2000

// dryRunCreateStrict submits an object with `kubectl create
// --dry-run=server --validate=strict`: the API server's strict field
// validation reports unknown fields as errors. The answer is read by
// fieldAnswer, which keeps every line of it (bounded): a refusal lists one
// cause per line.
func (k kube) dryRunCreateStrict(ctx context.Context, manifest []byte) ServerTry {
	_, errb, exit := k.run(ctx, "kubectl", k.args("create", "--dry-run=server", "--validate=strict", "-f", "-"), manifest)
	return fieldAnswer(exit, string(errb))
}

// getCRDObject reads one CRD back from the cluster as JSON.
func (k kube) getCRDObject(ctx context.Context, name string) (map[string]any, error) {
	out, errb, exit := k.run(ctx, "kubectl", k.args("get", "-o", "json", "crd", name), nil)
	if exit != 0 {
		return nil, fmt.Errorf("kubectl get crd %s: exit %d: %s", name, exit, strings.TrimSpace(string(errb)))
	}
	var obj map[string]any
	if err := json.Unmarshal(out, &obj); err != nil {
		return nil, fmt.Errorf("kubectl get crd %s: %w", name, err)
	}
	return obj, nil
}
