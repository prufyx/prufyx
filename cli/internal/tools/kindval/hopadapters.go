// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// envRunner executes one command with exactly the environment it is given.
type envRunner func(ctx context.Context, env []string, name string, args []string, stdin []byte) (stdout, stderr []byte, exit int)

// hopCallTimeout bounds one call of helm or kubectl: longer than the longest
// wait budget of a claim, so that a call that hangs ends.
const hopCallTimeout = 45 * time.Minute

// execEnvRunner runs real processes. The process gets the environment it is
// given and nothing of its parent's.
func execEnvRunner(ctx context.Context, env []string, name string, args []string, stdin []byte) ([]byte, []byte, int) {
	ctx, cancel := context.WithTimeout(ctx, hopCallTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append([]string{}, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	exit := 0
	if err := cmd.Run(); err != nil {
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

// hopEnvNames is the closed list of the variables helm and kubectl get: a
// search path, a home and a temporary directory of the run, the three
// directories helm keeps its state in, and a locale. Nothing else of the
// environment of the tool reaches them: no credential, no proxy, no cloud or
// registry setting.
var hopEnvNames = []string{"PATH", "HOME", "TMPDIR", "HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME", "LANG"}

// hopEnv is the environment of helm and kubectl: the closed list, with its
// state under the working directory of the run.
func hopEnv(path, workdir string) []string {
	return []string{
		"PATH=" + path,
		"HOME=" + workdir,
		"TMPDIR=" + workdir,
		"HELM_CACHE_HOME=" + filepath.Join(workdir, "helm", "cache"),
		"HELM_CONFIG_HOME=" + filepath.Join(workdir, "helm", "config"),
		"HELM_DATA_HOME=" + filepath.Join(workdir, "helm", "data"),
		"LANG=C",
	}
}

// helmCLI is helm, run with a fixed environment against one kubeconfig.
type helmCLI struct {
	run        envRunner
	env        []string
	kubeconfig string
	context    string
}

func (h helmCLI) do(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, int) {
	return h.run(ctx, h.env, "helm", args, stdin)
}

func (h helmCLI) Version(ctx context.Context) (string, error) {
	out, errb, exit := h.do(ctx, nil, "version", "--template", "{{.Version}}")
	if exit != 0 {
		return "", fmt.Errorf("helm version: exit %d: %s", exit, firstLine(strings.TrimSpace(string(errb))))
	}
	return strings.TrimSpace(string(out)), nil
}

// Pull fetches a chart of an https repository by --repo, of an oci
// repository by its reference. Nothing that weakens the transport is passed,
// and no credential: a repository that needs one is no public repository.
func (h helmCLI) Pull(ctx context.Context, repository, name, version, dir string) (string, error) {
	args := []string{"pull", name, "--repo", repository, "--version", version, "--destination", dir}
	if strings.HasPrefix(repository, "oci://") {
		args = []string{"pull", strings.TrimRight(repository, "/") + "/" + name, "--version", version, "--destination", dir}
	}
	if _, errb, exit := h.do(ctx, nil, args...); exit != 0 {
		return "", fmt.Errorf("helm pull: exit %d: %s", exit, firstLine(strings.TrimSpace(string(errb))))
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*.tgz"))
	if err != nil || len(matches) != 1 {
		return "", errors.New("helm pull did not leave exactly one package")
	}
	return matches[0], nil
}

func (h helmCLI) Install(ctx context.Context, req helmRequest) helmOutcome {
	return h.apply(ctx, "install", req, "--create-namespace")
}

func (h helmCLI) Upgrade(ctx context.Context, req helmRequest) helmOutcome {
	return h.apply(ctx, "upgrade", req)
}

// apply runs an install or an upgrade and waits for it; the release is never
// rolled back, since a rollback would erase what the hop is there to see.
func (h helmCLI) apply(ctx context.Context, verb string, req helmRequest, extra ...string) helmOutcome {
	args := []string{verb, req.Release, req.Package, "--namespace", req.Namespace, "--values", req.Values, "--wait", "--timeout", strconv.Itoa(int(req.Timeout/time.Second)) + "s", "--kubeconfig", h.kubeconfig, "--kube-context", h.context}
	_, errb, exit := h.do(ctx, nil, append(args, extra...)...)
	return classifyHelm(exit, string(errb))
}

// refusedObjectRef finds the object a refusal names: Kind "name".
var refusedObjectRef = regexp.MustCompile(`\b([A-Z][A-Za-z]+) "([^"]+)"`)

// refusedObjectPhrase is the same, as kubectl prints it for a create: the
// capitalised kind of an Invalid refusal (The Deployment "x" is invalid), the
// lower-case plural resource of a Forbidden or an AlreadyExists one (configmaps
// "x" already exists). The phrase after the name keeps it from reading the
// object of "error when creating "STDIN"".
var refusedObjectPhrase = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9.]*) "([^"]+)" (?:is invalid|is forbidden|already exists)`)

// refusedObject reads the object a refusal names, in the form Kind/name.
func refusedObject(msg string) string {
	if m := refusedObjectPhrase.FindStringSubmatch(msg); m != nil {
		return m[1] + "/" + m[2]
	}
	if m := refusedObjectRef.FindStringSubmatch(msg); m != nil {
		return m[1] + "/" + m[2]
	}
	return ""
}

// kubectlReason reads the reason of a refusal that kubectl prints without the
// "Error from server" prefix: Invalid prints The Kind "x" is invalid.
func kubectlReason(msg string) string {
	switch {
	case strings.Contains(msg, "Error from server"):
		if m := serverReasonRef.FindStringSubmatch(msg); m != nil {
			return m[1]
		}
		return "Rejected"
	case strings.Contains(msg, "\" is invalid"):
		return "Invalid"
	}
	return ""
}

// serverReasonRef is the reason in "Error from server (Invalid)".
var serverReasonRef = regexp.MustCompile(`Error from server \(([A-Za-z]+)\)`)

// takenByCluster are the words of a port or an address the cluster cannot give.
const takenByCluster = `already allocated|failed to allocate`

// labRefusal are the words of a refusal that says nothing of the release: a
// quota, the rights of who asked, a namespace on its way out, a port or an
// address that is taken.
var labRefusal = regexp.MustCompile(`exceeded quota|failed quota|is forbidden: [Uu]ser "[^"]*"[^\n]*(?:cannot |attempting to grant RBAC)|because it is being terminated|` + takenByCluster)

// passingReason reports a message that names a reason of the server which
// does not refuse the object itself (a timeout, a throttle, an internal
// error, a conflict, anything unknown): every reason named must be one of
// deterministicReasons.
func passingReason(msg string) bool {
	for _, m := range serverReasonRef.FindAllStringSubmatch(msg, -1) {
		if !deterministicReasons[m[1]] {
			return true
		}
	}
	return false
}

// webhookNotCalled are the words of a webhook the server could not reach.
var webhookNotCalled = regexp.MustCompile(`failed calling webhook|failed to call webhook`)

// classifyHelm reads the exit and the message of an install or an upgrade.
// The first match of this order wins: the server was not reached; a webhook
// could not be called; the release did not come ready in the budget; the lab
// refused or the server gave a passing reason, which is no answer about the
// release; the server or an admission check refused an object; nothing was
// sent because helm refused the chart or its values; anything else is no
// answer.
func classifyHelm(exit int, stderr string) helmOutcome {
	msg := strings.TrimSpace(stderr)
	if exit == 0 {
		return helmOutcome{Kind: helmOK}
	}
	first := firstLine(msg)
	o := helmOutcome{Message: first}
	switch {
	case exit < 0 || transportFailure(msg):
		o.Kind = helmError
	case strings.Contains(msg, "failed calling webhook"):
		o.Kind, o.Reason = helmServerRefused, "InternalError"
	case strings.Contains(msg, "timed out waiting for the condition") || strings.Contains(msg, "context deadline exceeded"):
		o.Kind = helmTimedOut
	case labRefusal.MatchString(msg) || passingReason(msg):
		o.Kind = helmError
	case strings.Contains(msg, "is invalid"):
		o.Kind, o.Reason = helmServerRefused, "Invalid"
	case strings.Contains(msg, "is forbidden") || strings.Contains(msg, "denied the request") || strings.Contains(msg, "denied request"):
		o.Kind, o.Reason = helmServerRefused, "Forbidden"
	case serverReasonRef.MatchString(msg):
		o.Kind, o.Reason = helmServerRefused, serverReasonRef.FindStringSubmatch(msg)[1]
	case strings.Contains(msg, "values don't meet the specifications of the schema") || strings.Contains(msg, "template:") || strings.Contains(msg, "parse error") || strings.Contains(msg, "execution error") || strings.Contains(msg, "kubeVersion") || strings.Contains(msg, "Chart.yaml"):
		o.Kind = helmRejected
	default:
		o.Kind = helmError
	}
	if o.Kind == helmServerRefused && o.Reason != "InternalError" {
		o.Object = refusedObject(msg)
	}
	return o
}

func (h helmCLI) Releases(ctx context.Context) ([]string, error) {
	out, errb, exit := h.do(ctx, nil, "list", "--all-namespaces", "--all", "--output", "json", "--kubeconfig", h.kubeconfig, "--kube-context", h.context)
	if exit != 0 {
		return nil, fmt.Errorf("helm list: exit %d: %s", exit, firstLine(strings.TrimSpace(string(errb))))
	}
	var list []struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("helm list: %w", err)
	}
	names := make([]string, 0, len(list))
	for _, r := range list {
		names = append(names, r.Namespace+"/"+r.Name)
	}
	return names, nil
}

func (h helmCLI) Uninstall(ctx context.Context, release, namespace string) error {
	_, errb, exit := h.do(ctx, nil, "uninstall", release, "--namespace", namespace, "--wait", "--timeout", "180s", "--kubeconfig", h.kubeconfig, "--kube-context", h.context)
	if exit != 0 && !strings.Contains(string(errb), "not found") {
		return fmt.Errorf("helm uninstall: exit %d: %s", exit, firstLine(strings.TrimSpace(string(errb))))
	}
	return nil
}

// kubectlCluster is kubectl, run with a fixed environment against one
// kubeconfig.
type kubectlCluster struct {
	run        envRunner
	env        []string
	kubeconfig string
	context    string
}

func (k kubectlCluster) do(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, int) {
	return k.run(ctx, k.env, "kubectl", append([]string{"--kubeconfig", k.kubeconfig, "--context", k.context}, args...), stdin)
}

// getJSON reads one kubectl get as JSON into v.
func (k kubectlCluster) getJSON(ctx context.Context, v any, args ...string) error {
	out, errb, exit := k.do(ctx, nil, append([]string{"get"}, append(args, "-o", "json")...)...)
	if exit != 0 {
		return fmt.Errorf("kubectl get %s: exit %d: %s", args[0], exit, firstLine(strings.TrimSpace(string(errb))))
	}
	return json.Unmarshal(out, v)
}

// nodeList is the part of a node list a run records.
type nodeList struct {
	Items []struct {
		Metadata struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			ProviderID string `json:"providerID"`
		} `json:"spec"`
		Status struct {
			NodeInfo struct {
				Architecture            string `json:"architecture"`
				ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
			} `json:"nodeInfo"`
		} `json:"status"`
	} `json:"items"`
}

// nodesOf names the nodes by role and ordinal, in name order, and says
// whether every node is a kind node and the nodes agree on architecture and
// runtime.
func nodesOf(list nodeList) (nodes []HopNode, arch, runtime string, kind bool) {
	items := list.Items
	sort.Slice(items, func(i, j int) bool { return items[i].Metadata.Name < items[j].Metadata.Name })
	kind = len(items) > 0
	counts := map[string]int{}
	for i, n := range items {
		roles := []string{}
		if _, ok := n.Metadata.Labels["node-role.kubernetes.io/control-plane"]; ok {
			roles = append(roles, "control-plane")
		}
		if _, ok := n.Metadata.Labels["node-role.kubernetes.io/worker"]; ok || len(roles) == 0 {
			roles = append(roles, "worker")
		}
		nodes = append(nodes, HopNode{Name: roles[0] + "-" + strconv.Itoa(counts[roles[0]]), Roles: roles})
		counts[roles[0]]++
		kind = kind && strings.HasPrefix(n.Spec.ProviderID, "kind://")
		a, r := n.Status.NodeInfo.Architecture, n.Status.NodeInfo.ContainerRuntimeVersion
		if i == 0 {
			arch, runtime = a, r
		} else if a != arch || r != runtime {
			kind = false
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	return nodes, arch, runtime, kind
}

func (k kubectlCluster) Info(ctx context.Context) (clusterInfo, error) {
	var info clusterInfo
	if k.context == "" {
		return info, errors.New("no pinned kube context")
	}
	current := k.context
	vout, verr, vexit := k.do(ctx, nil, "get", "--raw", "/version")
	if vexit != 0 {
		return info, fmt.Errorf("kubectl get --raw /version: exit %d: %s", vexit, firstLine(strings.TrimSpace(string(verr))))
	}
	var ver struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := json.Unmarshal(vout, &ver); err != nil {
		return info, fmt.Errorf("/version: %w", err)
	}
	version := ver.GitVersion
	var ns struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := k.getJSON(ctx, &ns, "namespace", "kube-system"); err != nil {
		return info, err
	}
	var nodes nodeList
	if err := k.getJSON(ctx, &nodes, "nodes"); err != nil {
		return info, err
	}
	var kindNodes bool
	info.Nodes, info.Architecture, info.ContainerRuntimeVersion, kindNodes = nodesOf(nodes)
	info.ServerVersion, info.ClusterUID = version, ns.Metadata.UID
	// Both signs: the context kind names, and the provider of every node.
	info.Kind = strings.HasPrefix(current, "kind-") && kindNodes
	return info, nil
}

func (k kubectlCluster) Namespaces(ctx context.Context) ([]string, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "namespaces"); err != nil {
		return nil, err
	}
	out := []string{}
	for _, i := range list.Items {
		out = append(out, i.Metadata.Name)
	}
	sort.Strings(out)
	return out, nil
}

func (k kubectlCluster) CRDs(ctx context.Context) ([]HopCRDRef, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Versions []struct {
					Name   string `json:"name"`
					Served bool   `json:"served"`
				} `json:"versions"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "crd"); err != nil {
		return nil, err
	}
	out := []HopCRDRef{}
	for _, i := range list.Items {
		ref := HopCRDRef{Name: i.Metadata.Name, Versions: []string{}}
		for _, v := range i.Spec.Versions {
			if v.Served {
				ref.Versions = append(ref.Versions, v.Name)
			}
		}
		sort.Strings(ref.Versions)
		out = append(out, ref)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// answerOf classifies the answer of kubectl to a create: accepted, rejected
// by the server with its reason and object, or no answer. A rejection is one
// of deterministicReasons or an admission check's denial; when unsure, the
// answer is no rejection.
func answerOf(exit int, stderr string) clusterAnswer {
	msg := strings.TrimSpace(stderr)
	if exit == 0 {
		return clusterAnswer{Outcome: answerAccepted}
	}
	a := clusterAnswer{Message: firstLine(msg)}
	reason := kubectlReason(msg)
	unnamed := reason == "Rejected" && !strings.Contains(msg, "denied the request") && !strings.Contains(msg, "denied request")
	if exit < 0 || transportFailure(msg) || labRefusal.MatchString(msg) || webhookNotCalled.MatchString(msg) || passingReason(msg) || reason == "" || unnamed {
		a.Outcome = answerError
		return a
	}
	a.Outcome, a.Reason = answerRejected, reason
	a.Object = refusedObject(msg)
	return a
}

func (k kubectlCluster) Create(ctx context.Context, namespace string, manifest []byte) clusterAnswer {
	_, errb, exit := k.do(ctx, manifest, "create", "--namespace", namespace, "-f", "-")
	return answerOf(exit, string(errb))
}

func (k kubectlCluster) DryRun(ctx context.Context, namespace string, manifest []byte) clusterAnswer {
	_, errb, exit := k.do(ctx, manifest, "apply", "--dry-run=server", "--namespace", namespace, "-f", "-")
	return answerOf(exit, string(errb))
}

// identity is the manifest that names one object and nothing else.
func identity(apiVersion, kind, namespace, name string) []byte {
	b, _ := json.Marshal(map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]string{"name": name, "namespace": namespace}})
	return b
}

func (k kubectlCluster) Exists(ctx context.Context, apiVersion, kind, namespace, name string) (bool, error) {
	_, errb, exit := k.do(ctx, identity(apiVersion, kind, namespace, name), "get", "-f", "-", "-o", "name")
	switch {
	case exit == 0:
		return true, nil
	case strings.Contains(string(errb), "(NotFound)"):
		return false, nil
	}
	return false, fmt.Errorf("kubectl get: exit %d: %s", exit, firstLine(strings.TrimSpace(string(errb))))
}

func (k kubectlCluster) Condition(ctx context.Context, apiVersion, kind, namespace, name string, c HopCondition) (bool, error) {
	_, errb, exit := k.do(ctx, identity(apiVersion, kind, namespace, name), "wait", "-f", "-", "--for=condition="+c.Type+"="+strings.ToLower(c.Status), "--timeout="+strconv.Itoa(c.TimeoutSeconds)+"s")
	switch {
	case exit == 0:
		return true, nil
	case strings.Contains(string(errb), "timed out waiting for the condition") || strings.Contains(string(errb), "(NotFound)"):
		return false, nil
	}
	return false, fmt.Errorf("kubectl wait: exit %d: %s", exit, firstLine(strings.TrimSpace(string(errb))))
}

// workloadList is the part of the workloads and pods of a namespace the
// readiness reads.
type workloadList struct {
	Items []struct {
		Kind     string `json:"kind"`
		Metadata struct {
			Name            string `json:"name"`
			Generation      int64  `json:"generation"`
			OwnerReferences []struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			} `json:"ownerReferences"`
		} `json:"metadata"`
		Spec struct {
			Replicas *int `json:"replicas"`
		} `json:"spec"`
		Status struct {
			ObservedGeneration     int64  `json:"observedGeneration"`
			Replicas               int    `json:"replicas"`
			UpdatedReplicas        int    `json:"updatedReplicas"`
			AvailableReplicas      int    `json:"availableReplicas"`
			ReadyReplicas          int    `json:"readyReplicas"`
			DesiredNumberScheduled int    `json:"desiredNumberScheduled"`
			NumberReady            int    `json:"numberReady"`
			UpdatedNumberScheduled int    `json:"updatedNumberScheduled"`
			Phase                  string `json:"phase"`
			Conditions             []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
				Reason string `json:"reason"`
			} `json:"conditions"`
			ContainerStatuses []struct {
				Name         string `json:"name"`
				Image        string `json:"image"`
				ImageID      string `json:"imageID"`
				Ready        bool   `json:"ready"`
				RestartCount int    `json:"restartCount"`
				State        struct {
					Waiting struct {
						Reason string `json:"reason"`
					} `json:"waiting"`
				} `json:"state"`
				LastState struct {
					Terminated struct {
						ExitCode int    `json:"exitCode"`
						Reason   string `json:"reason"`
					} `json:"terminated"`
				} `json:"lastState"`
			} `json:"containerStatuses"`
		} `json:"status"`
	} `json:"items"`
}

// workloadsReady reads a list of workloads and pods: ready when every
// deployment, stateful set and daemon set has all its replicas, current and
// available; the pods that are not ready give the unready entries and, for an
// image that cannot be pulled, a pod that cannot be scheduled or a container
// killed for memory, a failure code.
func workloadsReady(list workloadList) hopReadiness {
	rd := hopReadiness{Ready: true, Unready: []UnreadyWorkload{}}
	for _, w := range list.Items {
		want := 1
		if w.Spec.Replicas != nil {
			want = *w.Spec.Replicas
		}
		st := w.Status
		switch w.Kind {
		case "Deployment":
			if st.ObservedGeneration < w.Metadata.Generation || st.Replicas != want || st.UpdatedReplicas != want || st.AvailableReplicas != want {
				rd.Ready = false
			}
		case "StatefulSet":
			if st.ObservedGeneration < w.Metadata.Generation || st.ReadyReplicas != want || st.UpdatedReplicas != want {
				rd.Ready = false
			}
		case "DaemonSet":
			if st.ObservedGeneration < w.Metadata.Generation || st.NumberReady != st.DesiredNumberScheduled || st.UpdatedNumberScheduled != st.DesiredNumberScheduled {
				rd.Ready = false
			}
		case "Pod":
			if st.Phase == "Succeeded" {
				continue
			}
			for _, c := range st.Conditions {
				if c.Type == "PodScheduled" && c.Status == "False" && c.Reason == "Unschedulable" {
					rd.Failure = ReasonUnschedulable
				}
			}
			for _, cs := range st.ContainerStatuses {
				if cs.Ready {
					continue
				}
				reason := cs.State.Waiting.Reason
				switch {
				case reason == "ErrImagePull" || reason == "ImagePullBackOff":
					rd.Failure = ReasonImagePullFailed
				case cs.LastState.Terminated.Reason == "OOMKilled":
					rd.Failure = ReasonOOMKilled
				}
				rd.Unready = append(rd.Unready, UnreadyWorkload{Workload: podWorkload(w.Kind, w.Metadata.Name, w.Metadata.OwnerReferences[:min(1, len(w.Metadata.OwnerReferences))]), Container: cs.Name, Reason: reason, ExitCode: cs.LastState.Terminated.ExitCode, Terminations: cs.RestartCount})
			}
		}
	}
	return rd
}

// podWorkload names the workload a pod belongs to by its first owner: a
// deployment through its replica set, else the owner itself, else the pod. No
// pod name is kept.
func podWorkload(kind, name string, owners []struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}) string {
	if len(owners) == 0 {
		return "Pod/" + name
	}
	o := owners[0]
	if o.Kind == "ReplicaSet" {
		if i := strings.LastIndex(o.Name, "-"); i > 0 {
			return "Deployment/" + o.Name[:i]
		}
	}
	return o.Kind + "/" + o.Name
}

func (k kubectlCluster) Readiness(ctx context.Context, namespace string) (hopReadiness, error) {
	var list workloadList
	if err := k.getJSON(ctx, &list, "deployments,statefulsets,daemonsets,pods", "--namespace", namespace); err != nil {
		return hopReadiness{}, err
	}
	return workloadsReady(list), nil
}

func (k kubectlCluster) Images(ctx context.Context, namespace string) ([]HopImage, error) {
	var list workloadList
	if err := k.getJSON(ctx, &list, "pods", "--namespace", namespace); err != nil {
		return nil, err
	}
	out := []HopImage{}
	for _, w := range list.Items {
		for _, cs := range w.Status.ContainerStatuses {
			if cs.Image != "" && cs.ImageID != "" {
				out = append(out, HopImage{Image: cs.Image, ImageID: cs.ImageID})
			}
		}
	}
	return out, nil
}

func (k kubectlCluster) DeleteNamespace(ctx context.Context, namespace string) error {
	_, errb, exit := k.do(ctx, nil, "delete", "namespace", namespace, "--ignore-not-found", "--wait=true", "--timeout=180s")
	if exit != 0 {
		return fmt.Errorf("kubectl delete namespace: exit %d: %s", exit, firstLine(strings.TrimSpace(string(errb))))
	}
	return nil
}

func (k kubectlCluster) DeleteCRDs(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	_, errb, exit := k.do(ctx, nil, append([]string{"delete", "crd", "--ignore-not-found", "--wait=true", "--timeout=180s"}, names...)...)
	if exit != 0 {
		return fmt.Errorf("kubectl delete crd: exit %d: %s", exit, firstLine(strings.TrimSpace(string(errb))))
	}
	return nil
}

func cmdHop(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hop", flag.ContinueOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig of the kind cluster")
	line := fs.String("line", "", "release line of the cluster (1.34)")
	image := fs.String("image", "", "node image reference, pinned by @sha256: digest")
	observed := fs.String("observed-digests", "", "repository digests of the image the node container runs (docker inspect), comma or space separated")
	clusterConfig := fs.String("cluster-config", "", "the cluster configuration file the cluster was created from")
	claimsPath := fs.String("claims", "", "claims file (v4) with the addon-hop claims to run")
	out := fs.String("out", "", "hop run file to write; it must not exist")
	var ids boxNames
	fs.Var(&ids, "id", "run only the addon-hop claim with this id (repeatable)")
	var boxes boxNames
	fs.Var(&boxes, "redact-box", "name of a build or gate box, redacted from every free text and refused by the reader (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kubeconfig == "" || *line == "" || *clusterConfig == "" || *claimsPath == "" || *out == "" {
		return errors.New("--kubeconfig, --line, --cluster-config, --claims and --out are required")
	}
	if err := requireDigest(*image); err != nil {
		return err
	}
	before := redactBoxes
	redactBoxes = append(redactBoxes, boxes...)
	defer func() { redactBoxes = before }()
	claims, err := loadClaims(*claimsPath)
	if err != nil {
		return err
	}
	if claims.Schema != ClaimsSchemaV4 {
		return fmt.Errorf("--claims needs a %s file", ClaimsSchemaV4)
	}
	var selected []Claim
	for _, c := range claims.Claims {
		if c.Kind == KindAddonHop && (len(ids) == 0 || oneOf(c.ID, ids...)) {
			selected = append(selected, c)
		}
	}
	if len(selected) == 0 {
		return errors.New("the claims file holds no addon-hop claim to run")
	}
	if err := hopPreflight(selected); err != nil {
		return err
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s exists: a run file is never overwritten", *out)
	}
	configDigest, err := fileDigest(*clusterConfig)
	if err != nil {
		return err
	}
	workdir, err := os.MkdirTemp("", "kindval-hop-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workdir)
	env := hopEnv(hopSearchPath(), workdir)
	// The context is read once; every later call of helm and kubectl is pinned
	// to it, so that a switch of the current context in the file during the run
	// moves nothing to another cluster.
	cout, cerr, cexit := execEnvRunner(ctx, env, "kubectl", []string{"--kubeconfig", *kubeconfig, "config", "current-context"}, nil)
	if cexit != 0 {
		return fmt.Errorf("kubectl config current-context: exit %d: %s", cexit, firstLine(strings.TrimSpace(string(cerr))))
	}
	pinned := strings.TrimSpace(string(cout))
	if pinned == "" {
		return errors.New("the kubeconfig has no current context")
	}
	r := &hopRunner{
		helm:     helmCLI{run: execEnvRunner, env: env, kubeconfig: *kubeconfig, context: pinned},
		cluster:  kubectlCluster{run: execEnvRunner, env: env, kubeconfig: *kubeconfig, context: pinned},
		resolver: netResolver{},
		clock:    systemClock{},
		workdir:  workdir,
	}
	run, err := r.runHops(ctx, selected, hopRunConfig{Line: *line, Image: *image, Observed: splitDigests(*observed), ClusterConfigDigest: configDigest})
	if err != nil {
		return err
	}
	return writeHopRun(*out, run)
}

// hopSearchPath is where helm and kubectl are looked for: the search path of
// the tool, the one variable of its environment they are given.
func hopSearchPath() string {
	if p := os.Getenv("PATH"); p != "" {
		return p
	}
	return "/usr/local/bin:/usr/bin:/bin"
}
