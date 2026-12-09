// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// The chart of the hop controls is carried by the tool: nothing is fetched for
// it. One package per chart version, built the same way every time, so its
// digest is the digest the tool names.

// controlChartVersions are the versions of the embedded chart: the from chart
// of every control, and one to chart per control.
var controlChartVersions = map[string]bool{"0.1.0": true, "0.2.0": true, "0.3.0": true, "0.4.0": true, "0.5.0": true, "0.6.0": true, "0.7.0": true, "0.8.0": true, "0.9.0": true}

const controlService = `apiVersion: v1
kind: Service
metadata:
  name: kindval-control
spec:
  selector:
    app: kindval-control
  ports:
  - port: 80
`

// controlDeployment is the workload of the chart: it runs the given image and
// command, which only the crash-loop version changes.
func controlDeployment(image, command string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: kindval-control
spec:
  replicas: 1
  selector:
    matchLabels:
      app: kindval-control
  template:
    metadata:
      labels:
        app: kindval-control
    spec:
      containers:
      - name: control
        image: ` + image + command + `
`
}

const controlPause = "registry.k8s.io/pause:3.10"

// controlNamespaceSelector keeps the policy and the webhook of a control to
// the namespace of the control; indent is where the member starts.
func controlNamespaceSelector(indent int) string {
	pad := strings.Repeat(" ", indent)
	return "namespaceSelector:\n" + pad + "  matchLabels:\n" + pad + "    kubernetes.io/metadata.name: kindval-control"
}

// controlTemplates are the templates of one chart version. Every version
// holds the service and the workload; the others add the one thing their
// control needs: a values schema helm refuses, a manifest the server refuses,
// a workload that exits, a policy that refuses an object created after the
// upgrade, a webhook nobody serves.
func controlTemplates(version string) map[string]string {
	t := map[string]string{"templates/service.yaml": controlService, "templates/deployment.yaml": controlDeployment(controlPause, "")}
	switch version {
	case "0.3.0":
		t["values.schema.json"] = `{"type":"object","required":["kindvalControlRequired"]}` + "\n"
	case "0.4.0":
		t["templates/invalid.yaml"] = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: Kindval_Control_Invalid\n"
	case "0.5.0":
		t["templates/deployment.yaml"] = controlDeployment("registry.k8s.io/e2e-test-images/busybox:1.36.1-1", "\n        command: [\"/bin/sh\", \"-c\", \"exit 1\"]")
	case "0.6.0":
		t["templates/policy.yaml"] = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: kindval-control-deny
spec:
  failurePolicy: Fail
  matchConstraints:
    ` + controlNamespaceSelector(4) + `
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE"]
      resources: ["configmaps"]
  validations:
  - expression: "object.metadata.name != 'kindval-control-after'"
    message: "kindval control: this object is refused"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: kindval-control-deny
spec:
  policyName: kindval-control-deny
  validationActions: [Deny]
`
	case "0.7.0":
		t["templates/webhook.yaml"] = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: kindval-control-unserved
webhooks:
- name: unserved.kindval.test
  failurePolicy: Fail
  sideEffects: None
  admissionReviewVersions: ["v1"]
  ` + controlNamespaceSelector(2) + `
  rules:
  - apiGroups: [""]
    apiVersions: ["v1"]
    operations: ["CREATE"]
    resources: ["configmaps"]
  clientConfig:
    service:
      name: kindval-control-unserved
      namespace: kindval-control
      path: /validate
`
		t["templates/hook.yaml"] = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: kindval-control-hook\n  annotations:\n    helm.sh/hook: post-upgrade\n"
	}
	return t
}

// controlChartPackage is the package of the embedded chart of a version.
func controlChartPackage(version string) ([]byte, error) {
	if !controlChartVersions[version] {
		return nil, fmt.Errorf("no embedded control chart of version %q", version)
	}
	files := controlTemplates(version)
	files["Chart.yaml"] = fmt.Sprintf("apiVersion: v2\nname: kindval-control\nversion: %s\nappVersion: %q\ntype: application\n", version, version)
	return buildChartPackage("kindval-control", files)
}

// buildChartPackage is a chart package: a gzip of a tar of one directory,
// whose entries are sorted and whose times are zero, so the same bytes come
// out every time.
func buildChartPackage(dir string, files map[string]string) ([]byte, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, name := range names {
		body := files[name]
		hdr := &tar.Header{Name: dir + "/" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := io.WriteString(tw, body); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	if _, err := zw.Write(raw.Bytes()); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return packed.Bytes(), nil
}

// MaxChartPackage is the largest chart package the runner reads: a package
// that big is no add-on chart a hop needs.
const MaxChartPackage = 50 << 20

// maxChartYAML bounds the Chart.yaml read out of a package.
const maxChartYAML = 1 << 20

// chartMeta is what a package says of itself in its Chart.yaml.
type chartMeta struct {
	// Name of the chart.
	Name string `yaml:"name"`
	// Version of the chart.
	Version string `yaml:"version"`
	// AppVersion is the appVersion of the chart, its own string.
	AppVersion string `yaml:"appVersion"`
}

// readChartPackage reads the Chart.yaml of the one top-level directory of a
// chart package. A package that is not a gzip of a tar, that holds no
// Chart.yaml of its own top-level directory, or whose Chart.yaml is too large
// is refused.
func readChartPackage(data []byte) (chartMeta, error) {
	var meta chartMeta
	if len(data) > MaxChartPackage {
		return meta, errors.New("the chart package is larger than the runner reads")
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return meta, fmt.Errorf("the chart package is not a gzip: %v", err)
	}
	tr := tar.NewReader(io.LimitReader(zr, 4*MaxChartPackage))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return meta, errors.New("the chart package holds no Chart.yaml in its top-level directory")
		}
		if err != nil {
			return meta, fmt.Errorf("the chart package is not a tar: %v", err)
		}
		dir, file, ok := strings.Cut(hdr.Name, "/")
		if !ok || dir == "" || file != "Chart.yaml" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if hdr.Size > maxChartYAML {
			return meta, errors.New("the Chart.yaml of the package is too large")
		}
		body, err := io.ReadAll(io.LimitReader(tr, maxChartYAML))
		if err != nil {
			return meta, err
		}
		if err := yaml.Unmarshal(body, &meta); err != nil {
			return meta, fmt.Errorf("the Chart.yaml of the package is not YAML: %v", err)
		}
		return meta, nil
	}
}
