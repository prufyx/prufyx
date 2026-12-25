// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// A value of the files is printed only when it is an image reference, an
// apiVersion or a kind, or a number, a switch, a quantity or a word of the API
// in a field the API defines. These tests plant a made-up word in every other
// place and look for it in every output.

// planted writes one side: PLANT is the word, NUMBER a number and ENCODED the
// word in base64.
func planted(text string, side int) string {
	return strings.NewReplacer(
		"PLANT", []string{"zqxwold", "zqxwnew"}[side],
		"NUMBER", []string{"73519201", "73519202"}[side],
		"ENCODED", []string{"enFxd29sZA==", "enFxd25ldw=="}[side],
	).Replace(text)
}

// plantedMarks are the pieces no output may hold.
var plantedMarks = []string{"zqxw", "735192", "enfxd"}

func plantedCases() map[string]string {
	container := func(more string) string { return valuesHead + more }
	env := func(name, value string) string {
		return container("        env: [{name: " + name + ", value: \"" + value + "\"}]\n")
	}
	args := func(list string) string { return container("        args: [" + list + "]\n") }
	command := func(list string) string { return container("        command: [" + list + "]\n") }
	pod := func(more string) string { return valuesHead + more }
	object := func(head, body string) string { return "---\n" + head + "\n" + body + "\n" }
	custom := func(spec string) string {
		return object("apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: w, namespace: shop}", "spec: "+spec)
	}
	annotated := func(value string) string {
		return strings.Replace(valuesHead, "  namespace: shop\n", "  namespace: shop\n  annotations: {example.com/note: \""+value+"\"}\n", 1)
	}
	templateAnnotated := func(value string) string {
		return strings.Replace(valuesHead, "      labels: {app: web}\n", "      labels: {app: web}\n      annotations: {example.com/note: \""+value+"\"}\n", 1)
	}
	serviceSpec := func(spec string) string {
		return object("apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}", "spec: "+spec)
	}
	deployment := func(spec string) string {
		return object("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: shop}", "spec: "+spec)
	}
	set := func(spec string) string {
		return object("apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db, namespace: shop}", "spec: "+spec)
	}
	hook := func(body string) string {
		return object("apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata: {name: h}",
			"webhooks:\n- name: a.example.com\n  "+body)
	}
	return map[string]string{
		"env, odd name":            env("KENNWORT", "PLANT"),
		"env, neutral name":        env("MODE", "PLANT"),
		"env, a number":            env("MODE", "NUMBER"),
		"env, a quantity":          env("MODE", "NUMBERGi"),
		"env, name that is none":   env("\"p@ss\"", "PLANT"),
		"env, user flag":           env("OPTS", "-u admin -p PLANT"),
		"env, password flag":       env("OPTS", "--password PLANT"),
		"env, requirepass":         env("OPTS", "--requirepass PLANT"),
		"env, words":               env("OPTS", "password PLANT"),
		"env, bearer":              env("HEADER", "Bearer PLANT"),
		"env, basic":               env("HEADER", "Basic ENCODED"),
		"env, base64":              env("MODE", "ENCODED"),
		"env, user and word":       env("MODE", "admin:PLANT"),
		"env, from a field":        container("        env: [{name: MODE, valueFrom: {fieldRef: {fieldPath: PLANT}}}]\n"),
		"envFrom":                  container("        envFrom: [{configMapRef: {name: PLANT}}]\n"),
		"command":                  command("run, PLANT"),
		"argument pair":            args("--password, PLANT"),
		"requirepass pair":         args("--requirepass, PLANT"),
		"short flags":              args("-u, admin, -p, PLANT"),
		"joined argument":          args("--admin-login=PLANT"),
		"user argument":            args("--user=admin:PLANT"),
		"define argument":          args("-Dlogin=PLANT"),
		"argument that is a word":  args("PLANT"),
		"argument number":          args("--port=NUMBER"),
		"annotation":               annotated("PLANT"),
		"annotation, sentence":     annotated("password is PLANT"),
		"annotation, number":       annotated("NUMBER"),
		"template annotation":      templateAnnotated("-u admin -p PLANT"),
		"label":                    strings.Replace(valuesHead, "  namespace: shop\n", "  namespace: shop\n  labels: {tier: PLANT}\n", 1),
		"version label":            strings.Replace(valuesHead, "  namespace: shop\n", "  namespace: shop\n  labels: {app.kubernetes.io/version: PLANT}\n", 1),
		"template label":           strings.Replace(valuesHead, "      labels: {app: web}\n", "      labels: {app: web, tier: PLANT}\n", 1),
		"selector":                 strings.Replace(valuesHead, "  selector: {matchLabels: {app: web}}\n", "  selector: {matchLabels: {app: web, tier: PLANT}}\n", 1),
		"node selector":            pod("      nodeSelector: {disk: PLANT}\n"),
		"custom field":             custom("{adminLogin: PLANT}"),
		"custom number":            custom("{adminLogin: NUMBER}"),
		"custom list":              custom("{words: [PLANT]}"),
		"custom named item":        custom("{items: [{name: PLANT, mode: a}]}"),
		"custom item of a name":    custom("{items: [{name: one, mode: PLANT}]}"),
		"custom nested":            custom("{a: {b: {c: PLANT}}}"),
		"custom added":             custom("{a: {PLANT: 1}, b: PLANT}"),
		"custom replicas":          custom("{replicas: NUMBER}"),
		"custom Deployment":        object("apiVersion: example.com/v1\nkind: Deployment\nmetadata: {name: c, namespace: shop}", "spec: {replicas: NUMBER, strategy: {type: PLANT}}"),
		"custom image field":       custom("{image: example/w:1.0.0, login: PLANT}"),
		"StorageClass parameters":  object("apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: fast}", "provisioner: example.com/d\nparameters: {adminlogin: PLANT, size: \"NUMBER\"}"),
		"provisioner":              object("apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: fast}", "provisioner: PLANT"),
		"driver attributes":        object("apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: v}", "spec: {csi: {driver: d, volumeHandle: PLANT, volumeAttributes: {login: PLANT}}}"),
		"ConfigMap":                object("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: shop}", "data: {login: PLANT, n: \"NUMBER\"}"),
		"ConfigMap immutable":      object("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: shop}", "data: {a: b}\nextra: PLANT"),
		"Secret":                   object("apiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: shop}", "type: PLANT\nstringData: {login: PLANT}"),
		"webhook address":          hook("clientConfig: {url: \"https://PLANT.example.com/PLANT\"}"),
		"webhook service":          hook("clientConfig: {service: {name: PLANT, namespace: shop, path: /PLANT, port: NUMBER}}"),
		"webhook policy":           hook("failurePolicy: PLANT"),
		"undefined field":          deployment("{loginWord: PLANT, loginNumber: NUMBER}"),
		"undefined pod field":      pod("      loginWord: PLANT\n"),
		"undefined container key":  container("        loginWord: PLANT\n"),
		"word for a number":        deployment("{replicas: PLANT}"),
		"object for a number":      deployment("{replicas: {PLANT: PLANT}}"),
		"list for a number":        deployment("{replicas: [PLANT]}"),
		"word for a switch":        pod("      hostNetwork: PLANT\n"),
		"word for a word":          deployment("{strategy: {type: PLANT}}"),
		"word for a quantity":      container("        resources: {limits: {cpu: PLANT}}\n"),
		"word for a percent":       deployment("{strategy: {rollingUpdate: {maxSurge: \"PLANT%\"}}}"),
		"word for a capability":    container("        securityContext: {capabilities: {add: [PLANT]}}\n"),
		"Service type":             serviceSpec("{type: PLANT}"),
		"port name":                serviceSpec("{ports: [{port: 80, targetPort: PLANT}]}"),
		"address":                  serviceSpec("{clusterIP: PLANT, externalName: PLANT}"),
		"service name":             set("{serviceName: PLANT}"),
		"storage class name":       set("{volumeClaimTemplates: [{metadata: {name: d}, spec: {storageClassName: PLANT, resources: {requests: {storage: 1Gi}}}}]}"),
		"service account":          pod("      serviceAccountName: PLANT\n"),
		"volume object":            pod("      volumes: [{name: v, configMap: {name: PLANT}}]\n"),
		"secret volume":            pod("      volumes: [{name: v, secret: {secretName: PLANT}}]\n"),
		"host path":                pod("      volumes: [{name: v, hostPath: {path: /PLANT}}]\n"),
		"mount path":               container("        volumeMounts: [{name: v, mountPath: /PLANT}]\n"),
		"probe command":            container("        livenessProbe: {exec: {command: [run, PLANT]}}\n"),
		"probe path":               container("        readinessProbe: {httpGet: {path: /PLANT, port: 80, httpHeaders: [{name: X, value: PLANT}]}}\n"),
		"role":                     object("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: r}", "rules: [{apiGroups: [PLANT], resources: [pods], resourceNames: [PLANT], verbs: [PLANT]}]"),
		"CronJob schedule":         object("apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: j, namespace: shop}", "spec: {schedule: PLANT, timeZone: PLANT}"),
		"Ingress host":             object("apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: i, namespace: shop}", "spec: {rules: [{host: PLANT.example.com}]}"),
		"definition default":       object("apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: ws.example.com}", "spec: {group: example.com, scope: Namespaced, names: {kind: W, plural: ws}, versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, properties: {login: {type: string, default: PLANT}}}}}]}"),
	}
}

func holdsPlanted(t *testing.T, name, format, out string) {
	t.Helper()
	for _, mark := range plantedMarks {
		if strings.Contains(strings.ToLower(out), mark) {
			t.Errorf("%s, %s: %q in\n%s", name, format, mark, out)
			return
		}
	}
}

// A word planted in any place off the list appears in no output: changed, added
// or removed, with and without --redact.
func TestCompareClosedListPlanted(t *testing.T) {
	switchCompare(t)
	for name, text := range plantedCases() {
		old, next := planted(text, 0), planted(text, 1)
		// A side of its own for an object that only one side writes.
		base := valuesHead
		if !strings.HasPrefix(text, valuesHead[:20]) || strings.HasPrefix(text, "---") {
			old, next = base+old, base+next
		}
		for side, pair := range map[string][2]string{"changed": {old, next}, "added": {base, next}, "removed": {old, base}} {
			for _, extra := range [][]string{{"--fail-on", "blocked"}, {"--redact"}} {
				for format, out := range valuesForms(t, pair[0], pair[1], extra...) {
					holdsPlanted(t, name+", "+side+" "+strings.Join(extra, " "), format, out)
				}
			}
		}
	}
}

// Files that no tool rendered, and files that are not accepted, print none
// either.
func TestCompareClosedListPlantedPlainAndRefused(t *testing.T) {
	switchCompare(t)
	for name, text := range plantedCases() {
		if strings.HasPrefix(text, "---") {
			text = valuesHead + text
		}
		for _, format := range []string{"human", "json", "markdown"} {
			_, stdout, stderr := compareRun(t, "--old", renderFile(t, "old.yaml", planted(text, 0)), "--new", renderFile(t, "new.yaml", planted(text, 1)),
				"--plain-files", "--to", "kubernetes=1.34.0", "--cluster-matches-old", "--format", format)
			holdsPlanted(t, name+", plain", format, stdout+stderr)
		}
	}
	for name, text := range map[string]string{
		"not YAML":     valuesHead + "  note: [PLANT\n",
		"key twice":    valuesHead + "  note: PLANT\n  note: PLANT\n",
		"merge key":    valuesHead + "  a: &a {note: PLANT}\n  b: {<<: *a}\n",
		"no object":    "just: PLANT\n",
		"loose entry":  valuesHead + "  note: {login:PLANT}\n",
		"wrong anchor": valuesHead + "  note: *PLANT\n",
	} {
		_, stdout, stderr := compareRun(t, "--old", renderFile(t, "old.yaml", planted(text, 0)), "--new", renderFile(t, "new.yaml", planted(text, 1)),
			"--plain-files", "--to", "kubernetes=1.34.0")
		holdsPlanted(t, name, "refused", stdout+stderr)
	}
}

// What is on the list is printed, and only that.
func TestCompareClosedListShows(t *testing.T) {
	switchCompare(t)
	side := func(replicas, strategy, cpu, pull, port, kind string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: shop}\nspec:\n  replicas: " + replicas +
			"\n  paused: " + map[string]string{"2": "false", "3": "true"}[replicas] + "\n  strategy: {type: " + strategy + "}\n" +
			"  selector: {matchLabels: {app: web}}\n  template:\n    metadata:\n      labels: {app: web}\n    spec:\n" +
			"      containers:\n      - name: web\n        image: registry.example/web:1.0.0\n        imagePullPolicy: " + pull +
			"\n        resources: {limits: {cpu: " + cpu + "}}\n" +
			"---\napiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\nspec: {type: " + kind + ", ports: [{port: " + port + "}]}\n"
	}
	_, stdout, _ := opening(t, side("2", "RollingUpdate", "500m", "Always", "80", "ClusterIP"), side("3", "Recreate", "\"2\"", "Never", "81", "NodePort"))
	for _, want := range []string{
		"spec.paused changed (false -> true)",
		"spec.replicas changed (2 -> 3)",
		`spec.strategy changed (type "RollingUpdate" -> "Recreate")`,
		`imagePullPolicy changed ("Always" -> "Never")`,
		`resources changed (limits.cpu "500m" -> "2")`,
		"spec.ports changed ([0].port 80 -> 81)",
		`spec.type changed ("ClusterIP" -> "NodePort")`,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("no %q in\n%s", want, stdout)
		}
	}
}
