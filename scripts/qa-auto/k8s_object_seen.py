#!/usr/bin/env python3
"""What a user sees when a removed Kubernetes thing that is not a flag is used.

For each row the thing is created or configured on a kind cluster of the last
minor that had it and of the first one without it, next to a control with a
supported equivalent. Judging is in k8s_object_judge.py. A measurement, not
proof. Only kind clusters named k8sobj-* are made and deleted, at most PARALLEL
(default two) at a time. Node images must already be present unless PULL=1,
which pulls a missing one from NODE_REPO by digest and removes it afterwards.
Release binaries are those of the machine's own architecture.

Run in an isolated box with docker and kind:
  k8s_object_seen.py run [--only ID,ID] | report | cleanup
"""
import concurrent.futures
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time
import traceback

import k8s_object_judge as j

KIND = os.environ.get("KIND", os.path.expanduser("~/work/kind-tools/bin/kind"))
OUT = os.environ.get("OUT", os.path.expanduser("~/work/lc-k8sobj/out"))
PREFIX = "k8sobj-"
PARALLEL = int(os.environ.get("PARALLEL", "2"))
# An unknown machine fails here rather than fetching a binary that cannot run.
ARCH = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
NODE_REPO = os.environ.get("NODE_REPO", "kindest/node")
PULL = os.environ.get("PULL") == "1"
ADMIN = "/etc/kubernetes/admin.conf"
WORK = "/var/k8sobj"
POD_WAIT = 170

NODES = {
    21: ("1.21.14", "8a4e9bb3f415d2bb81629ce33ef9c76ba514c14d707f9797a01e3216376ba093"),
    22: ("1.22.17", "f5b2e5698c6c9d6d0adc419c0deae21a425c07d81bbf3b6a6834042f25d4fba2"),
    23: ("1.23.17", "14d0a9a892b943866d7e6be119a06871291c517d279aedb816a4b4bc0ec0a5b3"),
    24: ("1.24.17", "bad10f9b98d54586cba05a7eaa1b61c6b90bfc4ee174fdc43a7b75ca75c95e51"),
    25: ("1.25.16", "6110314339b3b44d10da7d27881849a87e092124afab5956f2e10ecdb463b025"),
    26: ("1.26.15", "c79602a44b4056d7e48dc20f7504350f1e87530fe953428b792def00bc1076dd"),
    27: ("1.27.16", "2d21a61643eafc439905e18705b8186f3296384750a835ad7a005dceb9546d20"),
    28: ("1.28.15", "a7c05c7ae043a0b8c818f5a06188bc2c4098f6cb59ca7d1856df00375d839251"),
    29: ("1.29.14", "8703bd94ee24e51b778d5556ae310c6c0fa67d761fae6379c8e0bb480e6fea29"),
    30: ("1.30.13", "397209b3d947d154f6641f2d0ce8d473732bd91c87d9575ade99049aa33cd648"),
    31: ("1.31.14", "6f86cf509dbb42767b6e79debc3f2c32e4ee01386f0489b3b2be24b0a55aac2b"),
    32: ("1.32.11", "5fc52d52a7b9574015299724bd68f183702956aa4a2116ae75a63cb574b35af8"),
    33: ("1.33.12", "3f5c8443c620245e4d355cfe09e96a91ead32ceaa569d3f1ca9edf0cb2fe2ff4"),
    34: ("1.34.11", "44e222ee2132dab25ff87301682f89eb82c7880ea3a1bf543bfe9708fd08d67d"),
    35: ("1.35.8", "07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0"),
    36: ("1.36.4", "099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed"),
    37: ("1.37.0", "a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"),
}

# ---------------------------------------------------------------- rows

ROWS = []


def row(rid, removed, thing, phase, subject, control):
    """phase orders the work inside one cluster; subject and control are
    (check name, parameters)."""
    ROWS.append({"id": rid, "removed": removed, "thing": thing, "phase": phase,
                 "subject": subject, "control": control})


VOLUMES = (
    ("22-scaleio", 22, "scaleIO", {"scaleIO": {"gateway": "http://127.0.0.1:1/api", "system": "s",
                                               "protectionDomain": "p", "storagePool": "q",
                                               "volumeName": "v", "secretRef": {"name": "sio"}}}),
    ("35-flocker", 25, "flocker", {"flocker": {"datasetName": "d"}}),
    ("35-quobyte", 25, "quobyte", {"quobyte": {"registry": "127.0.0.1:7861", "volume": "v"}}),
    ("35-storageos", 25, "storageos", {"storageos": {"volumeName": "v"}}),
    ("41-glusterfs", 26, "glusterfs", {"glusterfs": {"endpoints": "gl", "path": "v"}}),
    ("42-cinder", 26, "cinder", {"cinder": {"volumeID": "00000000-0000-0000-0000-000000000001"}}),
    ("46-ebs", 27, "awsElasticBlockStore", {"awsElasticBlockStore": {"volumeID": "vol-0123456789abcdef0"}}),
    ("46-azuredisk", 27, "azureDisk", {"azureDisk": {
        "diskName": "d", "kind": "Managed",
        "diskURI": "/subscriptions/x/resourceGroups/r/providers/Microsoft.Compute/disks/d"}}),
    ("51-azurefile", 28, "azureFile", {"azureFile": {"secretName": "azf", "shareName": "s"}}),
    ("58-vsphere", 30, "vsphereVolume", {"vsphereVolume": {"volumePath": "[ds] v.vmdk"}}),
    ("61-cephfs", 31, "cephfs", {"cephfs": {"monitors": ["127.0.0.1:6789"]}}),
    ("61-rbd", 31, "rbd", {"rbd": {"monitors": ["127.0.0.1:6789"], "image": "i"}}),
    ("71-gitrepo", 33, "gitRepo", {"gitRepo": {"repository": "https://example.invalid/r.git"}}),
    ("77-portworx", 36, "portworxVolume", {"portworxVolume": {"volumeID": "v"}}),
)
for _rid, _rel, _name, _vol in VOLUMES:
    row(_rid, _rel, "pod volume " + _name, "pods", ("volume", {"volume": _vol}),
        ("volume", {"volume": {"emptyDir": {}}}))

PROVISIONERS = (
    ("22-sc-scaleio", 22, "scaleio", {"gateway": "http://127.0.0.1:1/api", "system": "s",
                                      "protectionDomain": "p", "storagePool": "q", "secretRef": "sio"}),
    ("35-sc-flocker", 25, "flocker", {}),
    ("35-sc-quobyte", 25, "quobyte", {"quobyteAPIServer": "http://127.0.0.1:1", "registry": "127.0.0.1:7861",
                                      "adminSecretName": "sio", "adminSecretNamespace": "default"}),
    ("35-sc-storageos", 25, "storageos", {"adminSecretName": "sio", "adminSecretNamespace": "default"}),
    ("41-sc-glusterfs", 26, "glusterfs", {"resturl": "http://127.0.0.1:1"}),
    ("42-sc-cinder", 26, "cinder", {}),
    ("46-sc-ebs", 27, "aws-ebs", {}),
    ("46-sc-azuredisk", 27, "azure-disk", {}),
    ("51-sc-azurefile", 28, "azure-file", {}),
    ("58-sc-vsphere", 30, "vsphere-volume", {}),
    ("61-sc-rbd", 31, "rbd", {"monitors": "127.0.0.1:6789", "adminSecretName": "sio",
                              "adminSecretNamespace": "default", "userSecretName": "sio", "pool": "p"}),
    ("77-sc-portworx", 36, "portworx-volume", {}),
)
for _rid, _rel, _name, _par in PROVISIONERS:
    row(_rid, _rel, "StorageClass provisioner kubernetes.io/" + _name, "pods",
        ("claim", {"provisioner": "kubernetes.io/" + _name, "parameters": _par}),
        ("claim", {"provisioner": "rancher.io/local-path", "parameters": {}}))

row("29-dockersock", 24, "hostPath /var/run/docker.sock (type Socket)", "pods",
    ("volume", {"volume": {"hostPath": {"path": "/var/run/docker.sock", "type": "Socket"}}}),
    ("volume", {"volume": {"hostPath": {"path": "/run/containerd/containerd.sock", "type": "Socket"}}}))
row("33-unready", 24, "Service annotation tolerate-unready-endpoints", "pods",
    ("service", {"annotation": True}), ("service", {"annotation": False}))
row("39-seccomp-static", 25, "seccomp alpha annotation on a static pod", "static",
    ("seccomp", {"static": True, "annotation": True}), ("seccomp", {"static": True, "annotation": False}))
row("47-seccomp", 27, "seccomp alpha annotation on a pod", "pods",
    ("seccomp", {"static": False, "annotation": True}), ("seccomp", {"static": False, "annotation": False}))
row("39-seccomp-static-124", 24, "seccomp alpha annotation on a static pod (one pair earlier)", "static",
    ("seccomp", {"static": True, "annotation": True}), ("seccomp", {"static": True, "annotation": False}))
for _ref in ("configmap", "serviceaccount", "envfrom"):
    row("74-static-" + _ref, 34, "static pod referencing an API object (%s)" % _ref, "static",
        ("staticref", {"ref": _ref}), ("staticref", {"ref": "none"}))

row("34-execcred", 24, "kubeconfig exec apiVersion client.authentication.k8s.io/v1alpha1", "client",
    ("execcred", {"version": "v1alpha1"}), ("execcred", {"version": "v1beta1"}))
for _p in ("gcp", "azure"):
    row("40-auth-" + _p, 25, "kubeconfig auth-provider " + _p, "client",
        ("authprovider", {"name": _p}), ("execcred", {"version": "v1beta1", "release": True}))
    row("40-auth-%s-126" % _p, 26, "kubeconfig auth-provider %s (next pair)" % _p, "client",
        ("authprovider", {"name": _p}), ("execcred", {"version": "v1beta1", "release": True}))
row("60-prune", 30, "kubectl apply --prune-whitelist", "client",
    ("prune", {"flag": "--prune-whitelist"}), ("prune", {"flag": "--prune-allowlist"}))
row("50-kubeadm-v1beta2", 27, "kubeadm config kubeadm.k8s.io/v1beta2", "client",
    ("kubeadm", {"version": "v1beta2"}), ("kubeadm", {"version": "v1beta3"}))
row("83-kubeadm-v1beta3", 37, "kubeadm config kubeadm.k8s.io/v1beta3", "client",
    ("kubeadm", {"version": "v1beta3"}), ("kubeadm", {"version": "v1beta4"}))
row("80-flexvolume", 36, "kubeadm FlexVolume directory in the controller manager", "client",
    ("kcmmount", {"name": "flexvolume-dir"}), ("kcmmount", {"name": "k8s-certs"}))


def sched(api, plugin=None):
    return ("scheduler", {"api": api, "plugin": plugin})


row("27-ksc-v1beta1", 23, "KubeSchedulerConfiguration v1beta1", "component", sched("v1beta1"), sched("v1beta2"))
row("53-ksc-v1beta2", 28, "KubeSchedulerConfiguration v1beta2", "component", sched("v1beta2"), sched("v1beta3"))
row("54-ksc-v1beta3", 29, "KubeSchedulerConfiguration v1beta3", "component", sched("v1beta3"), sched("v1"))
row("55-selectorspread", 29, "scheduler plugin SelectorSpread (score)", "component",
    sched("v1", "SelectorSpread"), sched("v1", "NodeResourcesFit"))
row("55-selectorspread-b3", 29, "scheduler plugin SelectorSpread, old side as v1beta3", "component",
    ("scheduler", {"api": "v1beta3", "plugin": "SelectorSpread", "new_api": "v1"}), sched("v1", "NodeResourcesFit"))
for _p in ("AzureDiskLimits", "CinderLimits", "EBSLimits", "GCEPDLimits"):
    row("67-" + _p.lower(), 32, "scheduler plugin " + _p, "component",
        ("scheduler", {"api": "v1", "plugin": _p, "point": "filter"}),
        ("scheduler", {"api": "v1", "plugin": "NodeResourcesFit", "point": "filter"}))


def cloud(rid, rel, value):
    row(rid, rel, "kube-controller-manager --cloud-provider=" + value, "component",
        ("kcm", {"value": value}), ("kcm", {"value": "external"}))


cloud("42-openstack", 26, "openstack")
cloud("46-aws", 27, "aws")
cloud("56-offbydefault", 29, "gce")
cloud("58-azure", 30, "azure")
cloud("58-vsphere-cp", 30, "vsphere")
cloud("63-gce", 31, "gce")
cloud("68-external-only", 32, "aws")

# The same values where the old side only allows them behind a feature gate.
for _rid, _rel, _value in (("58-azure-gate", 30, "azure"), ("58-vsphere-cp-gate", 30, "vsphere"),
                           ("63-gce-gate", 31, "gce")):
    # From 1.31 the gate is locked on, so that row sets it on the old side only.
    _gate = {"old_gates" if _rel == 31 else "gates": "DisableCloudProviders=false"}
    row(_rid, _rel, "kube-controller-manager --cloud-provider=%s with DisableCloudProviders=false" % _value,
        "component", ("kcm", dict(_gate, value=_value)), ("kcm", dict(_gate, value="external")))

row("59-unlimitedswap", 30, "kubelet memorySwap.swapBehavior UnlimitedSwap", "kubelet",
    ("kubeletconfig", {"swap": "UnlimitedSwap"}), ("kubeletconfig", {"swap": "LimitedSwap"}))
row("78-gitrepo-gate", 36, "gitRepo volume re-enabled by feature gate GitRepoVolumeDriver", "kubelet",
    ("gitrepogate", {}), ("volume", {"volume": {"emptyDir": {}}}))
row("45-userspace", 26, "kube-proxy mode userspace", "proxy",
    ("proxy", {"mode": "userspace"}), ("proxy", {"mode": "iptables"}))

for _rid, _rel, _plugin in (("36-psp", 25, "PodSecurityPolicy"), ("57-scdeny", 30, "SecurityContextDeny"),
                            ("66-pvlabel", 31, "PersistentVolumeLabel")):
    row(_rid, _rel, "admission plugin " + _plugin, "apiserver",
        ("admission", {"plugin": _plugin}), ("admission", {"plugin": "AlwaysPullImages"}))
row("57-scdeny-gate", 30, "admission plugin SecurityContextDeny, old side with its feature gate", "apiserver",
    ("admission", {"plugin": "SecurityContextDeny", "old_gate": "SecurityContextDeny=true"}),
    ("admission", {"plugin": "AlwaysPullImages"}))
for _kind in ("WebhookAdmission", "WebhookAdmissionConfiguration"):
    row("79-" + _kind.lower(), 36, "%s apiserver.config.k8s.io/v1alpha1" % _kind, "apiserver",
        ("admissionfile", {"api": "v1alpha1", "kind": _kind}),
        ("admissionfile", {"api": "v1", "kind": "WebhookAdmissionConfiguration"}))

PHASES = ("pods", "static", "client", "component", "kubelet", "proxy", "apiserver")

# ---------------------------------------------------------------- node


def sh(args, stdin=None, timeout=300):
    try:
        done = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    return done.returncode, done.stdout, done.stderr


class Node:
    def __init__(self, minor):
        self.minor = minor
        self.patch = NODES[minor][0]
        self.cluster = "%s%d" % (PREFIX, minor)
        self.name = self.cluster + "-control-plane"
        self.pulled = None

    def run(self, script, stdin=None, timeout=300):
        args = ["docker", "exec"] + (["-i"] if stdin is not None else []) + [self.name, "sh", "-c", script]
        return sh(args, stdin, timeout)

    def k(self, args, stdin=None, timeout=120):
        return self.run("kubectl --kubeconfig=%s %s" % (ADMIN, args), stdin, timeout)

    def write(self, path, text):
        self.run("mkdir -p %s && cat > %s" % (os.path.dirname(path), path), stdin=text)

    def apply(self, objects):
        doc = {"apiVersion": "v1", "kind": "List", "items": objects}
        return self.k("create -f -", stdin=json.dumps(doc))

    def get(self, args):
        code, out, _ = self.k("get %s -o json" % args)
        return json.loads(out) if code == 0 and out.strip() else {}

    def events(self, name):
        items = self.get("events").get("items", [])
        found = [e for e in items if e.get("involvedObject", {}).get("name") == name]
        found.sort(key=lambda e: e.get("type") != "Warning")
        return [(e.get("reason", ""), e.get("message", "")) for e in found
                if e.get("type") == "Warning" or e.get("reason") == "ExternalProvisioning"]

    def journal(self, needle, since="-20min"):
        _, out, _ = self.run("journalctl -u kubelet --no-pager -o cat --since=%s" % since)
        return [line for line in out.splitlines() if needle in line]

    def image(self, part):
        _, out, _ = self.run("crictl images -o json")
        for image in json.loads(out)["images"]:
            for tag in image.get("repoTags", []):
                if part in tag:
                    return tag
        raise RuntimeError("no image %s on the node" % part)

    def containers(self, name):
        _, out, _ = self.run("crictl ps -a --name '^%s$' -o json" % name)
        found = json.loads(out or "{}").get("containers", [])
        found.sort(key=lambda c: int(c.get("createdAt", 0)), reverse=True)
        return found


def warnings(text):
    return " ".join(line for line in text.splitlines() if line.startswith("Warning:"))


def pod(node, name, volume=None, **meta):
    spec = {"containers": [{"name": name, "image": node.image("pause"), "imagePullPolicy": "IfNotPresent"}],
            "terminationGracePeriodSeconds": 0}
    if volume is not None:
        spec["volumes"] = [dict(volume, name="v")]
        spec["containers"][0]["volumeMounts"] = [{"name": "v", "mountPath": "/v"}]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": dict({"name": name, "namespace": "default"}, **meta),
            "spec": spec}


def slug(key):
    return re.sub(r"[^a-z0-9]+", "-", key.lower()).strip("-")


def is_running(obj):
    status = obj.get("status", {})
    return status.get("phase") == "Running" and all(
        c.get("ready") for c in status.get("containerStatuses", [{}]))


def refused(err):
    lines = [line for line in err.splitlines() if line and not line.startswith("Warning:")]
    return {"state": "refused", "message": " ".join(lines)[:600]}


# ---------------------------------------------------------------- pod checks
# Each starts its objects and returns a function that reads the result later.


def check_volume(node, name, p):
    code, _, err = node.apply([pod(node, name, p["volume"])])
    if code != 0:
        return lambda: refused(err)

    def read():
        obj = node.get("pod " + name)
        messages = [m for _, m in node.events(name)]
        messages = [m for m in messages if "node.kubernetes.io/not-ready" not in m]
        messages.sort(key=lambda m: ("timed out waiting" in m or m.startswith("Unable to attach or mount")))
        lines = node.journal(name)
        dead = [line for line in lines if j.DEAD_WORDS.search(line)]
        errors = [line for line in lines if "err=" in line or "rror" in line]
        result = j.pod_state(is_running(obj), [m for m in messages if j.DEAD_WORDS.search(m)]
                             + [d[-500:] for d in dead] + messages + [e[-500:] for e in errors])
        result["message"] = result["message"][:600]
        result["warning"] = warnings(err)
        return result
    return read


def check_claim(node, name, p):
    storage = {"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": name},
               "provisioner": p["provisioner"], "parameters": p["parameters"]}
    if p["provisioner"] == "rancher.io/local-path":
        storage["volumeBindingMode"] = "WaitForFirstConsumer"
    claim = {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
             "metadata": {"name": name, "namespace": "default"},
             "spec": {"storageClassName": name, "accessModes": ["ReadWriteOnce"],
                      "resources": {"requests": {"storage": "1Gi"}}}}
    code, _, err = node.apply([storage, claim, pod(node, name, {"persistentVolumeClaim": {"claimName": name}})])
    if code != 0:
        return lambda: refused(err)

    def read():
        bound = node.get("pvc " + name).get("status", {}).get("phase") == "Bound"
        if p["provisioner"] == "rancher.io/local-path":
            bound = bound and is_running(node.get("pod " + name))
        result = j.claim_state(bound, node.events(name))
        result["message"] = result["message"][:600]
        result["warning"] = warnings(err)
        return result
    return read


def check_service(node, name, p):
    unready = pod(node, name, labels={"app": name})
    unready["spec"]["containers"][0]["readinessProbe"] = {
        "exec": {"command": ["/no-such-probe"]}, "periodSeconds": 2}
    service = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": "default"},
               "spec": {"selector": {"app": name}, "ports": [{"port": 80}]}}
    if p["annotation"]:
        service["metadata"]["annotations"] = {"service.alpha.kubernetes.io/tolerate-unready-endpoints": "true"}
    else:
        service["spec"]["publishNotReadyAddresses"] = True
    code, _, err = node.apply([unready, service])
    if code != 0:
        return lambda: refused(err)

    def read():
        subsets = node.get("endpoints " + name).get("subsets", [])
        ready = [a for s in subsets for a in s.get("addresses", [])]
        not_ready = [a for s in subsets for a in s.get("notReadyAddresses", [])]
        if ready:
            state, message = "working", "the unready pod is in the Endpoints addresses"
        elif not_ready:
            state, message = "dead", "the unready pod is only in Endpoints notReadyAddresses"
        else:
            state, message = "error", "no endpoints"
        return {"state": state, "message": message, "warning": warnings(err)}
    return read


def seccomp_pod(node, name, annotation):
    obj = pod(node, name)
    if annotation:
        obj["metadata"]["annotations"] = {"seccomp.security.alpha.kubernetes.io/pod": "runtime/default"}
    else:
        obj["spec"]["securityContext"] = {"seccompProfile": {"type": "RuntimeDefault"}}
    return obj


def seccomp_of(node, name):
    found = [c for c in node.containers(name) if c.get("state") == "CONTAINER_RUNNING"]
    if not found:
        return None
    _, out, _ = node.run("crictl inspect %s" % found[0]["id"])
    return "seccomp" in json.loads(out)["info"]["runtimeSpec"]["linux"]


def check_seccomp(node, name, p):
    obj = seccomp_pod(node, name, p["annotation"])
    plain = pod(node, name + "-plain")
    err = ""
    if p["static"]:
        for item in (obj, plain):
            node.write("/etc/kubernetes/manifests/%s.yaml" % item["metadata"]["name"], json.dumps(item))
    else:
        code, _, err = node.apply([obj, plain])
        if code != 0:
            return lambda: refused(err)

    def read():
        got, base = seccomp_of(node, name), seccomp_of(node, name + "-plain")
        if got is None or base is None:
            return {"state": "error", "message": "container not running"}
        if base:
            return {"state": "error", "message": "a pod with no setting also has a seccomp profile"}
        message = "runtime spec %s a seccomp profile (a pod with no setting has none)" % (
            "has" if got else "has no")
        return {"state": "working" if got else "dead", "message": message, "warning": warnings(err)}
    return read


def check_staticref(node, name, p):
    node.k("create configmap static-cm --from-literal=a=b")
    obj = pod(node, name)
    if p["ref"] == "configmap":
        obj = pod(node, name, {"configMap": {"name": "static-cm"}})
    elif p["ref"] == "serviceaccount":
        obj["spec"]["serviceAccountName"] = "default"
    elif p["ref"] == "envfrom":
        obj["spec"]["containers"][0]["envFrom"] = [{"configMapRef": {"name": "static-cm"}}]
    node.write("/etc/kubernetes/manifests/%s.yaml" % name, json.dumps(obj))

    def read():
        if any(c.get("state") == "CONTAINER_RUNNING" for c in node.containers(name)):
            return {"state": "working", "message": "static pod container running"}
        # The mirror pod of a static pod carries the node name; its events and
        # the kubelet's error lines say why nothing runs. Info lines do not.
        found = [m for _, m in node.events(name + "-" + node.name)]
        lines = [line[-600:] for line in node.journal(name) if re.match(r"E\d{4}", line)]
        lines.sort(key=lambda line: not re.search(r"may not reference", line))
        said = [line for line in lines if "may not reference" in line] + found + lines
        return {"state": "dead" if said else "error",
                "message": said[0][-600:] if said else "not running and no message"}
    return read


STARTERS = {"volume": check_volume, "claim": check_claim, "service": check_service,
            "seccomp": check_seccomp, "staticref": check_staticref}

# ---------------------------------------------------------------- client checks


def kubeconfig(user):
    return json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": "c",
                       "clusters": [{"name": "c", "cluster": {"server": "https://127.0.0.1:6443",
                                                             "insecure-skip-tls-verify": True}}],
                       "users": [{"name": "u", "user": user}],
                       "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u"}}]})


def release_kubectl(node):
    """kind builds kubectl without the in-tree gcp and azure auth plugins, so
    those rows use the upstream release."""
    url = "https://dl.k8s.io/release/v%s/bin/linux/%s/kubectl" % (node.patch, ARCH)
    path = WORK + "/kubectl"
    code, _, err = node.run(
        "set -e; mkdir -p %s; test -x %s && exit 0; curl -fsSLo %s.tmp %s;"
        " test \"$(curl -fsSL %s.sha256)\" = \"$(sha256sum %s.tmp | cut -c1-64)\"; chmod 0755 %s.tmp; mv %s.tmp %s"
        % (WORK, path, path, url, url, path, path, path, path), timeout=600)
    if code != 0:
        raise RuntimeError("release kubectl not installed: " + err[-400:])
    return path


def client_result(node, name, user, marker=None, binary="kubectl"):
    path = "%s/%s.kubeconfig" % (WORK, name)
    node.write(path, kubeconfig(user))
    code, out, err = node.run("%s --kubeconfig=%s get namespaces" % (binary, path), timeout=60)
    text = " ".join((err + " " + out).split())[:600]
    ran = marker is None or node.run("test -f %s" % marker)[0] == 0
    if ran and ("Unauthorized" in err or "must be logged in" in err):
        return {"state": "working", "message": "credential sent to the server, which rejects the made-up token"
                + ((": " + warnings(err)) if warnings(err) else "")}
    if code != 0 and text:
        return {"state": "refused", "message": text}
    return {"state": "error", "message": text or "no output"}


def check_execcred(node, name, p):
    api = "client.authentication.k8s.io/" + p["version"]
    marker = "%s/%s.ran" % (WORK, name)
    reply = json.dumps({"apiVersion": api, "kind": "ExecCredential", "status": {"token": "made-up"}})
    node.write("%s/%s.sh" % (WORK, name), "#!/bin/sh\ntouch %s\necho '%s'\n" % (marker, reply))
    user = {"exec": {"apiVersion": api, "command": "/bin/sh", "args": ["%s/%s.sh" % (WORK, name)]}}
    if p["version"] != "v1alpha1":
        user["exec"]["interactiveMode"] = "Never"
    binary = release_kubectl(node) if p.get("release") else "kubectl"
    return client_result(node, name, user, marker, binary)


def check_authprovider(node, name, p):
    # The gcp plugin asks for default credentials unless it has a command.
    node.write(WORK + "/gcp-token.sh", "#!/bin/sh\necho '%s'\n" % json.dumps(
        {"access_token": "made-up", "token_expiry": "2035-01-01T00:00:00Z"}))
    node.run("chmod 0755 %s/gcp-token.sh" % WORK)
    config = {"cmd-path": WORK + "/gcp-token.sh", "token-key": "{.access_token}",
              "expiry-key": "{.token_expiry}"}
    if p["name"] == "azure":
        config = {"access-token": "made-up", "refresh-token": "made-up", "apiserver-id": "a",
                  "client-id": "b", "tenant-id": "c", "environment": "AzurePublicCloud",
                  "expires-in": "3600", "expires-on": "2051222400", "config-mode": "1"}
    return client_result(node, name, {"auth-provider": {"name": p["name"], "config": config}},
                         binary=release_kubectl(node))


def check_prune(node, name, p):
    node.write("%s/%s.json" % (WORK, name), json.dumps(
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "labels": {"p": name}}}))
    old = {"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": name + "-gone", "labels": {"p": name}}}
    node.k("apply -f -", stdin=json.dumps(old))
    code, out, err = node.k("apply -f %s/%s.json --prune -l p=%s %s=core/v1/ConfigMap"
                            % (WORK, name, name, p["flag"]))
    if code != 0:
        return refused(err)
    pruned = node.k("get configmap %s-gone" % name)[0] != 0
    return {"state": "working" if pruned else "dead",
            "message": " ".join(out.split()) + ((" " + warnings(err)) if warnings(err) else "")}


def check_kubeadm(node, name, p):
    path = "%s/%s.yaml" % (WORK, name)
    node.write(path, "apiVersion: kubeadm.k8s.io/%s\nkind: ClusterConfiguration\nkubernetesVersion: v%s\n"
               % (p["version"], node.patch))
    code, out, err = node.run("kubeadm config images list --config %s" % path)
    if code == 0 and "kube-apiserver" in out:
        return {"state": "working", "message": "images listed " + " ".join(err.split())[:400]}
    if code != 0 and err.strip():
        return {"state": "refused", "message": " ".join(err.split())[:600]}
    return {"state": "error", "message": " ".join((out + err).split())[:600]}


def check_kcmmount(node, name, p):
    code, out, _ = node.run("cat /etc/kubernetes/manifests/kube-controller-manager.yaml")
    if code != 0:
        return {"state": "error", "message": "no manifest"}
    if p["name"] in out:
        return {"state": "working", "message": "kubeadm mounts %s into kube-controller-manager" % p["name"]}
    return {"state": "dead", "message": "kubeadm manifest of kube-controller-manager has no %s mount" % p["name"]}


# ---------------------------------------------------------------- component checks


def run_component(node, name, image, command, start_line, seconds=25):
    mounts = " ".join("--mount type=bind,src=%s,dst=%s,options=rbind:ro" % (d, d)
                      for d in ("/etc/kubernetes", WORK))
    log = "%s/%s.log" % (WORK, name)
    script = ("mkdir -p {w}; ctr -n k8s.io run --rm --net-host {m} {i} {n} {c} > {l} 2>&1 & P=$!; sleep {s};"
              " if kill -0 $P 2>/dev/null; then echo RUNNING; ctr -n k8s.io task kill -s SIGKILL {n}; else echo EXITED; fi;"
              " wait $P; ctr -n k8s.io container rm {n} >/dev/null 2>&1; true").format(
                  w=WORK, m=mounts, i=image, n=name, c=command, l=log, s=seconds)
    _, out, _ = node.run(script)
    _, text, _ = node.run("cat %s" % log)
    lines = [line for line in text.splitlines() if line.strip()]
    errors = [line for line in lines
              if re.match(r"(Error|error|F\d{4}|E\d{4})", line) or "command failed" in line]
    errors.sort(key=lambda line: not re.match(r"(Error|error)|.*command failed|F\d{4}", line))
    message = (errors[0] if errors else (lines[-1] if lines else ""))
    message = re.sub(r"^[EF]\d{4} [\d:.]+\s+\d+ ", "", message)[:600]
    result = j.component_state("RUNNING" in out, re.search(start_line, text) is not None, message)
    warned = [line for line in lines if re.search(r"deprecat", line, re.I)]
    if warned:
        result["warning"] = warned[0][-300:]
    return result


def check_scheduler(node, name, p):
    api = p["api"]
    if p.get("new_api") and node.minor >= p["removed"]:
        api = p["new_api"]
    config = ("apiVersion: kubescheduler.config.k8s.io/%s\nkind: KubeSchedulerConfiguration\n"
              "clientConnection:\n  kubeconfig: /etc/kubernetes/scheduler.conf\n"
              "leaderElection:\n  leaderElect: false\n" % api)
    if p.get("plugin"):
        config += ("profiles:\n- schedulerName: default-scheduler\n  plugins:\n    %s:\n      enabled:\n"
                   "      - name: %s\n" % (p.get("point", "score"), p["plugin"]))
    node.write("%s/%s.yaml" % (WORK, name), config)
    command = "kube-scheduler --config=%s/%s.yaml --secure-port=0" % (WORK, name)
    if node.minor < 23:
        command += " --port=0"
    result = run_component(node, name, node.image("kube-scheduler"), command,
                           r"Starting Kubernetes Scheduler|Serving healthz|Serving securely|Version: v|"
                           r"\"Version\"|attempting to acquire|Caches are synced|Waiting for caches")
    result["config"] = api
    return result


def check_kcm(node, name, p):
    command = ("kube-controller-manager --kubeconfig=/etc/kubernetes/controller-manager.conf"
               " --leader-elect=false --secure-port=0 --controllers=namespace --cloud-provider=%s" % p["value"])
    if node.minor < 24:
        command += " --port=0"
    gates = p.get("gates") or (p.get("old_gates") if node.minor < p["removed"] else None)
    if gates:
        command += " --feature-gates=" + gates
    # The controller manager inside a kind node is built without the in-tree
    # cloud providers, so the upstream release image is pulled instead.
    image = "registry.k8s.io/kube-controller-manager-%s:v%s" % (ARCH, node.patch)
    code, _, err = node.run("ctr -n k8s.io images pull %s >/dev/null" % image, timeout=600)
    if code != 0:
        return {"state": "error", "message": "cannot pull %s: %s" % (image, err[-300:])}
    return run_component(node, name, image, command, r"controllermanager\.go|Version: v")


CLIENT = {"execcred": check_execcred, "authprovider": check_authprovider, "prune": check_prune,
          "kubeadm": check_kubeadm, "kcmmount": check_kcmmount, "scheduler": check_scheduler,
          "kcm": check_kcm}

# ---------------------------------------------------------------- kubelet, proxy, apiserver

KUBELET_CONFIG = "/var/lib/kubelet/config.yaml"


def set_top_keys(text, values):
    """Replace top-level keys of a flat YAML document."""
    out, skip = [], False
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("-"):
            skip = line.split(":")[0] in values
        if not skip:
            out.append(line)
    out += ["%s: %s" % (key, json.dumps(value)) for key, value in values.items()]
    return "\n".join(out) + "\n"


def restart_kubelet(node, values):
    """Restart the kubelet with these config keys. Returns (ok, message)."""
    node.run("mkdir -p %s; test -f %s/kubelet.orig || cp %s %s/kubelet.orig" % (WORK, WORK, KUBELET_CONFIG, WORK))
    _, original, _ = node.run("cat %s/kubelet.orig" % WORK)
    node.write(KUBELET_CONFIG, set_top_keys(original, values))
    mark = node.run("date +%s")[1].strip()
    node.run("systemctl restart kubelet")
    time.sleep(30)
    active = node.run("systemctl is-active kubelet")[1].strip() == "active"
    lines = node.journal("", since="@" + mark)
    with open(os.path.join(OUT, "%s-kubelet-restart.log" % node.cluster), "w") as handle:
        handle.write("\n".join(line[:400] for line in lines[:120]) + "\n")
    failed = [line for line in lines if re.match(r"panic: ", line) or re.search(
        r"command failed|Failed to run kubelet|failed to run Kubelet|Failed to set feature gates|failed to validate",
        line)]
    if failed or not active:
        if not failed:
            failed = [line for line in lines if re.match(r"(Error|E\d{4})", line)]
        return False, (failed[0] if failed else "kubelet not active")[:600]
    return True, "kubelet active with this config"


def restore_kubelet(node):
    node.run("cp %s/kubelet.orig %s; systemctl restart kubelet" % (WORK, KUBELET_CONFIG))
    time.sleep(20)


def check_kubeletconfig(node, name, p):
    values = {}
    if p["swap"]:
        values = {"failSwapOn": False, "featureGates": {"NodeSwap": True},
                  "memorySwap": {"swapBehavior": p["swap"]}}
    ok, message = restart_kubelet(node, values)
    restore_kubelet(node)
    return {"state": "working" if ok else "refused", "message": message}


def install_git_stub(node):
    """The node has no git. A stand-in shows whether the kubelet calls it."""
    node.write("/usr/local/bin/git-stub", "#!/bin/sh\necho \"$@\" >> /var/k8sobj-git.log\nexit 0\n")
    node.run("test -e /usr/bin/git || { cp /usr/local/bin/git-stub /usr/bin/git; chmod 0755 /usr/bin/git; }")


def install_quobyte_stub(node):
    """The Quobyte plugin claims a volume only when mount.quobyte exists. The
    stand-in answers -h and fails every mount."""
    node.write("/sbin/mount.quobyte", "#!/bin/sh\n[ \"$1\" = -h ] && exit 0\n"
                                      "echo 'stand-in: there is no Quobyte backend' >&2\nexit 32\n")
    node.run("chmod 0755 /sbin/mount.quobyte; cp -n /sbin/mount.quobyte /usr/bin/mount.quobyte")


def check_gitrepogate(node, name, p):
    install_git_stub(node)
    ok, message = restart_kubelet(node, {"featureGates": {"GitRepoVolumeDriver": True}})
    if not ok:
        restore_kubelet(node)
        return {"state": "refused", "message": message}
    read = check_volume(node, name, {"volume": {"gitRepo": {"repository": "https://example.invalid/r.git"}}})
    time.sleep(POD_WAIT)
    result = read()
    restore_kubelet(node)
    return result


def proxy_logs(node):
    return node.run("crictl logs $(crictl ps -a --name '^kube-proxy$' -q | head -1) 2>&1")[1]


def check_proxy(node, name, p):
    cm = node.get("-n kube-system configmap kube-proxy")
    original = cm["data"]["config.conf"]
    node.write("%s/proxy.orig" % WORK, original)

    def put(text):
        cm["data"]["config.conf"] = text
        cm["metadata"].pop("resourceVersion", None)
        node.k("replace -f -", stdin=json.dumps(cm))
        node.k("-n kube-system delete pod -l k8s-app=kube-proxy")
        time.sleep(40)

    put(re.sub(r"(?m)^mode: .*$", 'mode: %s' % p["mode"], original))
    # The node may have an IPv6 address first; the Service here is IPv4.
    addresses = node.get("nodes")["items"][0]["status"]["addresses"]
    address = [a["address"] for a in addresses if a["type"] == "InternalIP" and "." in a["address"]][0]
    code, _, err = node.apply([
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": "default"},
         "spec": {"ports": [{"port": 443, "targetPort": 6443}]}},
        {"apiVersion": "v1", "kind": "Endpoints", "metadata": {"name": name, "namespace": "default"},
         "subsets": [{"addresses": [{"ip": address}], "ports": [{"port": 6443}]}]}])
    time.sleep(15)
    ip = node.get("service " + name).get("spec", {}).get("clusterIP", "")
    reached = node.run("curl -sk -m 10 https://%s/version" % ip)[1]
    status = node.get("-n kube-system pod -l k8s-app=kube-proxy")
    running = bool(status.get("items")) and is_running(status["items"][0])
    logs = proxy_logs(node).splitlines()
    notable = [line for line in logs if re.search(r"userspace|command failed|^Error|^F\d{4}|Using .*[Pp]roxier|"
                                                  r"proxy mode|Unknown", line)]
    notable.sort(key=lambda line: not re.search(r"command failed|^Error|^F\d{4}|nknown", line))
    message = re.sub(r"^[IEWF]\d{4} [\d:.]+\s+\d+ ", "", notable[0] if notable else (logs[-1] if logs else ""))
    put(original)
    if running and "gitVersion" in reached:
        state = "working"
        message = "a new Service answers on its cluster IP; log: " + message
    elif not running:
        state = "refused"
    else:
        state = "dead"
        message = "kube-proxy runs but a new Service does not answer; log: " + message
    return {"state": state, "message": message[:600], "warning": warnings(err)}


MANIFEST = "/etc/kubernetes/manifests/kube-apiserver.yaml"


def api_ready(node):
    return node.k("get --raw /readyz", timeout=20)[1].strip() == "ok"


def wait_ready(node, seconds, not_id=None):
    end = time.time() + seconds
    while time.time() < end:
        found = node.containers("kube-apiserver")
        if found and found[0]["id"] != not_id and found[0].get("state") == "CONTAINER_RUNNING" and api_ready(node):
            return True
        time.sleep(3)
    return False


def with_apiserver(node, change, probe):
    """Run probe() on an apiserver with a changed manifest, then restore it."""
    node.run("mkdir -p %s; test -f %s/apiserver.orig || cp %s %s/apiserver.orig" % (WORK, WORK, MANIFEST, WORK))
    _, original, _ = node.run("cat %s/apiserver.orig" % WORK)
    changed = change(original)
    if changed == original:
        return {"state": "error", "message": "the manifest did not change"}
    before = node.containers("kube-apiserver")[0]["id"]
    node.write("%s/apiserver.new" % WORK, changed)
    node.run("cp %s/apiserver.new %s" % (WORK, MANIFEST))
    if wait_ready(node, 100, before):
        result = probe()
    else:
        found = [c for c in node.containers("kube-apiserver") if c["id"] != before]
        text = node.run("crictl logs %s 2>&1" % found[0]["id"])[1] if found else ""
        lines = [line for line in text.splitlines()
                 if re.match(r"(Error|error|F\d{4}|E\d{4})", line) or "command failed" in line]
        lines.sort(key=lambda line: not re.match(r"(Error|error)|.*command failed|F\d{4}", line))
        if lines:
            result = {"state": "refused", "message": re.sub(r"^[EF]\d{4} [\d:.]+\s+\d+ ", "", lines[0])[:600]}
        else:
            result = {"state": "error", "message": "apiserver not ready and no error line"}
    current = node.containers("kube-apiserver")
    node.run("cp %s/apiserver.orig %s" % (WORK, MANIFEST))
    if not wait_ready(node, 180, current[0]["id"] if current else None):
        raise RuntimeError("apiserver did not come back")
    return result


def dry_pod(node, extra):
    obj = pod(node, "dry")
    obj["spec"].update(extra)
    return node.k("create --dry-run=server -o json -f -", stdin=json.dumps(obj))


def check_admission(node, name, p):
    plugin = p["plugin"]

    def change(text):
        text = re.sub(r"(--enable-admission-plugins=\S+)", r"\1,%s" % plugin, text)
        if p.get("old_gate") and node.minor < p["removed"]:
            text = re.sub(r"(?m)^(\s*)(- kube-apiserver\s*)$", r"\1\2\n\1- --feature-gates=%s" % p["old_gate"],
                          text)
        return text

    def probe():
        if plugin == "PodSecurityPolicy":
            code, _, err = dry_pod(node, {})
            if code != 0 and re.search(r"PodSecurityPolicy|pod security policy|psp", err, re.I):
                return {"state": "working", "message": "plugin enforces: " + " ".join(err.split())[:400]}
            return {"state": "dead", "message": "apiserver ready, pod not checked"}
        if plugin == "SecurityContextDeny":
            code, _, err = dry_pod(node, {"securityContext": {"runAsUser": 1000}})
            if code != 0 and "forbidden" in err:
                return {"state": "working", "message": "plugin enforces: " + " ".join(err.split())[:400]}
            return {"state": "dead", "message": "apiserver ready, runAsUser pod admitted"}
        if plugin == "AlwaysPullImages":
            code, out, err = dry_pod(node, {})
            if code == 0 and json.loads(out)["spec"]["containers"][0]["imagePullPolicy"] == "Always":
                return {"state": "working", "message": "plugin sets imagePullPolicy Always"}
            return {"state": "dead", "message": "pull policy not changed " + err[:200]}
        return {"state": "blocked", "message": "apiserver starts and is ready; the effect needs a cloud provider"}

    return with_apiserver(node, change, probe)


def check_admissionfile(node, name, p):
    path = "/etc/kubernetes/pki/%s.yaml" % name
    webhook = "/etc/kubernetes/pki/webhook-client.kubeconfig"
    node.write(webhook, kubeconfig({}))
    node.write(path, "apiVersion: apiserver.config.k8s.io/v1\nkind: AdmissionConfiguration\nplugins:\n"
                     "- name: ValidatingAdmissionWebhook\n  configuration:\n"
                     "    apiVersion: apiserver.config.k8s.io/%s\n    kind: %s\n    kubeConfigFile: %s\n"
               % (p["api"], p["kind"], webhook))

    def change(text):
        return re.sub(r"(?m)^(\s*)(- kube-apiserver\s*)$", r"\1\2\n\1- --admission-control-config-file=%s" % path,
                      text)

    return with_apiserver(node, change, lambda: {"state": "working", "message": "apiserver ready with this file"})


SLOW = {"kubeletconfig": check_kubeletconfig, "gitrepogate": check_gitrepogate, "proxy": check_proxy,
        "admission": check_admission, "admissionfile": check_admissionfile}

# ---------------------------------------------------------------- run

LOCK = threading.Lock()


def load():
    try:
        with open(os.path.join(OUT, "results.json")) as handle:
            return json.load(handle)
    except FileNotFoundError:
        return {}


def save(results, key, value):
    with LOCK:
        results[key] = value
        path = os.path.join(OUT, "results.json")
        with open(path + ".tmp", "w") as handle:
            json.dump(results, handle, indent=1, sort_keys=True)
        os.replace(path + ".tmp", path)
        with open(os.path.join(OUT, "progress.log"), "a") as handle:
            handle.write("%s %s %s\n" % (key, value.get("state"), value.get("message", "")[:200]))


def say(text):
    with LOCK:
        print(time.strftime("%H:%M:%S"), text, flush=True)


def plan(only):
    """version -> [(row, role, check, parameters)]"""
    work = {}
    for item in ROWS:
        if only and item["id"] not in only:
            continue
        for minor in (item["removed"] - 1, item["removed"]):
            for role in ("subject", "control"):
                check, params = item[role]
                params = dict(params, removed=item["removed"])
                work.setdefault(minor, []).append((item, role, check, params))
    return work


def key_of(item, role, minor):
    return "%s|%s|%d" % (item["id"], role, minor)


def node_image(node):
    """The image reference to run. One that was already on the box is used as
    it is and never removed."""
    digest = NODES[node.minor][1]
    for repo in ("kindest/node", NODE_REPO):
        image = "%s@sha256:%s" % (repo, digest)
        if sh(["docker", "image", "inspect", image])[0] == 0:
            return image
    if not PULL:
        raise RuntimeError("image of %s is not on the box" % node.patch)
    code, _, err = sh(["docker", "pull", "-q", image], timeout=900)
    if code != 0:
        raise RuntimeError("cannot pull the image of %s: %s" % (node.patch, err[-400:]))
    node.pulled = image
    return image


def create_cluster(node):
    config = os.path.join(OUT, node.cluster + ".kubeconfig")
    image = node_image(node)
    code, _, err = sh([KIND, "create", "cluster", "--name", node.cluster, "--image", image,
                       "--kubeconfig", config, "--wait", "120s"], timeout=600)
    if code != 0:
        raise RuntimeError("kind create failed: " + err[-800:])


def delete_cluster(node):
    sh([KIND, "delete", "cluster", "--name", node.cluster,
        "--kubeconfig", os.path.join(OUT, node.cluster + ".kubeconfig")])
    if node.pulled:
        sh(["docker", "rmi", node.pulled])


def use_release_binaries(node):
    """kind builds the kubelet and the controller manager without some in-tree
    volume plugins (rbd among them). Volume rows need the upstream release."""
    base = "https://dl.k8s.io/release/v%s/bin/linux/%s/kubelet" % (node.patch, ARCH)
    image = "registry.k8s.io/kube-controller-manager-%s:v%s" % (ARCH, node.patch)
    manifest = "/etc/kubernetes/manifests/kube-controller-manager.yaml"
    code, _, err = node.run(
        "set -e; cd /tmp; curl -fsSLo kubelet %s; test \"$(curl -fsSL %s.sha256)\" = \"$(sha256sum kubelet | cut -c1-64)\";"
        " chmod 0755 kubelet; systemctl stop kubelet; mv kubelet /usr/bin/kubelet;"
        " ctr -n k8s.io images pull %s >/dev/null;"
        " sed -i 's|image: .*kube-controller-manager.*|image: %s|' %s; systemctl start kubelet"
        % (base, base, image, image, manifest), timeout=900)
    if code != 0:
        raise RuntimeError("release binaries not installed: " + err[-400:])
    time.sleep(20)
    for _ in range(60):
        items = node.get("-n kube-system pod -l component=kube-controller-manager").get("items", [])
        if items and items[0]["spec"]["containers"][0]["image"] == image and is_running(items[0]):
            code, _, err = node.k("wait --for=condition=Ready node --all --timeout=120s", timeout=150)
            if code != 0:
                raise RuntimeError("node not ready after the swap: " + err[-300:])
            return
        time.sleep(3)
    raise RuntimeError("the upstream controller manager did not start")


def run_version(minor, checks, results):
    node = Node(minor)
    say("create %s (%s), %d checks" % (node.cluster, node.patch, len(checks)))

    def fail(entry, text):
        item, role = entry[0], entry[1]
        save(results, key_of(item, role, minor), {"state": "error", "message": text[:600]})

    try:
        create_cluster(node)
    except Exception as error:  # recorded per check, so the row is not decided
        for entry in checks:
            fail(entry, str(error))
        delete_cluster(node)
        return
    try:
        node.run("mkdir -p " + WORK)
        if any(e[2] in ("volume", "claim", "gitrepogate") and e[1] == "subject" for e in checks):
            use_release_binaries(node)
        node.k("create secret generic sio --type=kubernetes.io/scaleio --from-literal=username=u "
               "--from-literal=password=p")
        node.k("create secret generic azf --from-literal=azurestorageaccountname=a "
               "--from-literal=azurestorageaccountkey=bm9uZQ==")
        node.apply([{"apiVersion": "v1", "kind": "Endpoints", "metadata": {"name": "gl", "namespace": "default"},
                     "subsets": [{"addresses": [{"ip": "192.0.2.1"}], "ports": [{"port": 1}]}]}])
        for _ in range(60):
            if node.k("get serviceaccount default")[0] == 0:
                break
            time.sleep(2)
        if any(e[0]["id"] == "71-gitrepo" for e in checks):
            install_git_stub(node)
        if any(e[0]["id"] == "35-quobyte" for e in checks):
            install_quobyte_stub(node)
        for phase in PHASES:
            todo = [e for e in checks if e[0]["phase"] == phase]
            if not todo:
                continue
            say("%s phase %s: %d" % (node.cluster, phase, len(todo)))
            readers = []
            for entry in todo:
                item, role, check, params = entry
                # A Service name must start with a letter.
                name = slug("r%s-%s" % (item["id"], role[0]))[:50]
                try:
                    if check in STARTERS:
                        readers.append((entry, STARTERS[check](node, name, params)))
                        continue
                    function = CLIENT.get(check) or SLOW[check]
                    save(results, key_of(item, role, minor), function(node, name, params))
                except Exception:
                    fail(entry, traceback.format_exc()[-600:])
            if readers:
                time.sleep(POD_WAIT)
                for entry, read in readers:
                    try:
                        save(results, key_of(entry[0], entry[1], minor), read())
                    except Exception:
                        fail(entry, traceback.format_exc()[-600:])
            if phase in ("pods", "static"):
                node.k("delete pods --all --grace-period=0 --force")
                node.run("rm -f /etc/kubernetes/manifests/r[0-9]*.yaml")
    except Exception:
        for entry in checks:
            if key_of(entry[0], entry[1], minor) not in results:
                fail(entry, traceback.format_exc()[-600:])
        raise
    finally:
        delete_cluster(node)
        say("deleted " + node.cluster)


def run(only):
    os.makedirs(OUT, exist_ok=True)
    work = plan(only)
    results = load()
    # A result of an earlier run must not stand in for one of this run.
    for minor, checks in work.items():
        for entry in checks:
            results.pop(key_of(entry[0], entry[1], minor), None)
    with concurrent.futures.ThreadPoolExecutor(PARALLEL) as pool:
        futures = [pool.submit(run_version, minor, work[minor], results) for minor in sorted(work)]
        for future in futures:
            try:
                future.result()
            except Exception:
                say(traceback.format_exc())
    say("done")


def report_lines(results):
    lines = []
    for item in ROWS:
        rel = item["removed"]
        got = [results.get(key_of(item, role, minor))
               for role in ("subject", "control") for minor in (rel - 1, rel)]
        verdict, reason = j.judge(*got)

        def side(obs):
            if not obs:
                return "none"
            text = "%s: %s" % (obs["state"], obs.get("message", ""))
            if obs.get("warning"):
                text += " [%s]" % obs["warning"]
            return text

        control = "/".join((o or {}).get("state", "none") for o in got[2:])
        lines.append("%s | %s | %s/%s | %s%s | OLD %s | NEW %s | control %s" % (
            item["id"], item["thing"], NODES[rel - 1][0], NODES[rel][0], verdict,
            (" (%s)" % reason) if reason else "", side(got[0]), side(got[1]), control))
    return lines


def main(argv):
    command = argv[1] if len(argv) > 1 else ""
    if command == "run":
        only = set(argv[3].split(",")) if len(argv) > 3 and argv[2] == "--only" else set()
        unknown = only - {r["id"] for r in ROWS}
        if unknown or (len(argv) > 2 and not only):
            sys.exit("unknown arguments: %s" % " ".join(argv[2:]))
        run(only)
    elif command == "report":
        text = "\n".join(report_lines(load())) + "\n"
        with open(os.path.join(OUT, "report.txt"), "w") as handle:
            handle.write(text)
        print(text, end="")
    elif command == "cleanup":
        for minor in NODES:
            delete_cluster(Node(minor))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
