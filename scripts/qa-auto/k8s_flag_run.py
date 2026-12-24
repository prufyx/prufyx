#!/usr/bin/env python3
"""Isolated container starts for k8s_flag_start.py.

No host mounts, no docker socket, no network, no capabilities. Images built here
are named lc-k8sflags/*; only those and images pulled here are removed again.
"""
import hashlib
import itertools
import json
import os
import re
import subprocess
import threading
import urllib.request

PREFIX = "lc-k8sflags"
ISOLATION = [
    "--network", "none", "--read-only", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges", "--user", "65534",
    "--memory", "512m", "--pids-limit", "256",
]
TIME_LIMIT = 25
HUB_PULL_LIMIT = 15
WORK = os.path.expanduser("~/work/lc-k8sflags")
STATE = os.path.join(WORK, "images.json")

_counter = itertools.count()
_lock = threading.Lock()


def docker(*args, check=True):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, errors="replace")
    if check and done.returncode != 0:
        raise RuntimeError("docker %s: %s" % (args[0], done.stderr.strip()[-600:]))
    return done


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as reply:
        return reply.read().decode()


def load_state():
    try:
        with open(STATE) as handle:
            return json.load(handle)
    except FileNotFoundError:
        return {"images": {}, "pulled": [], "built": [], "hub_pulls": 0, "patches": {}}


def save_state(state):
    os.makedirs(WORK, exist_ok=True)
    with open(STATE, "w") as handle:
        json.dump(state, handle, indent=1, sort_keys=True)


def latest_patch(state, minor):
    key = str(minor)
    if key not in state["patches"]:
        text = fetch("https://dl.k8s.io/release/stable-1.%d.txt" % minor).strip()
        if not re.fullmatch(r"v1\.%d\.\d+" % minor, text):
            raise RuntimeError("unexpected release answer for 1.%d: %r" % (minor, text))
        state["patches"][key] = text[1:]
    return state["patches"][key]


def present(ref):
    return docker("image", "inspect", ref, check=False).returncode == 0


def repo_digest(ref):
    digests = json.loads(docker("image", "inspect", "--format", "{{json .RepoDigests}}", ref).stdout)
    if not digests:
        raise RuntimeError("no registry digest for %s" % ref)
    return digests[0]


def raw_start(image, argv, limit=TIME_LIMIT, entrypoint=None):
    name = "%s-%d-%d" % (PREFIX, os.getpid(), next(_counter))
    command = ["docker", "run", "--rm", "--name", name, "--pull", "never", *ISOLATION]
    if entrypoint:
        command += ["--entrypoint", entrypoint]
    command += [image, *argv]
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    try:
        out, _ = proc.communicate(timeout=limit)
        return out, False
    except subprocess.TimeoutExpired:
        docker("kill", name, check=False)
        out, _ = proc.communicate(timeout=60)
        docker("rm", "-f", name, check=False)
        return out, True


def strip_file_capability(source, component, state):
    """Rebuild the same binary without its file capability.

    With all capabilities dropped the kernel refuses to execute a file that asks
    for one. Copying the bytes into an empty image drops the attribute and keeps
    the isolation as it is.
    """
    context = os.path.join(WORK, "build", source.split("@")[1].split(":")[1][:16])
    os.makedirs(context, exist_ok=True)
    holder = "%s-copy-%d-%d" % (PREFIX, os.getpid(), next(_counter))
    docker("create", "--name", holder, "--network", "none", source, component)
    try:
        binary = os.path.join(context, component)
        docker("cp", "%s:/usr/local/bin/%s" % (holder, component), binary)
    finally:
        docker("rm", "-f", holder, check=False)
    with open(binary, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    os.chmod(binary, 0o755)
    with open(os.path.join(context, "Dockerfile"), "w") as handle:
        handle.write('FROM scratch\nCOPY %s /%s\nENV PATH=/\n' % (component, component))
    tag = "%s/%s:%s" % (PREFIX, component, digest[:16])
    docker("build", "--network", "none", "-t", tag, context)
    os.remove(binary)
    state["built"].append(tag)
    return tag, digest


def registry_image(state, component, version):
    key = "%s %s" % (component, version)
    record = state["images"].get(key)
    if record and present(record["run"]):
        return record
    ref = "registry.k8s.io/%s:v%s" % (component, version)
    had = present(ref)
    if not had:
        docker("pull", "-q", ref)
    digest = repo_digest(ref)
    with _lock:
        if not had:
            state["pulled"].append(digest)
    record = {"run": digest, "digest": digest, "version": version}
    probe, _ = raw_start(digest, [component, "--version"])
    if "operation not permitted" in probe:
        tag, sha = strip_file_capability(digest, component, state)
        record.update(run=tag, binary_sha256=sha)
    state["images"][key] = record
    return record


def node_images(state, minors):
    """One kindest/node image per minor: local ones first, then at most 15 pulls."""
    found = {}
    for record in state.get("node", {}).values():
        if present(record["run"]):
            found[record["minor"]] = record
    listing = docker("images", "--digests", "--format", "{{.Digest}}", "kindest/node").stdout.split()
    for digest in listing:
        if not digest.startswith("sha256:"):
            continue
        ref = "kindest/node@" + digest
        out, _ = raw_start(ref, ["--version"], entrypoint="kubelet", limit=90)
        seen = re.search(r"^Kubernetes v1\.(\d+)\.(\d+)\s*$", out, re.M)
        if seen:
            minor = int(seen.group(1))
            found.setdefault(minor, {"run": ref, "digest": ref, "minor": minor,
                                     "version": "1.%d.%s" % (minor, seen.group(2))})
    missing = [m for m in sorted(minors) if m not in found]
    tags = {}
    url = "https://hub.docker.com/v2/repositories/kindest/node/tags?page_size=100"
    while url:
        page = json.loads(fetch(url))
        for entry in page["results"]:
            match = re.fullmatch(r"v1\.(\d+)\.(\d+)", entry["name"])
            if match:
                tags.setdefault(int(match.group(1)), []).append(int(match.group(2)))
        url = page.get("next")
    for minor in missing:
        if minor not in tags or state["hub_pulls"] >= HUB_PULL_LIMIT:
            continue
        ref = "kindest/node:v1.%d.%d" % (minor, max(tags[minor]))
        state["hub_pulls"] += 1
        pulled = docker("pull", "-q", ref, check=False)
        if pulled.returncode != 0:
            print("pull failed for %s: %s" % (ref, pulled.stderr.strip()[-300:]))
            if "toomanyrequests" in pulled.stderr or "rate limit" in pulled.stderr:
                break
            continue
        digest = repo_digest(ref)
        state["pulled"].append(digest)
        out, _ = raw_start(digest, ["--version"], entrypoint="kubelet", limit=90)
        seen = re.search(r"^Kubernetes v1\.%d\.(\d+)\s*$" % minor, out, re.M)
        if not seen:
            print("unexpected kubelet version in %s: %r" % (ref, out[:200]))
            continue
        found[minor] = {"run": digest, "digest": digest, "minor": minor,
                        "version": "1.%d.%s" % (minor, seen.group(1))}
        save_state(state)
    state["node"] = {str(m): r for m, r in found.items()}
    save_state(state)
    return found


def start(record, component, extra):
    if component == "kubelet":
        return raw_start(record["run"], ["--v=1", *extra], entrypoint="kubelet")
    return raw_start(record["run"], [component, "-v=1", *extra])


def image_for(component, version):
    state = load_state()
    if component == "kubelet":
        minor = int(version.split(".")[1])
        record = node_images(state, [minor])[minor]
    else:
        record = registry_image(state, component, version)
    save_state(state)
    return record


def cleanup():
    """Remove only the images this program pulled or built."""
    state = load_state()
    for ref in state["built"] + state["pulled"]:
        done = docker("rmi", ref, check=False)
        if done.returncode != 0:
            print("kept %s: %s" % (ref, done.stderr.strip()[-200:]))
    state.update(images={}, pulled=[], built=[], node={})
    save_state(state)
