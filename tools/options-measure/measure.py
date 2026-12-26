#!/usr/bin/env python3
"""Start released programs with their options and write down what they say.

    measure.py --runner own_flags.py --releases releases.tsv --out DIR --report FILE
               [--only PROGRAM,...] [--container NAME] [--platform linux/amd64|linux/arm64]

The programs are foreign. Every start goes through the locked-down runner of
own_flags.py, which is loaded as it is (its bytes are pinned) and only
tightened here: 64 processes, 30 s for a help text, 20 minutes per image, at
most 2 GiB unpacked. Each command line is compared with the one that is allowed
before it starts.

The output is observations, one file per program and release: what was run and
what was printed. Nothing is concluded from it here. What a program prints is
data.
"""

import argparse
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

SCHEMA = "prufyx.io/option-observations/v1"
PLATFORM = "linux/amd64"
# The platforms that can be asked for, and the variants an index may give each.
PLATFORMS = {"linux/amd64": (None,), "linux/arm64": (None, "v8")}
# own_flags.py as committed at 2e065c599; another file is not run.
RUNNER_SHA256 = "c8af1e5fbb29a18e8fb1a04418fd8639a02b352b99d8f1aa864e115da9f9da23"

HELP_TIMEOUT = 30
IMAGE_SECONDS = 20 * 60
MAX_IMAGE_BYTES = 2 * 1024 ** 3
INVENTED = "prufyx-no-such-option"
BAD = "prufyx-bad-value"
CONTAINER_NAME = re.compile(r"options-measure-[a-z0-9-]{1,40}")

# Bounds of what is kept of one start.
MAX_LINES = 400
NAMING_LINES = 20
MAX_LINE = 4096

# Every flag a start must carry, in this order, and no other.
REQUIRED = [
    "--rm", "--pull", "never", "--network", "none", "--read-only",
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--user", "65534:65534", "--memory", "512m", "--memory-swap", "512m",
    "--cpus", "1", "--pids-limit", "64", "--log-driver", "none",
    "--hostname", "own-flags",
]

THANOS = "quay.io/thanos/thanos"
ARGOCD = "quay.io/argoproj/argocd"


def program(repository, path, subs=("",), help="--help", version="--version", typed="", volumes=()):
    return {"repository": repository, "path": path, "subs": subs, "help": help, "version": version, "typed": typed,
            "volumes": volumes}


# The only programs that are started. `typed` is an option with a value of a
# kind, so that a value of another kind shows that the option was read.
# `volumes` are the only paths its image may declare as volumes: each gets a
# writable disk on which things can also be executed.
PROGRAMS = {
    "thanos": program(THANOS, "/bin/thanos",
                      subs=("query", "sidecar", "store", "rule", "compact", "receive", "query-frontend"),
                      typed="http-grace-period"),
    "prometheus": program("quay.io/prometheus/prometheus", "/bin/prometheus", typed="web.max-connections",
                          volumes=("/prometheus",)),
    "cortex": program("quay.io/cortexproject/cortex", "/bin/cortex", help="-help", version="-version",
                      typed="server.http-listen-port"),
    "alertmanager": program("quay.io/prometheus/alertmanager", "/bin/alertmanager", typed="data.retention",
                            volumes=("/alertmanager",)),
    "argocd-server": program(ARGOCD, "/usr/local/bin/argocd-server", typed="port"),
    "argocd-repo-server": program(ARGOCD, "/usr/local/bin/argocd-repo-server", typed="port"),
    "argocd-application-controller": program(ARGOCD, "/usr/local/bin/argocd-application-controller",
                                             typed="status-processors"),
    "argocd-applicationset-controller": program(ARGOCD, "/usr/local/bin/argocd-applicationset-controller",
                                                typed="concurrent-reconciliations"),
    "argocd-notifications": program(ARGOCD, "/usr/local/bin/argocd-notifications", subs=("controller",),
                                    typed="processors-count"),
    "vault": program("docker.io/hashicorp/vault", "/bin/vault", subs=("server", "agent", "proxy"),
                     help="-help", version="-version", typed="log-rotate-max-files"),
    "traefik": program("ghcr.io/traefik/traefik", "/traefik", typed="ping.terminatingstatuscode", volumes=("/tmp",)),
    "prometheus-operator": program("quay.io/prometheus-operator/prometheus-operator", "/bin/operator",
                                   typed="kubelet-endpoints"),
    "prometheus-config-reloader": program("quay.io/prometheus-operator/prometheus-config-reloader",
                                          "/bin/prometheus-config-reloader", typed="watch-interval"),
    "node-exporter": program("quay.io/prometheus/node-exporter", "/bin/node_exporter", typed="web.max-requests"),
    "kube-state-metrics": program("registry.k8s.io/kube-state-metrics/kube-state-metrics", "/kube-state-metrics",
                                  version="version", typed="port"),
    "postgres": program("docker.io/library/postgres", "postgres"),
    "renovate": program("ghcr.io/renovatebot/renovate", "renovate"),
    "external-secrets": program("ghcr.io/external-secrets/external-secrets", "/bin/external-secrets",
                                typed="concurrent"),
    "loki": program("docker.io/grafana/loki", "/usr/bin/loki", help="-help", version="-version",
                    typed="server.http-listen-port"),
    "mariadb": program("docker.io/library/mariadb", "mariadbd"),
    "grafana": program("docker.io/grafana/grafana", "/usr/share/grafana/bin/grafana", subs=("server",)),
    "cert-manager": program("quay.io/jetstack/cert-manager-controller", "/app/cmd/controller/controller",
                            typed="max-concurrent-challenges"),
    "cloudnativepg": program("ghcr.io/cloudnative-pg/cloudnative-pg", "/manager", subs=("controller",),
                             typed="leader-elect"),
    "cilium": program("quay.io/cilium/cilium", "/usr/bin/cilium-agent", typed="cluster-id"),
    "valkey": program("ghcr.io/valkey-io/valkey", "valkey-server"),
    "podinfo": program("ghcr.io/stefanprodan/podinfo", "./podinfo", typed="port"),
    "prometheus-blackbox-exporter": program("quay.io/prometheus/blackbox-exporter", "/bin/blackbox_exporter",
                                            typed="history.limit"),
    "home-assistant": program("ghcr.io/home-assistant/home-assistant", "hass"),
    "tailscale-operator": program("ghcr.io/tailscale/k8s-operator", "/usr/local/bin/operator"),
    "recyclarr": program("ghcr.io/recyclarr/recyclarr", "recyclarr"),
    "pocket-id": program("ghcr.io/pocket-id/pocket-id", "/app/pocket-id"),
    "litellm": program("ghcr.io/berriai/litellm", "litellm", typed="port"),
    "opentelemetry-collector": program(
        "ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector", "/otelcol"),
    "solidping": program("ghcr.io/fclairamb/solidping", "/app/solidping", subs=("serve",)),
    "helm-controller": program("ghcr.io/fluxcd/helm-controller", "helm-controller", typed="concurrent"),
    "n8n": program("ghcr.io/n8n-io/n8n", "n8n", subs=("start",)),
    "notification-controller": program("ghcr.io/fluxcd/notification-controller", "notification-controller",
                                       typed="concurrent"),
    "coder": program("ghcr.io/coder/coder", "/opt/coder", subs=("server",)),
    "crossplane": program("ghcr.io/crossplane/crossplane", "crossplane", subs=("core start",)),
    "headlamp": program("ghcr.io/headlamp-k8s/headlamp", "/headlamp/headlamp-server", typed="port"),
    "kustomize-controller": program("ghcr.io/fluxcd/kustomize-controller", "kustomize-controller",
                                    typed="concurrent"),
    "argo-workflows": program("quay.io/argoproj/workflow-controller", "workflow-controller", typed="qps"),
    "coredns": program("registry.k8s.io/coredns/coredns", "/coredns", version="-version"),
    "etcd": program("gcr.io/etcd-development/etcd", "/usr/local/bin/etcd", typed="max-snapshots"),
    "external-dns": program("registry.k8s.io/external-dns/external-dns", "/ko-app/external-dns"),
    "redis-exporter": program("quay.io/oliver006/redis_exporter", "/redis_exporter"),
    "ingress-nginx": program("registry.k8s.io/ingress-nginx/controller", "/nginx-ingress-controller",
                             typed="https-port"),
    "longhorn": program("docker.io/longhornio/longhorn-manager", "longhorn-manager", subs=("daemon",)),
    "redis": program("docker.io/library/redis", "redis-server"),
    "nginx": program("docker.io/library/nginx", "nginx", help="-h", version="-v"),
    "mongo": program("docker.io/library/mongo", "mongod"),
    "mysql": program("docker.io/library/mysql", "mysqld"),
    "alloy": program("docker.io/grafana/alloy", "/bin/alloy", subs=("run",)),
    "nats": program("docker.io/library/nats", "nats-server"),
    "velero": program("docker.io/velero/velero", "/velero", subs=("server",)),
    "jenkins": program("docker.io/jenkins/jenkins", "/usr/local/bin/jenkins.sh"),
    "tempo": program("docker.io/grafana/tempo", "/tempo", help="-help", version="-version"),
}

NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
OPTION = re.compile(r"(-{1,2})(" + NAME + r")")
OPTION_ARG = re.compile(r"-{1,2}" + NAME + r"(=" + BAD + r")?")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ​-‏‪-‮⁦-⁩]")
# The second line is traefik's: it names one part of a dotted flag, or none, so
# the lines would not be kept for naming what was asked.
UNKNOWN_WORDING = re.compile(r"unknown (long |short |shorthand )?flag|flag provided but not defined|unexpected argument"
                             r"|field not found, node: |invalid node |cannot be a standalone element"
                             r"|incompatible deprecated install configuration option")


class Refuse(Exception):
    """A rule of the isolation or of the input is not met; the run ends."""


class NoObservation(Exception):
    """Nothing is written for this program and release; never half a file."""


# ---------------------------------------------------------------- shared images

# Runs on one machine share images. Whoever uses one holds a shared lock on its
# name; removing it needs the lock alone.
LOCKS = os.path.expanduser("~/.cache/options-measure/images")


def lock_file(ref, directory=None):
    os.makedirs(directory or LOCKS, exist_ok=True)
    return open(os.path.join(directory or LOCKS, hashlib.sha256(ref.encode()).hexdigest()), "a")


def hold(ref, directory=None):
    """Keep an image from being removed until the returned file is closed."""
    handle = lock_file(ref, directory)
    fcntl.flock(handle, fcntl.LOCK_SH)
    return handle


def remove_unused(ref, directory=None, run=subprocess.run):
    """Remove an image unless another run holds it."""
    with lock_file(ref, directory) as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        run(["docker", "rmi", ref], capture_output=True)
        return True


# ---------------------------------------------------------------- the runner

def load_runner(path, expected=None):
    with open(path, "rb") as handle:
        content = handle.read()
    if hashlib.sha256(content).hexdigest() != (expected or RUNNER_SHA256):
        raise Refuse("the runner is not the expected own_flags.py")
    spec = importlib.util.spec_from_file_location("own_flags", path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    return runner


def arguments_allowed(spec, args):
    for sub in spec["subs"]:
        words = sub.split()
        if args[:len(words)] != words:
            continue
        rest = args[len(words):]
        if len(rest) == 1 and (rest[0] in (spec["help"], spec["version"]) or OPTION_ARG.fullmatch(rest[0])):
            return True
        if len(rest) == 2 and OPTION.fullmatch(rest[0]) and rest[1] == BAD:
            return True
    return args == [spec["help"]] or args == [spec["version"]]


def check_command(command, container):
    """Refuse every command line that is not exactly an allowed start."""
    head = ["docker", "run", "--name", container] + REQUIRED + ["--entrypoint"]
    if not CONTAINER_NAME.fullmatch(container) or command[:len(head)] != head or len(command) < len(head) + 3:
        raise Refuse("a start without exactly the required flags")
    path, image, args = command[len(head)], command[len(head) + 1], command[len(head) + 2:]
    repository, at, digest = image.partition("@")
    if not (at and DIGEST.fullmatch(digest)):
        raise Refuse("an image without a digest")
    for spec in PROGRAMS.values():
        if spec["repository"] == repository and spec["path"] == path and arguments_allowed(spec, args):
            return
    raise Refuse("a program or arguments that are not on the list")


class Guarded:
    """subprocess as the runner sees it: no start without the check."""

    def __init__(self, real, container):
        self.real, self.container = real, container

    def __getattr__(self, name):
        return getattr(self.real, name)

    def run(self, command, **options):
        # An image that declares a volume gets an anonymous one from Docker; a
        # removal by hand leaves it behind unless -v says to take it along.
        command = list(command)
        if command[:3] == ["docker", "rm", "-f"]:
            command.insert(3, "-v")
        return self.real.run(command, **options)

    def Popen(self, command, **options):
        check_command(list(command), self.container)
        if set(options) - {"stdin", "stdout", "stderr"}:
            raise Refuse("a start with settings of its own")
        return self.real.Popen(command, **options)


def tighten(runner, container):
    """Set the runner to the limits used here. Only ever stricter."""
    if not CONTAINER_NAME.fullmatch(container):
        raise Refuse("not a container name")
    flags = list(runner.SANDBOX)
    flags[flags.index("--pids-limit") + 1] = "64"
    if flags != REQUIRED:
        raise Refuse("the runner's flags are not the required ones")
    runner.SANDBOX = flags
    runner.CONTAINER = container
    runner.OUTPUT_CAP = min(runner.OUTPUT_CAP, 4 * 1024 * 1024)
    runner.subprocess = Guarded(subprocess, container)
    runner.streams = []
    runner._drain = watched_drain(runner)


def watched_drain(runner):
    """The runner's reading of one stream, which also notes whether all of it was kept.

    The runner cuts a stream at a number of bytes and goes on if its reading does
    not end; neither can be told from the text it returns.
    """
    def drain(stream, sink):
        state, total = {"whole": False}, 0
        runner.streams.append(state)
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            if total < runner.OUTPUT_CAP:
                sink.append(chunk[:runner.OUTPUT_CAP - total])
            total += len(chunk)
        # Reached only at the end of the stream: a failure to read leaves it not whole.
        state["whole"] = total <= runner.OUTPUT_CAP

    return drain


class Docker:
    """Starts of one program of one image, within the time of that image."""

    def __init__(self, runner, ref, spec, spent, clock=time.monotonic):
        self.runner, self.ref, self.spec, self.spent, self.clock = runner, ref, spec, spent, clock

    def __call__(self, args, timeout=None):
        if self.spent.get(self.ref, 0) >= IMAGE_SECONDS:
            raise NoObservation("over 20 minutes for one image")
        timeout = self.runner.START_TIMEOUT if timeout is None else timeout
        begun = self.clock()
        self.runner.streams.clear()
        code, text = self.runner.docker_run(self.ref, self.spec["path"], args, min(timeout, HELP_TIMEOUT))
        self.spent[self.ref] = self.spent.get(self.ref, 0) + self.clock() - begun
        # Both streams, each read to its end and nothing of it dropped.
        if len(self.runner.streams) != 2 or not all(state["whole"] for state in self.runner.streams):
            raise NoObservation("the output is not whole")
        if len(text) >= self.runner.OUTPUT_CAP - 8:
            raise NoObservation("more output than the limit")
        if code == 125:
            raise NoObservation("the container did not start")
        return code, text


# ---------------------------------------------------------------- the images

def manifest(runner, repository, reference):
    """(digest, document) of one manifest, fetched without a login."""
    host, _, path = repository.partition("/")
    api = "registry-1.docker.io" if host == "docker.io" else host
    url = "https://%s/v2/%s/manifests/%s" % (api, path, reference)
    headers = {"Accept": ", ".join([
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json"])}
    try:
        body, _ = runner.fetch(url, headers)
    except runner.urllib.error.HTTPError as error:
        if error.code != 401:
            raise
        challenge = dict(re.findall(r'(\w+)="([^"]*)"', error.headers.get("WWW-Authenticate", "")))
        query = {k: v for k, v in challenge.items() if k in ("service", "scope")}
        token = json.loads(runner.fetch(challenge["realm"] + "?" + runner.urllib.parse.urlencode(query))[0])
        headers["Authorization"] = "Bearer " + (token.get("token") or token["access_token"])
        body, _ = runner.fetch(url, headers)
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    if reference.startswith("sha256:") and reference != digest:
        raise NoObservation("the manifest does not have the digest asked for")
    return digest, json.loads(body)


def architecture_of(platform):
    if platform not in PLATFORMS:
        raise Refuse("not a platform that is measured")
    return platform.partition("/")[2]


def platform_digest(runner, repository, reference, platform=PLATFORM):
    """The digest of the platform's manifest behind a tag or digest."""
    architecture_of(platform)
    digest, document = manifest(runner, repository, reference)
    if "manifests" not in document:
        # A single manifest does not say its platform; it is only ever taken
        # for amd64, where the pulled image is then checked.
        if platform != PLATFORM:
            raise NoObservation("no index, so no %s manifest is shown" % platform)
        return digest
    return platform_entry(document, platform)


def platform_entry(document, platform):
    """The digest of the platform's manifest in an index that has been read."""
    architecture = architecture_of(platform)
    found = [item["digest"] for item in document["manifests"]
             if (item.get("platform") or {}).get("os") == "linux"
             and (item.get("platform") or {}).get("architecture") == architecture
             and (item.get("platform") or {}).get("variant") in PLATFORMS[platform]]
    if len(found) != 1 or not DIGEST.fullmatch(found[0]):
        raise NoObservation("no single %s manifest" % platform)
    return found[0]


def start_of(config):
    """The image's own start settings, or None when they are not readable."""
    words = {}
    for key, source in (("entrypoint", "Entrypoint"), ("args", "Cmd")):
        found = config.get(source)
        found = [] if found is None else found
        if not isinstance(found, list) or not all(
                isinstance(word, str) and len(word) <= MAX_LINE and not CONTROL.search(word) for word in found):
            return None
        words[key] = found
    if words["entrypoint"] and not re.fullmatch(r"[A-Za-z0-9._/-]{1,256}", words["entrypoint"][0]):
        return None
    return words


def inspect(ref):
    done = subprocess.run(["docker", "image", "inspect", ref], capture_output=True, text=True, timeout=60)
    if done.returncode != 0:
        raise NoObservation("the image cannot be inspected")
    return json.loads(done.stdout)[0]


def checked_image(found, digest, platform=PLATFORM, volumes=()):
    """The start settings of a pulled image that may be started."""
    declared = (found.get("Config") or {}).get("Volumes") or {}
    if not isinstance(declared, dict) or set(declared) - set(volumes):
        raise NoObservation("the image declares a volume that is not listed for this program")
    if found.get("Os") != "linux" or found.get("Architecture") != architecture_of(platform):
        raise NoObservation("not a %s image" % platform)
    if not any(item.endswith("@" + digest) for item in found.get("RepoDigests") or ()):
        raise NoObservation("the image here is not the one asked for")
    if not 0 < found.get("Size", 0) <= MAX_IMAGE_BYTES:
        raise NoObservation("unpacked size over 2 GiB or unknown")
    return start_of(found.get("Config") or {})


# -------------------------------------------------------------- observations

def read_help(runner, run, words, help):
    """The help text, read twice, and the names it lists, which choose the starts."""
    seen, names = [], []
    for _ in range(2):
        code, text = run(words + [help], HELP_TIMEOUT)
        if code is None:
            raise NoObservation("the help did not end")
        text = runner.untimed(text)
        found = {}
        for spelled, info in runner.parse_flags(text).items():
            option = OPTION.fullmatch(spelled)
            if option:
                marked = re.search(r"(?<![\w-])--\[no-\]" + re.escape(option.group(2)) + r"(?![\w.-])", text)
                found[option.group(2)] = {"dash": option.group(1), "switch": marked is not None,
                                          "takes": bool(info["takes_value"]) or bool(info["default"])}
        seen.append({"code": code, "output": text})
        names.append(found)
    if not names[0]:
        raise NoObservation("no options read from the help")
    return {"help": seen, "names": names[0]}


def pick_switch(names):
    """An option without a value, to be tried with no- in front."""
    bare = sorted(name for name, info in names.items() if info["switch"])
    if not bare:
        bare = sorted(name for name, info in names.items()
                      if not info["takes"] and name not in ("help", "version", "help-long", "help-man"))
    return bare[0] if bare else None


def kept_lines(runner, asked, text):
    """The lines of an answer that say something about what was asked."""
    named = [re.compile(r"(?<![\w.\-])-{0,2}" + re.escape(name) + r"(?![\w\-])")
             for name in (word.lstrip("-").partition("=")[0] for word in asked)]
    kept, naming = [], 0
    for line in runner.untimed(text).splitlines():
        says = BAD in line or UNKNOWN_WORDING.search(line) is not None
        if not says:
            if naming >= NAMING_LINES or not any(pattern.search(line) for pattern in named):
                continue
            naming += 1
        if len(line) > MAX_LINE or len(kept) >= MAX_LINES:
            raise NoObservation("an answer too long to keep")
        kept.append(line)
    return kept


def version_key(release):
    return [int(part) for part in re.findall(r"\d+", release)]


def gone_names(names, release):
    """(names older releases list and this one lacks, names of this one a newer release lacks).

    `names` is {release: set of names}.
    """
    mine, at = names[release], version_key(release)
    older = [found for other, found in names.items() if version_key(other) < at]
    newer = [found for other, found in names.items() if version_key(other) > at]
    return (set().union(*older) - mine if older else set(),
            {name for name in mine if any(name not in found for found in newer)})


def every_names(names, release, part):
    """Like gone_names, for part "K/N" of all names: every name of the release, gone or not."""
    found = re.fullmatch(r"([1-9]\d{0,2})/([1-9]\d{0,2})", part)
    if not found or int(found.group(1)) > int(found.group(2)):
        raise Refuse("not a part: %r" % part[:20])
    number, parts = int(found.group(1)), int(found.group(2))
    # The part depends on the name alone, so a later job cuts the same way.
    wanted = {name for name in set().union(*names.values())
              if int(hashlib.sha256(name.encode()).hexdigest(), 16) % parts == number - 1}
    older = gone_names(names, release)[0]
    return older & wanted, names[release] & wanted


def starts_of(spec, names, candidates, leaving=(), dashes=None):
    """The arguments to try on one subcommand, fixed before any answer is known.

    Every name that leaves between two releases is tried on both, alone and
    with a value nothing takes. A name is spelled with the dashes its help line
    shows; `dashes` has them for names only an older release lists.
    """
    dash = "-" if all(info["dash"] == "-" for info in names.values()) else "--"

    def spelled(name):
        return (names[name]["dash"] if name in names else (dashes or {}).get(name, dash)) + name

    typed = spec["typed"] if spec["typed"] in names else None
    switch = pick_switch(names)
    asked = [[dash + INVENTED], [spelled(typed or sorted(names)[0])]]
    asked += [[spelled(name)] for name in sorted(candidates - set(names))
              if len(name) >= 2 and OPTION_ARG.fullmatch(spelled(name))]
    if typed:
        asked += [[dash + typed + "=" + BAD], ["-" + typed + "=" + BAD], ["--" + typed + "=" + BAD],
                  ["-" + INVENTED + "=" + BAD], ["--" + INVENTED + "=" + BAD], [dash + typed, BAD]]
    if switch:
        asked.append([dash + "no-" + switch])
    more, used = [], set()
    for name in sorted(set(leaving) | (set(candidates) - set(names))):
        if len(name) >= 2 and OPTION_ARG.fullmatch(spelled(name)):
            more += [[spelled(name)], [spelled(name) + "=" + BAD]]
            used.add(spelled(name)[:-len(name)])
    # Each spelling in use has its own invented name, alone and with a value.
    if typed:
        used.add(spelled(typed)[:-len(typed)])
    for prefix in sorted(used):
        more += [[prefix + INVENTED], [prefix + INVENTED + "=" + BAD]]
    for args in more:
        if args not in asked:
            asked.append(args)
    return asked


def observe(runner, run, spec, helps, candidates, leaving=None, dashes=None):
    """The version answer and, per subcommand, the help texts and the starts."""
    code, text = run([spec["version"]])
    subcommands = {}
    for sub in spec["subs"]:
        starts = []
        for args in starts_of(spec, helps[sub]["names"], candidates[sub], (leaving or {}).get(sub, ()),
                              (dashes or {}).get(sub)):
            answered, said = run(sub.split() + args)
            starts.append({"args": sub.split() + args, "code": answered, "lines": kept_lines(runner, args, said)})
        subcommands[sub] = {"help": helps[sub]["help"], "starts": starts}
    return {"version": {"code": code, "output": runner.untimed(text)[:MAX_LINE]}, "subcommands": subcommands}


def document(name, release, digest, start, observed, platform=PLATFORM):
    out = {"schema": SCHEMA, "program": name, "release": release, "start": start,
           "image": {"repository": PROGRAMS[name]["repository"], "digest": digest, "platform": platform}}
    out.update(observed)
    return out


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def write(out, observed):
    os.makedirs(out, exist_ok=True)
    os.chmod(out, 0o755)
    path = os.path.join(out, "%s@%s.json" % (observed["program"], observed["release"]))
    with open(path, "xb") as handle:
        handle.write(canonical(observed))
    os.chmod(path, 0o644)


def read_releases(path, only):
    rows = []
    with open(path, encoding="ascii") as handle:
        for line in handle.read().splitlines():
            if not line or line.startswith("#"):
                continue
            cells = line.split("\t")
            if len(cells) != 3 or cells[0] not in PROGRAMS or not IDENT.fullmatch(cells[1]) \
                    or not (IDENT.fullmatch(cells[2]) or DIGEST.fullmatch(cells[2])):
                raise Refuse("not a release row: %r" % line[:100])
            if only is None or cells[0] in only:
                rows.append(tuple(cells))
    return rows


def resolved_digest(runner, repository, reference, cache, platform=PLATFORM):
    """platform_digest, read from the registry once per digest when `cache` names a file.

    A registry may count every manifest read as a pull. Only a reference that is
    a digest is kept: what stands behind it cannot change. The file does not
    name a platform, so only the default one is read from it or written to it.
    """
    if platform != PLATFORM:
        return platform_digest(runner, repository, reference, platform)
    if not cache or not DIGEST.fullmatch(reference):
        return platform_digest(runner, repository, reference)
    key = "%s@%s" % (repository, reference)
    if os.path.exists(cache):
        with open(cache, encoding="ascii") as handle:
            for line in handle.read().splitlines():
                cells = line.split(" ")
                if len(cells) == 2 and cells[0] == key and DIGEST.fullmatch(cells[1]):
                    return cells[1]
    digest = platform_digest(runner, repository, reference)
    with open(cache, "a", encoding="ascii") as handle:
        handle.write("%s %s\n" % (key, digest))
    return digest


@contextlib.contextmanager
def image_here(runner, ref, keep, pulled, record, held):
    """The image for as long as it is used.

    One that this call had to pull is removed again, unless `keep`: a program
    with many releases would otherwise fill the disk. One that was here stays.
    """
    handle = None
    if held is not None:
        handle = hold(ref)
        held.append(handle)
    new = runner.pull(ref)
    try:
        if new:
            pulled.append(ref)
            if record:
                with open(record, "a", encoding="ascii") as noted:
                    noted.write(ref + "\n")
        yield
    finally:
        if new and not keep:
            if handle:
                handle.close()
            remove_unused(ref)


def measure(runner, rows, out, report, pulled, observed_only=None, record=None, cache=None, part=None,
            held=None, using=None, platform=PLATFORM, keep=False):
    """Observations of the listed releases; what gets none is in the report.

    Every listed release has its help read, since names come from all of them;
    `observed_only` limits which releases are then started further. Each pulled
    image is also noted in the file `record`. Without `keep` an image is removed
    after its help is read and pulled again to be started further.
    """
    spent, ready = {}, {}
    for name, release, reference in rows:
        spec = PROGRAMS[name]
        try:
            digest = resolved_digest(runner, spec["repository"], reference, cache, platform)
            ref = "%s@%s" % (spec["repository"], digest)
            if using:
                with open(using, "a", encoding="ascii") as handle:
                    handle.write(ref + "\n")
            with image_here(runner, ref, keep, pulled, record, held):
                start = checked_image(inspect(ref), digest, platform, spec["volumes"])
                run = Docker(runner, ref, spec, spent)
                helps = {sub: read_help(runner, run, sub.split(), spec["help"]) for sub in spec["subs"]}
        except (NoObservation, RuntimeError, subprocess.TimeoutExpired) as error:
            report.append({"program": name, "release": release, "observed": False, "why": str(error)[:200]})
            continue
        ready[(name, release)] = (run, digest, start, helps)
        print("help read: %s %s" % (name, release), flush=True)
    for (name, release), (run, digest, start, helps) in ready.items():
        spec = PROGRAMS[name]
        if observed_only is not None and release not in observed_only:
            continue
        candidates, leaving, dashes = {}, {}, {}
        for sub in spec["subs"]:
            listed = {other: set(found[3][sub]["names"]) for (program, other), found in ready.items() if program == name}
            candidates[sub], leaving[sub] = every_names(listed, release, part) if part else gone_names(listed, release)
            # The newest older release that lists a name says how it is spelled.
            dashes[sub] = {}
            for other in sorted((r for r in listed if version_key(r) < version_key(release)), key=version_key):
                dashes[sub].update({n: info["dash"] for n, info in ready[(name, other)][3][sub]["names"].items()})
        try:
            with image_here(runner, run.ref, keep, pulled, record, held):
                checked_image(inspect(run.ref), digest, platform, spec["volumes"])
                observed = observe(runner, run, spec, helps, candidates, leaving, dashes)
            write(out, document(name, release, digest, start, observed, platform))
        except (NoObservation, RuntimeError, subprocess.TimeoutExpired) as error:
            report.append({"program": name, "release": release, "observed": False, "why": str(error)[:200]})
            continue
        report.append({"program": name, "release": release, "observed": True, "seconds": round(spent.get(run.ref, 0))})
        print("observed: %s %s" % (name, release), flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runner", required=True, help="own_flags.py")
    parser.add_argument("--releases", required=True, help="program, release, tag or digest")
    parser.add_argument("--out", required=True, help="new or empty directory for the observations")
    parser.add_argument("--report", required=True, help="what was and was not observed")
    parser.add_argument("--only", help="program names, comma separated")
    parser.add_argument("--platform", choices=sorted(PLATFORMS), default=PLATFORM,
                        help="which image of the release's index is started")
    parser.add_argument("--container", default="options-measure-run-%d" % os.getpid())
    parser.add_argument("--observe", help="releases to start further, comma separated; default all")
    parser.add_argument("--keep", action="store_true", help="leave the pulled images; the caller removes them")
    parser.add_argument("--pulled", help="file that gets one line per pulled image")
    parser.add_argument("--start-seconds", type=int, help="shorter time limit of one start, for programs that stay up")
    parser.add_argument("--resolved", help="file that keeps the platform manifest of each digest read")
    parser.add_argument("--every-name", metavar="K/N",
                        help="start part K of N of all names, also those that stay listed")
    parser.add_argument("--used", help="file that gets one line per image used, pulled or not")
    args = parser.parse_args(argv)
    pulled, report, held = [], [], []

    def stop(signum, frame):
        raise SystemExit(124)

    # A time limit from outside still writes the report and leaves no container.
    signal.signal(signal.SIGTERM, stop)
    try:
        if os.path.lexists(args.out) and os.listdir(args.out):
            raise Refuse("the output directory is not new or empty")
        runner = load_runner(args.runner)
        tighten(runner, args.container)
        if args.start_seconds:
            # Only ever stricter than the runner's own limit.
            runner.START_TIMEOUT = max(1, min(runner.START_TIMEOUT, args.start_seconds))
        only = None if args.only is None else set(filter(None, args.only.split(",")))
        if only is not None and not only:
            raise Refuse("an empty --only")
        rows = read_releases(args.releases, only)
        # An empty client directory: no login, and no proxy settings put into containers.
        with tempfile.TemporaryDirectory() as client:
            os.environ["DOCKER_CONFIG"] = client
            try:
                measure(runner, rows, args.out, report, pulled,
                        set(args.observe.split(",")) if args.observe else None, args.pulled, args.resolved,
                        args.every_name, held, args.used, args.platform, args.keep)
            except runner.Stop as error:
                raise Refuse(str(error))
            finally:
                Guarded(subprocess, args.container).run(["docker", "rm", "-f", args.container], capture_output=True)
                for handle in held:
                    handle.close()
                for ref in [] if args.keep else pulled:
                    remove_unused(ref)
                with open(args.report, "w", encoding="utf-8") as handle:
                    json.dump(report, handle, indent=1, sort_keys=True)
    except (Refuse, OSError) as error:
        print("refused: %s" % error, file=sys.stderr)
        return 1
    print("done: %d without observations" % sum(1 for item in report if not item["observed"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
