#!/usr/bin/env python3
"""Derive what a person chose by hand, or say "cannot derive". Never a guess.

    derive.py --charts charts-top50.tsv --releases releases-top50.tsv --out DIR

From a public Helm chart (index, values, and the template line that writes the
image): the program's image reference and the releases that chart versions move
between. From the image's config: the path to start. Both are then compared
with the hand choice of measure.py and the releases file. Nothing is started,
nothing is pulled: charts, manifests and config blobs are only read, and chart
archives are read in memory.
"""

import argparse
import hashlib
import http.client
import io
import json
import os
import re
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zlib

import yaml

import measure as m

MAX_INDEX = 128 * 1024 * 1024
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_MEMBER = 4 * 1024 * 1024
LINES = 5
CHARTS_PER_PROGRAM = 150
# A registry may count every manifest read as a pull: 30 in 6 hours on docker.io.
HUB_READS = 30
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
REPOSITORY = re.compile(r"[a-z0-9.:-]+(/[a-z0-9._-]+)+")
# Two of the 50 have a hand-chosen image and releases but were never started.
UNSTARTED = {
    "open-webui": ("ghcr.io/open-webui/open-webui", ["0.10.2", "0.11.4", "0.12.5", "0.13.5", "0.14.3"]),
    "ollama": ("docker.io/ollama/ollama", ["0.32.15", "0.33.3", "0.34.4", "0.35.1", "0.40.25"]),
}
HINTS = ("tag", "registry", "digest", "sha", "pullPolicy", "useDigest")
INITS = ("tini", "dumb-init", "catatonit")
SHELLS = ("init", "sh", "bash", "ash", "dash", "env", "su-exec", "gosu")


class CannotDerive(Exception):
    pass


# -------------------------------------------------------------------- the chart

def read_chart(content):
    """(Chart.yaml, values.yaml, {path: template}) of an archive; sub-charts are left out."""
    chart, values, templates = None, None, {}
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if parts[:1] == ["."]:
                parts = parts[1:]
            if not member.isfile() or len(parts) < 2 or ".." in parts:
                continue
            inside = "/".join(parts[1:])
            wanted = inside in ("Chart.yaml", "values.yaml") or parts[1] == "templates"
            if not wanted:
                continue
            if member.size > MAX_MEMBER:
                raise CannotDerive("a chart file over the size limit")
            text = archive.extractfile(member).read().decode("utf-8", "replace")
            if inside == "Chart.yaml":
                chart = yaml.load(text, Loader=LOADER)
            elif inside == "values.yaml":
                values = yaml.load(text, Loader=LOADER)
            else:
                templates[inside] = text
    if not isinstance(chart, dict) or not isinstance(values, dict):
        raise CannotDerive("no Chart.yaml or values.yaml")
    return chart, values, templates


def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def image_blocks(values, path=(), depth=0):
    """(path, {repository, ...}) of everything in values that reads as an image."""
    if depth > 8 or not isinstance(values, dict):
        return
    for key, value in values.items():
        here = path + (str(key),)
        named = str(key).lower().endswith("image")
        if isinstance(value, dict):
            repository = value.get("repository")
            if isinstance(repository, str) and repository and (named or any(hint in value for hint in HINTS)):
                yield here, value
            yield from image_blocks(value, here, depth + 1)
        elif named and isinstance(value, str) and re.fullmatch(r"[^\s{]+/[^\s{]+:[^\s{:/]+", value):
            repository, _, tag = value.rpartition(":")
            yield here, {"repository": repository, "tag": tag}


def choose_block(blocks, names):
    """The one image of the program: named like it, else the chart's top `image`."""
    wanted = {norm(name) for name in names}
    named = [(path, block) for path, block in blocks
             if norm(block["repository"].partition("@")[0].rstrip("/").rsplit("/", 1)[-1].partition(":")[0]) in wanted]
    top = [(path, block) for path, block in blocks if path == ("image",)]
    if named:
        repositories = {(block.get("registry") or "", block["repository"]) for _, block in named}
        if len(repositories) > 1:
            raise CannotDerive("several images are named like the program")
        if top and (top[0][1].get("registry") or "", top[0][1]["repository"]) not in repositories:
            raise CannotDerive("the top image and the image named like the program differ")
        shortest = min(len(path) for path, _ in named)
        first = [(path, block) for path, block in named if len(path) == shortest]
        if len({str(block.get("tag") or "") for _, block in first}) > 1:
            raise CannotDerive("the image named like the program has two tags")
        return first[0] + ("named",)
    if top:
        return top[0] + ("top",)
    if len({(block.get("registry") or "", block["repository"]) for _, block in blocks}) == 1:
        return blocks[0] + ("only",)
    raise CannotDerive("no image block" if not blocks else "%d image blocks, none named like the program" % len(blocks))


def full_repository(block, values):
    top = values.get("global")
    top = top if isinstance(top, dict) else {}
    inner = top.get("image")
    forced = top.get("imageRegistry") or (inner.get("registry") if isinstance(inner, dict) else None)
    registry = block.get("registry") or ""
    if forced and registry and forced != registry:
        raise CannotDerive("a global and an own registry are both set")
    registry = registry or forced or ""
    repository = block["repository"]
    if registry:
        if not repository.startswith(registry + "/"):
            repository = registry.rstrip("/") + "/" + repository
    else:
        first = repository.split("/")[0]
        if "/" not in repository or not ("." in first or ":" in first or first == "localhost"):
            repository = "docker.io/" + repository
    if repository.startswith("docker.io/") and repository.count("/") == 1:
        repository = "docker.io/library/" + repository[len("docker.io/"):]
    if not REPOSITORY.fullmatch(repository):
        raise CannotDerive("not a plain repository: %r" % repository[:80])
    return repository


def tag_forms(path, templates):
    """How the template lines that write the image use this tag: {"plain", "app", "vapp"}.

    Raises for a use that is not one of the known forms, so that no suffix or
    other default is missed.
    """
    dotted = r"\$?\.Values\." + r"\.".join(re.escape(part) for part in path)
    tag = dotted + r"\.tag(?![\w.])"
    app = r"\$?\.Chart\.AppVersion"
    vapp = r'\(\s*printf\s+"v%s"\s+' + app + r"\s*\)"
    known = []
    for kind, default in (("app", app), ("vapp", vapp)):
        known.append((kind, r"%s\s*\|\s*default\s+%s" % (tag, default)))
        known.append((kind, r"default\s+%s\s+%s" % (default, tag)))
        known.append((kind, r'printf\s+"%%s:%%s"\s+%s\.repository\s+\(\s*(?:%s\s*\|\s*default\s+%s|default\s+%s\s+%s)\s*\)'
                      % (dotted, tag, default, default, tag)))
    known.append(("plain", tag))
    forms = set()
    for text in templates.values():
        for line in text.splitlines():
            if not re.search(tag, line):
                continue
            if not (re.search(r"image\s*:", line, re.I) or re.search(dotted + r"\.repository", line)):
                continue
            actions = [found for found in re.finditer(r"\{\{-?(.*?)-?\}\}", line) if re.search(tag, found.group(1))]
            if not actions:
                raise CannotDerive("the tag is used in a form that is not read")
            for action in actions:
                body = re.sub(r"\s*\|\s*quote$", "", action.group(1).strip())
                kind = next((kind for kind, form in known if re.fullmatch(form, body)), None)
                rest = line[action.end():].strip()
                digest = re.match(r"\{\{-?\s*(if|with)\b[^}]*\.(digest|sha)\b", rest)
                if kind is None or not (rest in ("", '"', "'") or digest):
                    raise CannotDerive("the template changes the tag in a form that is not read")
                forms.add(kind)
    if not forms:
        raise CannotDerive("no template line that writes the image with this tag was read")
    return forms


def resolve_image(chart, values, templates, names):
    """{repository, tag, rule, tag_from, path} of the program's image in one chart version."""
    path, block, rule = choose_block(list(image_blocks(values)), names)
    repository = full_repository(block, values)
    forms = tag_forms(path, templates)
    tag = block.get("tag")
    if tag is None or tag == "":
        if forms not in ({"app"}, {"vapp"}):
            raise CannotDerive("empty tag and no template line that shows its default")
        app = chart.get("appVersion")
        if not isinstance(app, str) or not app:
            raise CannotDerive("empty tag and no appVersion")
        tag, tag_from = ("v" if forms == {"vapp"} else "") + app, "appVersion"
    elif not isinstance(tag, str):
        raise CannotDerive("the tag is not a string")
    else:
        tag, tag_from = tag.partition("@")[0], "values"
    if not TAG.fullmatch(tag):
        raise CannotDerive("not a tag: %r" % tag[:80])
    return {"repository": repository, "tag": tag, "rule": rule, "tag_from": tag_from, "path": ".".join(path)}


def version_key(text):
    return [int(part) for part in re.findall(r"\d+", text)]


def index_versions(index, name, repository_url):
    """The released versions of one chart, newest first."""
    charts = index.get("entries") if isinstance(index, dict) else None
    if not isinstance(charts, dict):
        raise CannotDerive("not a chart index")
    entries = charts.get(name)
    if not entries:
        raise CannotDerive("the index has no chart %r" % name)
    if not isinstance(entries, list) or not all(
            isinstance(entry, dict) and isinstance(entry.get("urls") or [], list)
            and all(isinstance(url, str) for url in entry.get("urls") or []) for entry in entries):
        raise CannotDerive("the index entries of %r are not of the chart index shape" % name)
    out = []
    for entry in entries:
        version = str(entry.get("version", ""))
        if entry.get("deprecated") or not re.fullmatch(r"v?\d+\.\d+\.\d+(\+[0-9A-Za-z.-]+)?", version):
            continue
        urls = entry.get("urls") or []
        if not urls:
            continue
        url = urllib.parse.urljoin(repository_url.rstrip("/") + "/", urls[0])
        if url.startswith("https://"):
            out.append({"version": version, "appVersion": str(entry.get("appVersion", "")), "url": url})
    if not out:
        raise CannotDerive("no released chart version with an https address")
    return sorted(out, key=lambda item: version_key(item["version"]), reverse=True)


# --------------------------------------------------------------------- releases

def release_line(versions, load, names, lines=LINES, cap=CHARTS_PER_PROGRAM):
    """(the newest image of each of the newest `lines` release lines, oldest first; why it ended early).

    One chart version per appVersion is read, the newest one. The walk ends at
    the first chart version that cannot be read: nothing is paired across it.
    """
    found, seen, stopped, read = {}, set(), "", 0
    for item in versions:
        if item["appVersion"] and item["appVersion"] in seen:
            continue
        seen.add(item["appVersion"])
        if read >= cap:
            stopped = "limit of %d chart versions" % cap
            break
        read += 1
        try:
            resolved = resolve_image(*load(item["url"]), names=names)
        except CannotDerive as error:
            stopped = "chart %s: %s" % (item["version"], error)
            break
        numbers = version_key(resolved["tag"])
        line = tuple(numbers[:2]) if len(numbers) >= 2 else resolved["tag"]
        if line not in found:
            if len(found) == lines:
                break
        elif version_key(found[line]["tag"]) >= numbers:
            continue
        found[line] = dict(resolved, chart=item["version"])
    return sorted(found.values(), key=lambda entry: version_key(entry["tag"])), stopped


def steps(found):
    return [{"old_chart": old["chart"], "new_chart": new["chart"], "old_repository": old["repository"],
             "new_repository": new["repository"], "old_tag": old["tag"], "new_tag": new["tag"]}
            for old, new in zip(found, found[1:])]


# ------------------------------------------------------------------- start path

def start_path(config):
    """(path, the words before the first option) that the image itself states."""
    entry = list(config.get("Entrypoint") or [])
    if entry and os.path.basename(entry[0]) in INITS:
        entry = entry[1:]
        # An option may take a value: after options only "--" shows where the program starts.
        if entry and entry[0].startswith("-"):
            if "--" not in entry:
                raise CannotDerive("init options without --")
            entry = entry[entry.index("--") + 1:]
    # A command without an entrypoint is only a default, which a chart may replace.
    if not entry or entry[0].startswith("-"):
        raise CannotDerive("the entrypoint names no program")
    words = entry + list(config.get("Cmd") or [])
    base = os.path.basename(words[0])
    if base in SHELLS or base.endswith(".sh") or "entrypoint" in base or not re.fullmatch(r"[A-Za-z0-9._/-]+", words[0]):
        raise CannotDerive("a shell or script chooses the program: %s" % base[:60])
    sub = []
    for word in words[1:]:
        if not re.fullmatch(r"[a-z][a-z0-9-]*", word):
            break
        sub.append(word)
    return words[0], sub


# ------------------------------------------------------------------- comparison

def plain(tag):
    return tag[1:] if tag.startswith("v") else tag


def same_releases(derived, hand):
    if not derived:
        return "cannot derive", 0
    mine, theirs = {plain(tag) for tag in derived}, {plain(tag) for tag in hand}
    return "equal" if mine == theirs else "differ", len(mine & theirs)


def same_path(hand, derived):
    if hand == derived:
        return "equal"
    return "equal by name" if os.path.basename(hand) == os.path.basename(derived) else "differ"


# ---------------------------------------------------------------------- reading

class Redirect(urllib.request.HTTPRedirectHandler):
    """A registry login never follows a redirect to another host."""

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        out = super().redirect_request(request, fp, code, msg, headers, newurl)
        if out is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(request.full_url).netloc:
            out.remove_header("Authorization")
        return out


OPENER = urllib.request.build_opener(Redirect)


def fetch(url, headers=None, limit=MAX_ARCHIVE):
    if not url.startswith("https://"):
        raise CannotDerive("not an https address")
    request = urllib.request.Request(url, headers=dict(headers or {}, **{"User-Agent": "options-derive"}))
    with OPENER.open(request, timeout=120) as response:
        body = response.read(limit + 1)
    if len(body) > limit:
        raise CannotDerive("an answer over the size limit")
    return body


def registry_get(repository, what, accept, tokens):
    """One manifest or blob, without a login."""
    host, _, path = repository.partition("/")
    url = "https://%s/v2/%s/%s" % ("registry-1.docker.io" if host == "docker.io" else host, path, what)
    headers = {"Accept": accept}
    if repository in tokens:
        headers["Authorization"] = "Bearer " + tokens[repository]
    try:
        return fetch(url, headers)
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise
        challenge = dict(re.findall(r'(\w+)="([^"]*)"', error.headers.get("WWW-Authenticate", "")))
        query = {key: value for key, value in challenge.items() if key in ("service", "scope")}
        answer = json.loads(fetch(challenge["realm"] + "?" + urllib.parse.urlencode(query)))
        tokens[repository] = headers["Authorization"] = answer.get("token") or answer["access_token"]
        headers["Authorization"] = "Bearer " + tokens[repository]
        return fetch(url, headers)


def image_config(repository, digest, tokens, reads, limit=HUB_READS):
    """The Config of the linux/amd64 image behind a digest; `reads` counts docker.io."""
    accept = ", ".join(["application/vnd.oci.image.index.v1+json",
                        "application/vnd.docker.distribution.manifest.list.v2+json",
                        "application/vnd.oci.image.manifest.v1+json",
                        "application/vnd.docker.distribution.manifest.v2+json"])

    def document(wanted, kind):
        body = registry_get(repository, "%s/%s" % (kind, wanted), accept, tokens)
        if "sha256:" + hashlib.sha256(body).hexdigest() != wanted:
            raise CannotDerive("the answer does not have the digest asked for")
        return json.loads(body)

    def counted(wanted):
        if repository.startswith("docker.io/"):
            if len(reads) >= limit:
                raise CannotDerive("not read: docker.io read limit")
            reads.append(wanted)
        return document(wanted, "manifests")

    found = counted(digest)
    if "manifests" in found:
        children = [item["digest"] for item in found["manifests"]
                    if (item.get("platform") or {}).get("os") == "linux"
                    and (item.get("platform") or {}).get("architecture") == "amd64"
                    and not (item.get("platform") or {}).get("variant")]
        if len(children) != 1:
            raise CannotDerive("no single linux/amd64 manifest")
        found = counted(children[0])
    return document(found["config"]["digest"], "blobs").get("config") or {}


# -------------------------------------------------------------------------- run

def read_charts(path):
    with open(path, encoding="ascii") as handle:
        rows = [line.split("\t") for line in handle.read().splitlines() if line and not line.startswith("#")]
    if any(len(row) != 3 for row in rows):
        raise ValueError("a chart row is program, index address, chart name")
    return rows


def chart_side(program, url, name, indexes):
    """(releases, why it ended early) from the chart."""
    if url == "-":
        return [], "no chart of the project is listed"
    try:
        if url not in indexes:
            indexes[url] = yaml.load(fetch(url.rstrip("/") + "/index.yaml", limit=MAX_INDEX), Loader=LOADER)
        versions = index_versions(indexes[url], name, url)
        return release_line(versions, lambda address: read_chart(fetch(address)), (program, name))
    except (CannotDerive, OSError, ValueError, yaml.YAMLError, tarfile.TarError,
            EOFError, zlib.error, http.client.HTTPException) as error:
        return [], str(error)[:200] or type(error).__name__


def unread(program, why):
    """The result of a program nothing could be derived or compared for."""
    return {"program": program, "chart": "-", "hand_image": "", "image": "cannot derive", "derived_image": "",
            "rule": "", "tag_from": "", "releases": "cannot derive", "overlap": 0, "hand_releases": [],
            "derived_releases": [], "stopped": why, "steps": [], "starts": []}


def one_program(program, url, name, hand, indexes, tokens, reads, hub_reads):
    """The result of one chart row."""
    parts = [row for row in sorted({row[0] for row in hand})
             if row == program or (program == "argo-cd" and row.startswith("argocd-"))]
    theirs = list(dict.fromkeys(row[1] for row in hand if row[0] in parts))
    if parts:
        repository = m.PROGRAMS[parts[0]]["repository"]
    elif program in UNSTARTED:
        repository, theirs = UNSTARTED[program]
    else:
        return unread(program, "no hand-chosen image or releases for this program")
    found, stopped = chart_side(program, url, name, indexes)
    releases, overlap = same_releases([item["tag"] for item in found], theirs)
    result = {"program": program, "chart": name if url != "-" else "-", "hand_image": repository,
              "image": "cannot derive", "derived_image": "", "rule": "", "tag_from": "",
              "releases": releases, "overlap": overlap, "hand_releases": theirs,
              "derived_releases": [item["tag"] for item in found], "stopped": stopped,
              "steps": steps(found), "starts": []}
    if found:
        newest = found[-1]
        result.update(derived_image=newest["repository"], rule=newest["rule"], tag_from=newest["tag_from"],
                      image="equal" if newest["repository"] == repository else "differ")
    config, path, words, why = None, "", [], ""
    if parts:
        digest = [row[2] for row in hand if row[0] == parts[0]][-1]
        try:
            if not m.DIGEST.fullmatch(digest):
                raise CannotDerive("the hand release is a tag, not a digest")
            config = image_config(repository, digest, tokens, reads, hub_reads)
            path, words = start_path(config)
        except (CannotDerive, OSError, ValueError, KeyError, http.client.HTTPException) as error:
            why = str(error)[:200] or type(error).__name__
    # One image per program; several hand programs may start from it.
    for part in parts:
        spec = m.PROGRAMS[part]
        entry = {"program": part, "hand_path": spec["path"], "hand_subs": list(spec["subs"])}
        if why:
            entry.update(path="cannot derive", why=why, entrypoint=(config or {}).get("Entrypoint"),
                         cmd=(config or {}).get("Cmd"))
        else:
            entry.update(path=same_path(spec["path"], path), derived_path=path, derived_words=words,
                         words="equal" if " ".join(words) in spec["subs"] else "differ",
                         entrypoint=config.get("Entrypoint"), cmd=config.get("Cmd"))
        result["starts"].append(entry)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--charts", required=True, help="program, chart index address, chart name")
    parser.add_argument("--releases", required=True, help="the releases chosen by hand")
    parser.add_argument("--out", required=True)
    parser.add_argument("--hub-reads", type=int, default=HUB_READS, help="docker.io manifest reads allowed")
    args = parser.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    hand = m.read_releases(args.releases, None)
    indexes, tokens, reads, results, failed = {}, {}, [], [], 0
    for program, url, name in read_charts(args.charts):
        try:
            result = one_program(program, url, name, hand, indexes, tokens, reads, min(args.hub_reads, HUB_READS))
        except Exception as error:  # one program must not end the others; the run still fails
            failed += 1
            result = unread(program, ("%s: %s" % (type(error).__name__, error))[:200])
        results.append(result)
        print("%s: image %s, releases %s, start %s" % (program, result["image"], result["releases"],
                                                       result["starts"][0]["path"] if result["starts"] else "-"),
              flush=True)
    with open(os.path.join(args.out, "result.json"), "w", encoding="utf-8") as handle:
        json.dump({"results": results, "hub_reads": len(reads)}, handle, indent=1, sort_keys=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
