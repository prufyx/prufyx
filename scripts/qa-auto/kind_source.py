#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Finds where a project's own chart comes from, given only the project's repository, and writes the chart steps of
kind_requests.json for what it finds.

  kind_source.py --projects FILE [--out FILE] [--apply kind_requests.json]

FILE: one project a line, "name<TAB>github.com/owner/repository". Three routes, all from the project's own account:
 - documented index: a chart repository or registry that a file of the project's repository (or of a repository of the
   same account that holds its charts or docs) names, and that lists a chart of the project's name;
 - charts folder: a Chart.yaml of that name in those repositories;
 - release assets: a chart package among the files of the newest releases.
Only the first gives a step: the requested-steps form names a chart repository, so a chart found only as a folder or as
a release file is listed as "not runnable". An address is taken only when its publisher is the project's name or the
account of its repository (an account that serves many projects does not count), or when the project's repository itself
holds that chart, as its own and not as a copy. Anything else is left out and listed for review. A step goes from the
newest patch of a minor line to the newest of the next, for the two newest such pairs, with the digests of the fetched
bytes, which must be the one the index lists, or the one of the registry's chart layer. Only https addresses of public
hosts are read."""
import argparse
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import socket
import sys
import tarfile
import time
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kind_found  # noqa: E402
import kind_queue as kq  # noqa: E402
import kind_requests  # noqa: E402
import kind_watch  # noqa: E402

REPOSITORY = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)")
NAME = re.compile(r"[a-z0-9][a-z0-9.-]*")
ADDRESS = r"https://[A-Za-z0-9./_-]+"
ADDED = re.compile(r"helm\s+repo\s+add\s+(?:--[\w-]+\s+)*([\w.-]+)\s+[\"']?(" + ADDRESS + ")")
FLAG = re.compile(r"--repo[ =][\"']?(" + ADDRESS + ")")
OCI = re.compile(r"oci://[a-z0-9.-]+(?::\d+)?/[A-Za-z0-9./_-]+")
INSTALL = re.compile(r"helm\s+(?:install|upgrade)\s+(?:--[\w-]+\s+)*([a-z0-9][a-z0-9-]*)\s+([\w.-]+)/([a-z0-9][a-z0-9.-]*)")
# repositories of the same account that hold a project's charts or its documentation
SIBLINGS = ("helm-charts", "charts", "{name}-helm-chart", "{name}-helm", "helm", "website", "docs")
RELEASE_HOSTS = ("github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
                 "pkg-containers.githubusercontent.com")
LINE = "1.34"


def names_of(project, name):
    return {project.lower(), name.lower(), project.lower() + "-chart"}


def scan(files):
    """What a repository's files say: (addresses named, {chart of an install command: (release, address)},
    {chart folder: path})."""
    addresses, installs, folders = [], [], {}
    aliases = {}
    for path, text in sorted(files.items()):
        if path.rsplit("/", 1)[-1] == "Chart.yaml":
            found = re.search(r"(?m)^name:\s*[\"']?([a-z0-9][a-z0-9.-]*)", text)
            if found:
                folders.setdefault(found[1], path)
            continue
        for alias, url in ADDED.findall(text):
            aliases.setdefault(alias, set()).add(url.rstrip("/."))
            addresses.append(url.rstrip("/."))
        addresses += [url.rstrip("/.") for url in FLAG.findall(text)]
        addresses += [url.rstrip("/.") for url in OCI.findall(text)]
        installs += INSTALL.findall(text)
    named = {}
    for release, alias, chart in installs:
        for url in aliases.get(alias, ()):
            named.setdefault(chart, set()).add((release, url))
    return list(dict.fromkeys(addresses)), named, folders


COPIES = {"vendor", "third_party", "third-party", "external", "test", "tests", "testdata", "example", "examples"}


def own_chart(files, repo, chart):
    """Whether the project's repository itself holds the project's chart of that name: a folder that is no copy (not
    vendored, not inside another chart, not for tests) and whose Chart.yaml names this very repository."""
    names = re.compile(r"github\.com/%s(?:\.git)?(?=$|[\s\"'/#?,\]}])" % re.escape(repo), re.IGNORECASE)
    for path, text in files.items():
        parts = path.split("/")
        if parts[-1] != "Chart.yaml" or COPIES & {p.lower() for p in parts[:-1]} \
                or any("/".join(parts[:n] + ["Chart.yaml"]) in files for n in range(len(parts) - 1)):
            continue
        found = re.search(r"(?m)^name:\s*[\"']?([a-z0-9][a-z0-9.-]*)", text)
        if found and found[1] == chart and names.search(text):
            return True
    return False


def versions_of(net, repository, chart):
    """{version: (digest or "", package address or "")} of the stable versions, or None."""
    try:
        if repository.startswith("oci://"):
            tags = net.tags(repository, chart)
            listed = {v: ("", "") for v in tags or ()}
        else:
            body = net.index(repository + "/index.yaml")
            listed = kind_watch.parse_index(body, chart) if body is not None else {}
    except kind_watch.Broken:
        return None
    return {v: ends for v, ends in listed.items() if kind_watch.release_key(v)} or None


def find(project, repo, net):
    """{"state": "runnable" | "not runnable" | "none" | "unreadable", "route", "repository", "chart", "why"}."""
    found = REPOSITORY.fullmatch(repo)
    own = net.tree(found[1] + "/" + found[2]) if found else None
    if own is None:
        return {"state": "unreadable", "why": "the repository cannot be read"}
    owner, name = found[1], found[2]
    wanted = names_of(project, name)
    mine = ({owner.lower()} - kind_found.SHARED_OWNERS) | {project.lower()}
    addresses, named, own_folders = scan(own)
    folders, refused, tried = dict(own_folders), [], set()

    def take():
        # charts the project's own install commands name, with the release or the chart being the project's name
        extra = {chart for chart, uses in named.items() if any(release == project for release, _ in uses)}
        # an https repository first: the lane compares its digests
        for url in sorted(addresses, key=lambda url: url.startswith("oci://")):
            if url in tried:
                continue
            tried.add(url)
            if url.startswith("oci://"):
                repository, _, last = url.rpartition("/")
                candidates = [(repository, last)] if last in wanted | set(own_folders) & extra else []
            else:
                candidates = [(url, chart) for chart in sorted(wanted | extra, key=lambda c: (c != project, c))]
            for repository, chart in candidates:
                if not NAME.fullmatch(chart):
                    continue
                if kind_found.organisation(repository) not in mine and not own_chart(own, owner + "/" + name, chart):
                    refused.append(repository)
                    continue
                if versions_of(net, repository, chart):
                    return {"state": "runnable", "route": "documented index", "repository": repository,
                            "chart": chart, "why": ""}
        return None

    def reviewed(got):
        # addresses of another publisher that nothing ties to the project: for a person to look at
        return dict(got, review=sorted(set(refused))) if refused else got

    got = take()
    if not got:
        for sibling in SIBLINGS:
            other = net.tree("%s/%s" % (owner, sibling.format(name=name)))
            if other is None:
                continue
            more, more_named, more_folders = scan(other)
            # a repository that serves many projects counts only for what carries this project's name
            addresses += more
            for chart, uses in more_named.items():
                named.setdefault(chart, set()).update(uses)
            for chart, path in more_folders.items():
                folders.setdefault(chart, "%s/%s: %s" % (owner, sibling.format(name=name), path))
            got = take()
            if got:
                break
    if got:
        return reviewed(got)
    for chart in sorted(wanted & set(folders)):
        return reviewed({"state": "not runnable", "route": "charts folder", "chart": chart,
                         "why": "a chart folder (%s) with no published repository named" % folders[chart]})
    for asset in net.release_assets(owner + "/" + name):
        for chart in sorted(wanted):
            if re.fullmatch(re.escape(chart) + r"-v?\d+\.\d+\.\d+[\w.+-]*\.tgz", asset):
                return reviewed({"state": "not runnable", "route": "release assets", "chart": chart,
                                 "why": "a chart package only as a release file (%s)" % asset})
    why = "no address of its own lists a chart of its name"
    if refused:
        why += "; named but of another publisher: %s" % " ".join(sorted(set(refused))[:2])
    return reviewed({"state": "none", "why": why})


def pairs(versions):
    """The two newest steps between the newest patches of consecutive minor lines, the newest first."""
    newest = {}
    for v in sorted(versions, key=kind_watch.release_key):
        newest[tuple(kind_watch.release_key(v))[:2]] = v
    lines = [newest[line] for line in sorted(newest, reverse=True)[:3]]
    return [(old, new) for new, old in zip(lines, lines[1:])]


def steps(project, repo, source, net):
    """The requested-steps members for a found source; a pair whose bytes are not what the index names gives none."""
    repository, chart = source["repository"], source["chart"]
    listed = versions_of(net, repository, chart)
    if not listed:
        return []
    made, got = [], {}
    for old, new in pairs(listed):
        try:
            for version in (old, new):
                if version not in got:
                    digest, url = listed[version]
                    if not repository.startswith("oci://"):
                        url = urllib.parse.urljoin(repository + "/", url)
                    data = net.package(repository, chart, version, url)
                    said = "sha256:" + hashlib.sha256(data).hexdigest()
                    # a registry's layer digest is compared where the package is fetched
                    if not repository.startswith("oci://") and digest != said:
                        raise kind_watch.Broken("the package of %s is not the one the index names by digest" % version)
                    kind_watch.unpacked(data)
                    got[version] = (data, said)
            one = {"chart": chart, "repository": repository, "from": old, "to": new, "project": project, "repo": repo,
                   "definitions": kind_requests.definitions(got[old][0], got[new][0]),
                   "fromSha256": got[old][1], "toSha256": got[new][1]}
        except (kind_watch.Broken, ValueError, KeyError, OSError, tarfile.TarError) as e:
            kq.say("# %s %s to %s: no step: %.160s" % (chart, old, new, e))
            continue
        if all(isinstance(one[k], str) and re.fullmatch(f, one[k]) for k, f in kind_requests.STEP.items()):
            made.append(one)
        else:
            kq.say("# %s %s to %s: no step: a member of unknown form" % (chart, old, new))
    return made


def reviewed_pairs(directory):
    """(the two package digests) of every chart step a hand-written file beside kind_requests.json has."""
    pairs = set()
    for name in ("kind_queue_inputs.json", "kind_step.json"):
        path = Path(directory) / name
        if path.exists():
            pairs |= {tuple(one.get(side, {}).get("chartSha256") for side in ("from", "to"))
                      for one in json.loads(path.read_text())["steps"]}
    return pairs


def insert(text, made, reviewed=frozenset()):
    """The text of kind_requests.json with the steps put behind the last requested one, before every other step. A pair
    or a step id that is there already, or in a hand-written entry (reviewed: its two digests), is not added."""
    doc = json.loads(text)
    have = {kind_requests.step_id(s) for s in doc["steps"]}
    new = []
    for one in made:
        if kind_requests.step_id(one) not in have and (one["fromSha256"], one["toSha256"]) not in reviewed:
            have.add(kind_requests.step_id(one))
            new.append(one)
    if not new:
        return text
    lines = text.split("\n")
    steps_at = [n for n, line in enumerate(lines) if line.lstrip().startswith('{"chart"')][:len(doc["steps"])]
    unasked = [n for n, s in enumerate(doc["steps"]) if "requests" not in s]
    if len(steps_at) != len(doc["steps"]) or not unasked:
        raise kq.Refused("the file does not have one step a line, or no step without requests")
    at = steps_at[unasked[0]]
    lines[at:at] = ["  %s," % json.dumps(one) for one in new]
    return "\n".join(lines)


class Redirects(urllib.request.HTTPRedirectHandler):
    """A redirect is followed only to an address that passes `check`."""

    def __init__(self, check):
        self.check = check

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.check(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Network:
    """The public files, one request after another. Nothing fetched is run or written to disk."""

    def __init__(self, resolve=socket.getaddrinfo):
        self.trees, self.resolve = {}, resolve

    def public(self, url):
        """Refuses anything but an https address whose host name has public addresses only."""
        name = kind_watch.checked(url).partition(":")[0]
        try:
            found = [ipaddress.ip_address(one[4][0]) for one in self.resolve(name, 443, type=socket.SOCK_STREAM)]
        except (OSError, ValueError):
            raise kind_watch.Broken("the host cannot be resolved: %.120s" % name)
        if not found or not all(address.is_global for address in found):
            raise kind_watch.Broken("not a public host: %.120s" % name)

    def open(self, url):
        time.sleep(0.2)
        self.public(url)
        request = urllib.request.Request(url, headers={"User-Agent": "kind-lane-source-finder"})
        return urllib.request.build_opener(Redirects(self.public)).open(request, timeout=90)

    def tree(self, repo):
        """{path: text} of the documentation and Chart.yaml files of the default branch, or None."""
        if repo in self.trees:
            return self.trees[repo]
        files, total = {}, 0
        try:
            with self.open("https://codeload.github.com/%s/tar.gz/HEAD" % repo) as response, \
                    tarfile.open(fileobj=response, mode="r|gz") as tar:
                for member in tar:
                    path = member.name.partition("/")[2]
                    low = path.lower()
                    if not member.isfile() or member.size > 300_000 or "vendor/" in low or "node_modules/" in low \
                            or not (low.endswith((".md", ".mdx", ".rst", ".adoc")) or low.endswith("chart.yaml")):
                        continue
                    total += member.size
                    if total > 200_000_000:
                        break
                    files[path] = tar.extractfile(member).read().decode(errors="replace")
        except (OSError, tarfile.TarError, ValueError, kind_watch.Broken):
            files = None
        self.trees[repo] = files
        return files

    def index(self, url):
        try:
            self.public(url)
            status, _, body = kind_watch.get(url, {}, kind_watch.INDEX_MAX, RELEASE_HOSTS)
        except kind_watch.Broken:
            return None
        return body if status == 200 else None

    def tags(self, repository, chart):
        try:
            self.public("https://" + repository[len("oci://"):])
            return kind_watch.Registry(repository, chart, kind_watch.get).versions()
        except kind_watch.Broken:
            return None

    def release_assets(self, repo):
        names = []
        try:
            with self.open("https://github.com/%s/releases.atom" % repo) as response:
                tags = re.findall(r"/releases/tag/([^\"<]+)", response.read(1 << 22).decode(errors="replace"))
            for tag in list(dict.fromkeys(tags))[:3]:
                with self.open("https://github.com/%s/releases/expanded_assets/%s" % (repo, tag)) as response:
                    names += re.findall(r"/releases/download/[^\"]*/([^\"/]+\.tgz)\"",
                                        response.read(1 << 22).decode(errors="replace"))
        except (OSError, ValueError, kind_watch.Broken):
            pass
        return names

    def package(self, repository, chart, version, url):
        if repository.startswith("oci://"):
            self.public("https://" + repository[len("oci://"):])
            registry = kind_watch.Registry(repository, chart, kind_watch.get)
            digest, url = registry.digest(version)
            data = registry.get(url, "application/octet-stream", kind_watch.PACKAGE_MAX, RELEASE_HOSTS)[1]
            if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
                raise kind_watch.Broken("the package of %s is not the layer its manifest names" % version)
            return data
        self.public(url)
        status, _, body = kind_watch.get(url, {}, kind_watch.PACKAGE_MAX, RELEASE_HOSTS)
        if status != 200:
            raise kind_watch.Broken("%s: status %s" % (url, status))
        return body


def main(argv):
    p = argparse.ArgumentParser(prog="kind_source.py")
    p.add_argument("--projects", required=True)
    p.add_argument("--out", help="the found sources and steps, as JSON")
    p.add_argument("--apply", help="a kind_requests.json to put the steps in")
    args = p.parse_args(argv)
    net, out, made = Network(), [], []
    path = Path(args.apply) if args.apply else None
    have = kind_requests.read(path)["steps"] if path else []
    for line in Path(args.projects).read_text().splitlines():
        project, _, repo = line.partition("\t")
        if not project:
            continue
        try:
            got = dict(find(project, repo, net), project=project, repo=repo)
            if got["state"] == "runnable":
                address = (got["repository"], got["chart"])
                if any((s["repository"].rstrip("/"), s["chart"]) == address for s in have):
                    got["covered"] = True
                else:
                    got["steps"] = steps(project, repo, got, net)
                    made += got["steps"]
        except Exception as e:  # one project that cannot be read gives nothing and stops no other
            got = {"state": "unreadable", "why": "%s: %.120s" % (type(e).__name__, e), "project": project, "repo": repo}
        out.append(got)
        kq.say("%s | %s | %s | %s %s | %s" % (project, got["state"], got.get("route", ""), got.get("repository", ""),
                                             got.get("chart", ""), "covered" if got.get("covered")
                                             else len(got["steps"]) if "steps" in got else got.get("why", "")))
        for address in got.get("review", ()):
            kq.say("%s | review | %s" % (project, address))
        sys.stdout.flush()
        net.trees.clear()
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=1))
    if path:
        path.write_text(insert(path.read_text(), made, reviewed_pairs(path.parent)))
        kind_requests.read(path)
    kq.say("%d projects, %d steps" % (len(out), len(made)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
