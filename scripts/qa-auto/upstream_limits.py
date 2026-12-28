"""The oracle's own upgrade order limits, read from upstream texts. Python 3 stdlib only.

upstream_limits.json sits next to this file and is read from there only, never from the checkout under test. It was
derived from the upstream statements it cites (file at a pinned commit, sha256 of the text, quoted sentence, date) and is
not a copy of any list the program reads. source_floors.py keeps checking its own list; this module adds to it and
replaces nothing.

Limit kinds (a pair goes from source S to target T, both X.Y.Z):
  min-source    T at or above "target" needs S at or above "minimum"
  line-step     one release line at a time, over the ordered "lines"; a line that is not listed is not allowed
  release-step  no listed release is skipped; from "directWithinLineFrom" on, releases of T's own line may be skipped
  release-date  S must not be released after T
An end that is not listed by a release-step or release-date limit is not allowed.

Cases of suite "rules", keys "limit|...":
  probes  every exact pair, range corner and line attestation of a PASS-capable rule that breaks a limit is run through
          the binary with all conditions of the covering rules declared safe. Exit 0 is a wrong PASS. An inconclusive
          result is an error. The verdict is the binary's: no list of the program is consulted.
  list    the program's own limit list lets through a pair this file does not allow, a release this file does not list
          included (mismatch). The program's list is the copy in cli/internal/constraintengine/order_limits_data.go; a
          missing copy or an unknown kind in it is an error. A stricter program list is reported by differences() and is
          not a failure. The case carries the sha256 of its pairs: summarize.py accepts it only through a
          known-gaps.json entry with the sig of those pairs, never through known-mismatch.json.
No probe result can be allow-listed. Not checked: a range rule between its lowest and highest corner pairs, chart version hops.
"""
import functools, hashlib, json, os, re, sys

import qalib
import source_floors as sf

HERE = os.path.dirname(os.path.abspath(__file__))
LIMITS = os.path.join(HERE, "upstream_limits.json")
PROGRAM_GO = "cli/internal/constraintengine/order_limits_data.go"
ROUTES = {sf.RULES: sf.CNCF, sf.PROJECT_RULES: sf.COMMUNITY}
SCHEMA = "prufyx.io/qa-upstream-limits/v1"
MIN_SOURCE, LINE_STEP, RELEASE_STEP, RELEASE_DATE = "min-source", "line-step", "release-step", "release-date"
COMMON = {"id", "kind", "source", "quote"}
KINDS = {MIN_SOURCE: {"target", "minimum"}, LINE_STEP: {"lines"},
         RELEASE_STEP: {"releases", "directWithinLineFrom"}, RELEASE_DATE: {"releases"}}
UNLISTED = "unlisted"
PROGRAM_KINDS = (None, sf.NO_SKIP, sf.RELEASE_ORDER)
need, dotted = sf.need, sf.dotted
# The list comparison reads the same few strings millions of times.
version = functools.lru_cache(maxsize=None)(sf.version)


@functools.lru_cache(maxsize=None)
def versions_of(texts):
    return tuple(version(v) for v in texts)


@functools.lru_cache(maxsize=None)
def days_of(items):
    return {version(v): day for v, day in items}


@functools.lru_cache(maxsize=None)
def line_of(text):
    need(isinstance(text, str) and sf.LINE.fullmatch(text), "not a line: %r" % (text,))
    return tuple(int(x) for x in text.split("."))


def load(path=LIMITS):
    """The validated file; any defect raises."""
    data = sf.read_json(path)
    need(isinstance(data, dict) and data.get("schema") == SCHEMA, "schema")
    need(set(data) == {"schema", "derivation", "sources", "safeEnums", "projects", "notEnforced", "proposed"},
         "top-level keys")
    sources = data["sources"]
    need(isinstance(sources, dict) and sources, "sources")
    for s in sources.values():
        need(set(s) == {"url", "sha256", "retrieved"} and sf.CITATION.fullmatch(s["url"])
             and re.fullmatch(r"[0-9a-f]{64}", s["sha256"]) and sf.DATE.fullmatch(s["retrieved"]), "bad source")
    need(isinstance(data["safeEnums"], dict), "safeEnums")
    for x in data["notEnforced"] + data["proposed"]:
        need(x["source"] in sources and x["quote"].strip() and x["why"].strip() and x["project"], "bad note")
    need(isinstance(data["projects"], list) and data["projects"], "projects")
    ids, components = set(), set()
    for p in data["projects"]:
        need(set(p) == {"project", "component", "limits"} and p["component"].startswith("pkg:")
             and p["component"] not in components and isinstance(p["limits"], list) and p["limits"], "bad project")
        components.add(p["component"])
        for x in p["limits"]:
            kind = x.get("kind")
            need(kind in KINDS and set(x) == COMMON | KINDS[kind], "bad limit: %s" % x.get("id"))
            need(x["id"] not in ids and x["source"] in sources and x["quote"].strip(), "bad limit: %s" % x["id"])
            ids.add(x["id"])
            if kind == MIN_SOURCE:
                need(version(x["minimum"]) < version(x["target"]), "minimum is not below the target: %s" % x["id"])
            elif kind == LINE_STEP:
                lines = [line_of(v) for v in x["lines"]]
                need(len(lines) > 1 and lines == sorted(set(lines)), "lines must ascend: %s" % x["id"])
            elif kind == RELEASE_STEP:
                releases = [version(v) for v in x["releases"]]
                need(len(releases) > 1 and releases == sorted(set(releases)), "releases must ascend: %s" % x["id"])
                version(x["directWithinLineFrom"])
            else:
                need(len(x["releases"]) > 1, "releases: %s" % x["id"])
                for v, day in x["releases"].items():
                    version(v)
                    need(isinstance(day, str) and sf.DATE.fullmatch(day), "bad date: %r" % (day,))
    return data


def violation(limit, source, target):
    """Why the forward pair (version tuples) breaks one limit: a sentence, UNLISTED, or None."""
    kind = limit["kind"]
    if kind == MIN_SOURCE:
        low = version(limit["minimum"])
        return "needs %s or later" % limit["minimum"] if target >= version(limit["target"]) and source < low else None
    if kind == LINE_STEP:
        if source[:2] == target[:2]:
            return None
        lines = [line_of(v) for v in limit["lines"]]
        if source[:2] not in lines or target[:2] not in lines:
            return "a release line that is not listed"
        return "skips a release line" if lines.index(target[:2]) - lines.index(source[:2]) > 1 else None
    if kind == RELEASE_STEP:
        listed = versions_of(tuple(limit["releases"]))
        if source not in listed or target not in listed:
            return UNLISTED
        between = [r for r in listed if source < r < target]
        if target >= version(limit["directWithinLineFrom"]):
            between = [r for r in between if r[:2] != target[:2]]
        return "skips %s" % ", ".join(map(dotted, between)) if between else None
    days = days_of(tuple(limit["releases"].items()))
    if source not in days or target not in days:
        return UNLISTED
    return "the source was released after the target" if days[source] > days[target] else None


def forbidding(project, source, target):
    """[(limit id, why)] of the project's limits the forward pair breaks."""
    found = ((x["id"], violation(x, source, target)) for x in project["limits"])
    return [(i, why) for i, why in found if why]


def program_floors(src):
    """The floors the program under test reads; an unreadable list raises."""
    with open(os.path.join(src, PROGRAM_GO), encoding="utf-8") as fh:
        found = re.findall(r"^var orderLimitData = \[\]byte\(`([^`]*)`\)$", fh.read(), re.M)
    need(len(found) == 1, "cannot find the program's list in %s" % PROGRAM_GO)
    floors = json.loads(found[0], object_pairs_hook=sf.unique)["floors"]
    need(isinstance(floors, list) and floors, "the program's list is empty")
    for f in floors:
        need(f.get("kind") in PROGRAM_KINDS, "the program's list has a kind this file does not read: %r" % f.get("kind"))
    return floors


def program_withholds(floors, component, source, target):
    """How the program reads its list, for a forward pair of plain versions."""
    for f in floors:
        if f["component"] != component:
            continue
        kind = f.get("kind")
        if kind is None:
            if target[:2] >= line_of(f["targetLine"]) and source < version(f["minimumSource"]):
                return True
        elif kind == sf.NO_SKIP:
            below = version(f["blockedBelow"])
            listed = versions_of(tuple(f["releases"]))
            if source < below and (any(v < below and v not in listed for v in (source, target))
                                   or any(source < r < target for r in listed)):
                return True
        elif kind == sf.RELEASE_ORDER:
            days = days_of(tuple(f["releases"].items()))
            if source not in days or target not in days or days[source] > days[target]:
                return True
        else:
            raise ValueError("unknown kind in the program's list: %r" % (kind,))
    return False


def universe(project, floors):
    """The versions two lists are compared over: every listed release, else each limit's edges and their neighbours."""
    mine = [f for f in floors if f["component"] == project["component"]]
    listed = {version(v) for x in project["limits"] + mine for v in x.get("releases", [])}
    if any(x["kind"] in (RELEASE_STEP, RELEASE_DATE) for x in project["limits"]):
        return sorted(listed)
    edges, lines = set(listed), set()
    for x in project["limits"]:
        edges.update(version(x[k]) for k in ("minimum", "target") if k in x)
        lines.update(line_of(v) for v in x.get("lines", []))
    for f in mine:
        if "minimumSource" in f:
            edges.update((version(f["minimumSource"]), line_of(f["targetLine"]) + (0,)))
    for x, y, z in list(edges):
        lines.add((x, y))
        if y:
            lines.add((x, y - 1))
        edges.add((x, y, z + 1))
        if z:
            edges.add((x, y, z - 1))
    edges.update(line + (z,) for line in lines for z in (0, 99))
    return sorted(edges)


def differences(data, floors):
    """(looser, stricter): {(project, limit id or ""): [pairs]} between this file and the program's list."""
    looser, stricter = {}, {}
    for p in data["projects"]:
        versions = universe(p, floors)
        for i, source in enumerate(versions):
            for target in versions[i + 1:]:
                broken = [n for n, _ in forbidding(p, source, target)]
                withheld = program_withholds(floors, p["component"], source, target)
                pair = "%s->%s" % (dotted(source), dotted(target))
                if broken and not withheld:
                    for n in broken:
                        looser.setdefault((p["project"], n), []).append(pair)
                elif withheld and not forbidding(p, source, target):
                    stricter.setdefault((p["project"], ""), []).append(pair)
    return looser, stricter


def safe_input(component, rules, enums, source, target):
    """The input that declares every condition of these rules safe, so only the version pair can stop a PASS."""
    sides = {"current": {component: {}}, "proposed": {component: {}}}
    versions = {}

    def declare(cond, value, override):
        facts = sides[cond["side"]].setdefault(cond["component"], {})
        fact = dict({"id": cond["factId"], "state": "declared"}, **value)
        if override:
            facts[cond["factId"]] = fact
        else:
            facts.setdefault(cond["factId"], fact)

    for rule in rules:
        operator = rule["operator"]
        if operator == "forbid_predicate_value":
            c = rule["condition"]
            if "boolValue" in c:
                need(type(c["boolValue"]) is bool, "bad boolValue")
                declare(c, {"boolValue": not c["boolValue"]}, True)
            else:
                safe = enums[c["factId"]]
                need(safe != c["enumValue"], "the safe value of %s is the forbidden one" % c["factId"])
                declare(c, {"enumValue": safe}, True)
        elif operator == "forbid_set_member":
            declare(rule["setCondition"], {"setValue": {"members": [], "complete": True}}, True)
        elif operator == "require_component_version":
            dep = rule["dependency"]
            need(dep["comparison"] == "gte" and dep["component"] != component, "dependency shape")
            sides[dep["side"]].setdefault(dep["component"], {})
            versions[(dep["side"], dep["component"])] = dep["version"]
        else:
            raise ValueError("no safe input for operator %r" % (operator,))
        for c in rule.get("appliesWhen") or []:
            declare(c, {k: v for k, v in c.items() if k not in ("component", "factId", "side")}, False)
    doc = {"schema": sf.INPUT_SCHEMA, "authority": sf.AUTHORITY}
    for side, ver in (("current", source), ("proposed", target)):
        doc[side] = {"components": [{"component": c, "version": versions.get((side, c), ver),
                                     "facts": [facts[k] for k in sorted(facts)]}
                                    for c, facts in sorted(sides[side].items())]}
    return doc


def can_pass(rule):
    evidence = rule.get("evidence")
    if isinstance(evidence, dict) and evidence.get("state") == "withdrawn":
        return False
    return not (isinstance(rule.get("operator"), str) and rule["operator"] in sf.NEVER_PASS)


def corners(rule):
    """The exact pair of a rule and the corners of its range."""
    sources = {version(rule["subject"]["from"])}
    targets = {version(rule["subject"]["to"])}
    if "range" in rule:
        sources.add(version(rule["range"]["from"]["gte"]))
        targets.add(version(rule["range"]["to"]["gte"]))
    return {(s, t) for s in sources for t in targets}


def covers(rule, source, target):
    for kind, low, first, end in sf.coverage(rule):
        if kind == "anchor" and (low, first) == (source, target):
            return True
        if kind == "range" and low <= source < version(rule["range"]["from"]["lt"]) and first <= target < end:
            return True
    return False


def error(key, exc):
    return qalib.case("rules", "limit|" + key, error=True, why=repr(exc)[:300])


def attestations(project, knowledge):
    """(pairs, error cases): every release a line attestation of any pack lists, to the first release of its line."""
    pairs, out = set(), []
    for rel, _, attested in knowledge:
        for i, att in enumerate(attested):
            try:
                if att["component"] != project["component"]:
                    continue
                target = line_of(att["line"]) + (0,)
                for release in att["releases"]["from"]:
                    pairs.add((version(release["version"]), target))
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                out.append(error("%s|unreadable|%s|attestation-%d" % (project["project"], rel, i), e))
    return pairs, out


def named(project, entries):
    """Whether a pack holds any rule of the component: only such a pack's check route knows the project."""
    return any(isinstance(e, dict) and isinstance(e.get("rule"), dict) and isinstance(e["rule"].get("subject"), dict)
               and e["rule"]["subject"].get("component") == project["component"] for e in entries)


def probes(data, project, rel, entries, attested_pairs, runner):
    component, route = project["component"], ROUTES[rel]
    out, rules, pairs = [], {}, {}
    if named(project, entries):
        for pair in attested_pairs:
            pairs.setdefault(pair, set()).add(project["project"])
    for i, entry in enumerate(entries):
        try:
            rule = entry["rule"]
            if rule["subject"]["component"] != component or not can_pass(rule):
                continue
            sf.coverage(rule)  # an unknown key or a chart subject cannot be probed
            slug = entry["project"]  # it becomes part of a probe's file path
            need(isinstance(slug, str) and sf.SLUG.fullmatch(slug), "bad project name: %r" % (slug,))
            rules.setdefault(slug, []).append(rule)
            for pair in corners(rule):
                pairs.setdefault(pair, set()).add(slug)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            out.append(error("%s|unreadable|%s|entry-%d" % (project["project"], rel, i), e))
    for (source, target), slugs in sorted(pairs.items()):
        if source >= target:
            continue
        broken = forbidding(project, source, target)
        if not broken:
            continue
        for slug in sorted(slugs):
            ends = (dotted(source), dotted(target))
            key = "%s|%s->%s|%s" % ((project["project"],) + ends + (route,))
            if slug != project["project"]:
                key += "|" + slug
            try:
                covering = [r for r in rules.get(slug, []) if covers(r, source, target)]
                doc = safe_input(component, covering, data["safeEnums"], *ends)
                code, stdout, cmd = runner(route, slug, doc, "limit-%s-%s-%s-%s" % ((slug,) + ends + (route,)))
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
                out.append(error(key, e))
                continue
            wrong, why = (sf.judge if route == sf.CNCF else sf.judge_batch)(code, stdout, slug)
            detail = {"project": slug, "route": route, "exit": code, "limits": [n for n, _ in broken]}
            if wrong or why:
                detail.update(why=why or "an upgrade upstream does not allow passes: " + broken[0][1],
                              citations=[data["sources"][x["source"]]["url"] for x in project["limits"]
                                         if x["id"] == broken[0][0]],
                              input=json.dumps(doc), command="prufyx " + " ".join(cmd[1:]))
            out.append(qalib.case("rules", "limit|" + key, wrongpass=wrong, mismatch=wrong, error=bool(why), **detail))
    return out


def list_cases(data, floors):
    looser, _ = differences(data, floors)
    out = []
    for p in data["projects"]:
        for x in p["limits"]:
            pairs = looser.get((p["project"], x["id"]), [])
            detail = {"project": p["project"]}
            if pairs:
                digest = hashlib.sha256(json.dumps(sorted(pairs)).encode()).hexdigest()
                detail.update(why="the program's list lets through pairs upstream does not allow", pairs=len(pairs),
                              missing=["pairs-sha256:" + digest],
                              examples=pairs[:5], quote=x["quote"], citations=[data["sources"][x["source"]]["url"]])
            out.append(qalib.case("rules", "limit|list|" + x["id"], mismatch=bool(pairs), **detail))
    return out


def cases(src, path=LIMITS, runner=sf.run_probe):
    """Never empty: a defect is an error case."""
    try:
        data = load(path)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
        return [error("file-unreadable", e)]
    try:
        out = list_cases(data, program_floors(src))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
        out = [error("program-list-unreadable", e)]
    try:
        knowledge = sf.read_knowledge(src, {"rules": ROUTES})
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as e:
        return out + [error("rules-unreadable", e)]
    if not qalib.NOW:
        return out + [error("no-clock", ValueError("QA_NOW is not set"))]
    for project in data["projects"]:
        pairs, unreadable = attestations(project, knowledge)
        out += unreadable
        if pairs and not any(named(project, entries) for _, entries, _ in knowledge):
            out.append(error(project["project"] + "|attested-without-rules", ValueError("no pack can probe it")))
        for rel, entries, _ in knowledge:
            out += probes(data, project, rel, entries, pairs, runner)
    return out


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(HERE))
    looser, stricter = differences(load(), program_floors(src))
    for title, found in (("looser", looser), ("stricter", stricter)):
        for (project, limit), pairs in sorted(found.items()):
            print(title, project, limit or "-", len(pairs), " ".join(pairs[:4]))
    return 1 if looser else 0


if __name__ == "__main__":
    raise SystemExit(main())
