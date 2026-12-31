"""Static floor rows that are accepted only on runs of the built program. Python 3 stdlib only.

A source floor's static check reads the data files alone, so it cannot see a program that withholds the PASS of a rule
or line review. limit_guard_rows.json is the oracle's own record of the rows where it does, each with the version pairs
upstream does not allow. A static wrong PASS is cleared only when all of this holds, else it stays as it was:

  - the row is in the record (floor, file, and rule id or attested line);
  - the data still is what the record says: a rule that covers that one pair and no range or crossing, or a line review
    with exactly those releases, so that the recorded pairs are all the forbidden pairs it covers;
  - the built program ran for every forbidden pair on every route of the row and none of the answers said PASS:
      a rule row: `check batch` and `check project`, safe facts declared, every claim UNKNOWN because the transition is
      not reviewed, the row's own rule among them (a missing fact, stale or withdrawn evidence does not count);
      a line review row: `check batch`, `check project`, `scan` and `plan`; a claim `check` holds is UNKNOWN in the same
      way (it does not read line reviews, so it may hold none), and in `scan` the hop of the pair has no family result;
  - for a line review row, `scan` of an allowed pair of the same review, on the same input, does consult that review and
    decide the family PASS. Without it a scan that says nothing would prove nothing.

Nothing is read from the program's own list of limits. A run that is missing, fails or cannot be read clears nothing.

Run alone to see the rows of a built head: QA_BIN, QA_SRC, QA_NOW and QA_TMP set, `python3 limit_guard.py`.
"""
import json, os, subprocess, sys

import qalib
import source_floors as sf

ROWS = os.path.join(sf.HERE, "limit_guard_rows.json")
SCHEMA = "prufyx.io/qa-limit-guard-rows/v1"
RULE_KEYS = {"floor", "file", "rule", "from", "to"}
LINE_KEYS = {"floor", "file", "line", "from", "to", "forbidden", "control"}
FAMILY = "crd.custom_resource_versions"
NOT_REVIEWED = "RULE_TRANSITION_NOT_REVIEWED"
CHECK_PROJECT, BATCH, SCAN, PLAN = "check-project", "batch", "scan", "plan"
RULE_ROUTES = (BATCH, CHECK_PROJECT)
LINE_ROUTES = (BATCH, CHECK_PROJECT, SCAN, PLAN)
STATUS = "NOT_PASS_SHOWN_BY_RUNS"
TIMEOUT = 60
# Every pass word the program can put in an answer (cli/**): verdicts, statuses, jump status and reason codes.
PASS_WORDS = sf.PASS_VERDICTS | {"SCOPED_CLAIMS_PASS", "STEPWISE_PASS", "STRUCTURED_JSON_CORE_ENVELOPE_SUBSET_PASS"}

# The resource handed to scan and plan, per project; only projects with line review rows need one.
RESOURCES = {"mariadb-operator": "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata:\n  name: qa\n"
                                 "  namespace: default\n"}


def forbidden(floor, source, target):
    """Whether the oracle's own floor entry does not allow the exact pair."""
    s, t = sf.version(source), sf.version(target)
    if "kind" in floor:
        return sf.order_violation(floor, s, t) is not None
    return s < sf.version(floor["minimumSource"]) and sf.dotted(t[:2]) == floor["targetLine"]


def pairs_of(row):
    """The forbidden pairs a record row requires runs for."""
    if "rule" in row:
        return [(row["from"], row["to"])]
    return [tuple(p) for p in row["forbidden"]]


def row_id(row):
    return (row["floor"], row["file"], "rule", row["rule"]) if "rule" in row else (row["floor"], row["file"], "line",
                                                                                  row["line"])


def load(floors, path=ROWS):
    """{row id: row} of the validated record; any defect raises."""
    data = sf.read_json(path)
    sf.need(isinstance(data, dict) and set(data) == {"schema", "rows"} and data["schema"] == SCHEMA, "schema or keys")
    sf.need(isinstance(data["rows"], list) and data["rows"], "rows must be a non-empty list")
    by_id = {f["id"]: f for f in floors}
    out = {}
    for row in data["rows"]:
        sf.need(isinstance(row, dict) and set(row) in (RULE_KEYS, LINE_KEYS), "row keys")
        # A row of a floor that the list in use does not hold clears nothing.
        floor = by_id.get(row["floor"])
        if floor is None:
            continue
        if "rule" not in row:
            every = {(s, t) for s in row["from"] for t in row["to"]}
            sf.need(set(pairs_of(row)) == {p for p in every if forbidden(floor, *p)} and pairs_of(row),
                    "the forbidden pairs of line %s are not those the floor does not allow" % row["line"])
            control = tuple(row["control"])
            sf.need(control in every and not forbidden(floor, *control), "the control pair must be an allowed one")
        else:
            sf.need(forbidden(floor, row["from"], row["to"]), "rule row %s breaks no limit" % row["rule"])
        sf.need(row_id(row) not in out, "duplicate row")
        out[row_id(row)] = row
    return out


def same_versions(releases, versions):
    return sorted(r["version"] for r in releases) == sorted(versions)


def bound(row, floor, entries, attested):
    """None when the data still is what the record row says, else why not."""
    if "rule" in row:
        found = [e for e in entries if e.get("rule", {}).get("id") == row["rule"]]
        if len(found) != 1 or found[0]["project"] != floor["project"]:
            return "the file does not hold this rule exactly once for this project"
        rule = found[0]["rule"]
        if rule["subject"]["component"] != floor["component"]:
            return "the rule names another component"
        regions = [(kind, source, target) for kind, source, target, _ in sf.coverage(rule)]
        if regions != [("anchor", sf.version(row["from"]), sf.version(row["to"]))]:
            return "the rule does not cover exactly the recorded pair"
        return None
    found = [a for a in attested if a.get("component") == floor["component"] and a.get("line") == row["line"]]
    if len(found) != 1:
        return "the file does not hold this line review exactly once"
    review = found[0]
    # With listed rules or install profiles the control pair would not speak for the forbidden pairs.
    if review["factFamily"] != FAMILY or review["ruleIds"] != [] or "installProfiles" in review:
        return "the line review has another family, lists rules or has install profiles"
    if not (same_versions(review["releases"]["from"], row["from"])
            and same_versions(review["releases"]["to"], row["to"])):
        return "the line review reads other releases than recorded"
    return None


def run(route, project, source, target, facts, component, name):
    """One run of the built program: (exit, stdout, argv)."""
    if route == BATCH:
        doc = sf.document({"component": component, "safeFacts": facts}, source, target)
        return sf.run_probe(sf.COMMUNITY, project, doc, "guard-" + name)
    root = os.path.realpath(os.path.join(qalib.TMP, "floors", "guard-" + name))

    def put(file, text):
        path = os.path.join(root, file)
        qalib.write_private(path, text)
        return path

    if route == CHECK_PROJECT:
        cmd = [qalib.BIN, "check", "project", "--project", project, "--from", source, "--to", target]
        if project == "ceph":
            cmd += ["--selected-osd-metadata", put("osd.json", '{"id":7,"osd_objectstore":"bluestore"}'),
                    "--selected-osd-id", "7", "--selected-osd-metadata-complete"]
        elif project == "mariadb-operator":
            cmd += ["--mariadb-resource", put("mariadb.json", '{"apiVersion":"k8s.mariadb.com/v1alpha1",'
                                              '"kind":"MariaDB","metadata":{"name":"qa"},"spec":{}}'),
                    "--resource-complete"]
        else:
            raise ValueError("no check project input for %s" % project)
    else:
        cmd = [qalib.BIN, route, put("resource.yaml", RESOURCES[project]), "--resource-scope-complete",
               "--from", "%s=%s" % (project, source), "--to", "%s=%s" % (project, target)]
    cmd += ["--now", qalib.NOW, "--format", "json"]
    try:
        r = subprocess.run(qalib.boxed(cmd), capture_output=True, text=True, timeout=TIMEOUT, errors="replace",
                           cwd=root)
    except subprocess.TimeoutExpired:
        return -9, "", cmd
    return r.returncode, r.stdout, cmd


def answer(code, stdout):
    """The report of an UNKNOWN answer that says PASS nowhere."""
    sf.need(code == sf.UNKNOWN_EXIT, "exit %s, not %d" % (code, sf.UNKNOWN_EXIT))
    report = json.loads(stdout, object_pairs_hook=sf.unique)
    sf.need(isinstance(report, dict), "the report is not an object")
    sf.need(not any(isinstance(v, str) and v in PASS_WORDS for v in sf.walk_json(report)), "the answer says PASS")
    return report


def check_shown(route, code, stdout, project, rule):
    """A `check batch` or `check project` answer: every claim is UNKNOWN for a transition that is not reviewed."""
    report = answer(code, stdout)
    if route == BATCH:
        sf.need(sf.judge_batch(code, stdout, project) == (False, None), "the batch answer is not conclusive")
        report = report["items"][0]["report"]
    sf.need(report["project"] == project, "the report is for another project")
    claims = report["check"]["claims"]
    # `check` does not read line reviews, so for a line review row it may hold no claim at all.
    sf.need(isinstance(claims, list) and (claims or rule is None), "no claims")
    for c in claims:
        sf.need(c["status"] == "UNKNOWN" and c["reasonCode"] == NOT_REVIEWED,
                "rule %s is %s (%s)" % (c["ruleId"], c["status"], c["reasonCode"]))
    sf.need(rule is None or sum(c["ruleId"] == rule for c in claims) == 1, "no claim of the row's own rule")


def scan_hop(report, project, source, target):
    """The one hop of a scan answer for the pair."""
    paths = [p for p in report["paths"] if p["component"] == project]
    sf.need(len(paths) == 1 and len(report["paths"]) == 1, "not one path of the component")
    hops = paths[0]["hops"]
    sf.need(len(hops) == 1, "not one hop")
    hop = hops[0]
    sf.need((hop["from"]["version"], hop["to"]["version"]) == (source, target), "the hop is for another pair")
    return hop


def scan_shown(code, stdout, project, source, target, line):
    report = answer(code, stdout)
    sf.need(not report.get("passes"), "the scan lists passes")
    hop = scan_hop(report, project, source, target)
    sf.need(not hop.get("families"), "the hop has a family result")
    # The program does not consult a review for a step it refuses; one it names must be of this line.
    sf.need("attestation" not in hop or hop["attestation"]["line"] == line, "the hop names another review")


def plan_shown(code, stdout, project, source, target):
    stages = answer(code, stdout)["stages"]
    sf.need(any(s["component"] == project and s["from"] == source and s["to"] == target for s in stages),
            "no stage for the pair")


def control_shown(code, stdout, project, source, target, line):
    """The allowed pair: the same input does make scan consult the review of the line and decide the family."""
    sf.need(code == sf.UNKNOWN_EXIT, "exit %s, not %d" % (code, sf.UNKNOWN_EXIT))
    report = json.loads(stdout, object_pairs_hook=sf.unique)
    hop = scan_hop(report, project, source, target)
    sf.need(hop["attestation"]["line"] == line, "the hop does not name the review of line %s" % line)
    families = hop["families"]
    sf.need([(f["family"], f["line"], f["status"]) for f in families] == [(FAMILY, line, "PASS")],
            "the control pair does not get a family PASS")


class Runs:
    """Runs of the built program, each made once."""

    def __init__(self, runner):
        self.runner, self.done, self.number = runner, {}, 0

    def get(self, route, floor, pair):
        facts = sf.pinned_pairs(floor).get(pair, [])
        key = (route, floor["project"], pair, json.dumps(facts, sort_keys=True))
        if key not in self.done:
            self.number += 1
            self.done[key] = self.runner(route, floor["project"], pair[0], pair[1], facts, floor["component"],
                                         str(self.number))
        return self.done[key]


def prove(row, floor, runs):
    """The record of the runs that clear the row; raises with the first thing that does not hold."""
    project, shown = floor["project"], []
    for source, target in pairs_of(row):
        for route in RULE_ROUTES if "rule" in row else LINE_ROUTES:
            where = "%s %s->%s" % (route, source, target)
            try:
                code, stdout, _ = runs.get(route, floor, (source, target))
                if route == SCAN:
                    scan_shown(code, stdout, project, source, target, row["line"])
                elif route == PLAN:
                    plan_shown(code, stdout, project, source, target)
                else:
                    check_shown(route, code, stdout, project, row.get("rule"))
            except Exception as e:  # whatever goes wrong, the row is not cleared
                raise ValueError("%s: %r" % (where, e)) from e
            shown.append(where)
    if "rule" not in row:
        source, target = row["control"]
        try:
            code, stdout, _ = runs.get(SCAN, floor, (source, target))
            control_shown(code, stdout, project, source, target, row["line"])
        except Exception as e:
            raise ValueError("control %s->%s: %r" % (source, target, e)) from e
        shown.append("control scan %s->%s" % (source, target))
    return shown


def apply(cases, floors, knowledge, rows_path=ROWS, runner=run):
    """The static cases with the recorded rows cleared where the runs show it; every other case unchanged."""
    try:
        rows = load(floors, rows_path)
    except Exception as e:
        return cases + [qalib.case("rules", "floor|limit-guard-record", error=True, why=repr(e)[:300])]
    by_id = {f["id"]: f for f in floors}
    packs = {rel: (entries, attested) for rel, entries, attested in knowledge}
    runs = Runs(runner)
    out = []
    for c in cases:
        parts = c["key"].split("|")
        if not (c["wrongpass"] and not c["error"] and len(parts) == 5 and parts[:2] == ["floor", "static"]):
            out.append(c)
            continue
        floor_id, rel, name = parts[2:]
        try:
            entries, attested = packs[rel]
            if name.startswith("attestation-"):
                review = attested[int(name[len("attestation-"):])]
                row = rows.get((floor_id, rel, "line", review.get("line")))
                if row and review.get("component") != by_id[floor_id]["component"]:
                    row = None
            else:
                row = rows.get((floor_id, rel, "rule", name))
            if row is None:
                out.append(c)
                continue
            why = bound(row, by_id[floor_id], entries, attested)
            sf.need(why is None, why)
            shown = prove(row, by_id[floor_id], runs)
        except Exception as e:
            out.append(dict(c, detail=dict(c["detail"], notCleared=str(e)[:400])))
            continue
        out.append(dict(c, wrongpass=False, mismatch=False, detail=dict(c["detail"], status=STATUS, runs=shown)))
    return out


def main():
    found = [c for c in sf.cases(qalib.SRC) if c["key"].startswith("floor|")]
    for c in found:
        cleared = c["detail"].get("status") == STATUS
        if cleared or c["wrongpass"] or c["error"]:
            state = "CLEARED" if cleared else "WRONG_PASS" if c["wrongpass"] else "ERROR"
            print(state, c["key"], "" if cleared else c["detail"].get("notCleared") or c["detail"].get("why", ""))
    print("cases=%d cleared=%d wrongpass=%d error=%d" % (
        len(found), sum(c["detail"].get("status") == STATUS for c in found),
        sum(c["wrongpass"] for c in found), sum(c["error"] for c in found)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
