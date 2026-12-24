#!/usr/bin/env python3
"""Text summary of a results.json written by k8s_flag_start.py."""
SHORT = {"kube-apiserver": "apiserver", "kube-controller-manager": "kcm", "kube-scheduler": "scheduler",
         "kubelet": "kubelet", "kube-proxy": "proxy"}

HEADER = [
    "# Removed component flags and feature gates: start test", "",
    "A measurement, not proof. Made with `scripts/qa-auto/k8s_flag_start.py`.", "",
    "Each component was started alone: no network, read-only root, all capabilities dropped, "
    "no-new-privileges, user 65534, memory and pid limits, no mounts, time limit. Only the flag parser "
    "is judged. accepted = no refusal and the start reached a later step that fails without a cluster "
    "(apiserver: no network address; kcm, scheduler: no kubeconfig; proxy: no in-cluster config; kubelet: "
    "/var/lib/kubelet read-only, at 1.26 no runtime endpoint). Every component and version also had to "
    "refuse an invented flag and an invented gate and to pass parsing without them.", "",
    "The apiserver binary carries a file capability, so it cannot execute with all capabilities dropped; "
    "it ran from a byte copy in an empty image. Registry images: old = last patch of the previous minor, "
    "new = 1.N.0. kubelet: kindest/node, one patch per minor.", "",
]


class Forms:
    """Numbers the distinct messages, with the tested name replaced by NAME."""

    def __init__(self, letter):
        self.letter, self.seen = letter, {}

    def add(self, item, message):
        text = message.replace(item["name"], "NAME")
        return self.seen.setdefault(text, "%s%d" % (self.letter, len(self.seen) + 1))

    def lines(self):
        return ["%s: `%s`" % (ident, text) for text, ident in self.seen.items()]


def final_gates(results):
    """The measurement furthest back for each (component, gate)."""
    final = {}
    for item in results:
        if item["kind"] == "gate":
            key = (item["component"], item["name"])
            if key not in final or item["minor"] < final[key]["minor"]:
                final[key] = item
    return final


def count(items):
    total = {}
    for item in items:
        total[item["outcome"]] = total.get(item["outcome"], 0) + 1
    return ", ".join("%s %d" % pair for pair in sorted(total.items()))


def minor_of(version):
    return tuple(int(part) for part in version.split("."))


def render(report):
    flags = [item for item in report["results"] if item["kind"] == "flag"]
    gates = final_gates(report["results"])
    seen = [item for item in gates.values() if item["outcome"] == "seen removed"]
    earlier = sorted({i["name"] for i in seen if i["minor"] < i.get("table_minor", i["minor"])})
    lines = HEADER + ["## Counts", "",
             "- flag (component, name) pairs: %d; %s" % (len(flags), count(flags)),
             "- gate (component, name) pairs: %d; %s" % (len(gates), count(gates.values())),
             "- gate names: %d; gone at least one minor before the table says: %d" % (
                 len({name for _, name in gates}), len(earlier)),
             "- starts with failed controls: %d; Docker Hub pulls: %d; proxy flag names gone at 1.34: %s" % (
                 sum(not item["ok"] for item in report["controls"]), report["hub_pulls"],
                 report["proxy_flags_gone_1_34"] or "none"),
             "", "## Flags", ""]
    forms = Forms("F")
    body = []
    for item in flags:
        old = "%s %s" % (item.get("old_version", "-"), item.get("old", "-"))
        new = "%s %s" % (item.get("new_version", "-"), item.get("new", "-"))
        message = forms.add(item, item.get("new_message", "-")) if item.get("new") == "refused" else "-"
        line = "%s | --%s=%s | %s | %s | %s" % (
            SHORT[item["component"]], item["name"], item["value"], old, new, message)
        if item["outcome"] != "seen removed":
            line += " | **%s**" % item["outcome"]
        body.append(line)
    lines += ["Refusal messages word for word (NAME = the flag without dashes):", ""] + forms.lines()
    lines += ["", "component | flag=value | old version result | new version result | message", "```"] + body + ["```"]

    lines += ["", "## Feature gates", "",
              "Seen removed = old version accepted, new version refused. `(=false)` = tested with false.", ""]
    forms = Forms("G")
    groups, used, versions, other = {}, {}, {}, {}
    for (component, name), item in sorted(gates.items(), key=lambda pair: pair[0][1]):
        table = item.get("table_minor", item["minor"])
        if item["outcome"] == "seen removed":
            ident = forms.add(item, item["new_message"])
            used.setdefault((ident, SHORT[component]), set()).add(item["minor"])
            kind = "kubelet" if component == "kubelet" else "others"
            versions.setdefault(item["minor"], {})[kind] = "%s->%s" % (item["old_version"], item["new_version"])
            key = (item["minor"], table, name + ("(=false)" if item["value"] == "false" else ""))
            groups.setdefault(key, []).append(SHORT[component])
        else:
            why = "%s [1.%d, table 1.%d: old %s, new %s]" % (
                item["outcome"], item["minor"], table, item.get("old", "-"), item.get("new", "-"))
            other.setdefault((why, item.get("new_message", "-").replace(name, "NAME")), []).append(
                "%s:%s" % (SHORT[component], name))
    lines += ["Refusal messages word for word (NAME = the gate), and who prints which at which removal minor:", ""]
    for text, ident in forms.seen.items():
        where = ["%s 1.%s" % (short, ",".join(map(str, sorted(minors))))
                 for (form, short), minors in sorted(used.items()) if form == ident]
        lines.append("%s: `%s` -- %s" % (ident, text, "; ".join(where)))
    lines += ["", "Versions started (removal minor: apiserver/kcm/scheduler/proxy; kubelet):", ""]
    for minor, pair in sorted(versions.items()):
        lines.append("- 1.%d: %s; %s" % (minor, pair.get("others", "-"), pair.get("kubelet", "-")))
    lines += ["", "Gates seen removed, by the minor measured (table minor in brackets where it differs):", ""]
    rows = {}
    for (minor, table, name), who in groups.items():
        who = "all five" if len(who) == 5 else "+".join(sorted(who))
        label = "1.%d%s %s" % (minor, "" if minor == table else " (table 1.%d)" % table, who)
        rows.setdefault((minor, table, label), []).append(name)
    for (_, _, label), names in sorted(rows.items()):
        lines.append("- %s: %s" % (label, " ".join(sorted(names))))
    lines += ["", "Gates not seen removed:", ""]
    for (why, message), names in sorted(other.items()):
        lines.append("- %s | %s | new message: `%s`" % (why, " ".join(names), message))

    lines += ["", "## Images (version: component digest)", ""]
    by_version = {}
    for item in report["controls"]:
        by_version.setdefault(item["version"], []).append(
            "%s %s" % (SHORT[item["component"]], item["image"].split("@")[1].split(":")[1]))
    for version, texts in sorted(by_version.items(), key=lambda pair: minor_of(pair[0])):
        lines.append("- %s: %s" % (version, "; ".join(texts)))
    return "\n".join(lines) + "\n"
