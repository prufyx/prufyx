#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""What one chart upgrade step shows from the two packages and their renders.

Seven checks per step. Each ends as done-found, done-nothing or not-done.
"done-nothing" is claimed only when the inputs prove it; any doubt is not-done
with its reason. Charts are untrusted input. Nothing is rendered or run here;
renders, when given, are files made by someone else. This is an experiment, not
a release verdict: it does not say that an upgrade is safe.
"""

import argparse
import bisect
import json
import os
import re
import subprocess
import tempfile

import yaml

import chartread
import lookuptrace

Refused = chartread.Refused
CHECKS = {1: "values key gone and unread", 2: "new schema refuses old keys", 3: "immutable field changed",
          4: "definitions", 5: "kubeVersion", 6: "removed API version", 7: "appVersion"}
MAX_TEMPLATE = chartread.MAX_FILE

WORKLOADS = {
    "StatefulSet": ("selector", "volumeClaimTemplates", "serviceName"),
    "Deployment": ("selector",),
    "DaemonSet": ("selector",),
    "Service": ("clusterIP",),
    "Job": ("template",),
}

REMOVED = {}
for _version, _kinds, _release in (
    ("extensions/v1beta1", "Deployment DaemonSet ReplicaSet NetworkPolicy PodSecurityPolicy", "1.16"),
    ("extensions/v1beta1", "Ingress", "1.22"),
    ("apps/v1beta1", "Deployment StatefulSet", "1.16"),
    ("apps/v1beta2", "Deployment StatefulSet DaemonSet ReplicaSet", "1.16"),
    ("networking.k8s.io/v1beta1", "Ingress IngressClass", "1.22"),
    ("rbac.authorization.k8s.io/v1beta1", "Role RoleBinding ClusterRole ClusterRoleBinding", "1.22"),
    ("apiextensions.k8s.io/v1beta1", "CustomResourceDefinition", "1.22"),
    ("admissionregistration.k8s.io/v1beta1", "MutatingWebhookConfiguration ValidatingWebhookConfiguration", "1.22"),
    ("apiregistration.k8s.io/v1beta1", "APIService", "1.22"),
    ("scheduling.k8s.io/v1beta1", "PriorityClass", "1.22"),
    ("coordination.k8s.io/v1beta1", "Lease", "1.22"),
    ("certificates.k8s.io/v1beta1", "CertificateSigningRequest", "1.22"),
    ("storage.k8s.io/v1beta1", "CSIDriver CSINode StorageClass VolumeAttachment", "1.22"),
    ("storage.k8s.io/v1beta1", "CSIStorageCapacity", "1.27"),
    ("batch/v1beta1", "CronJob", "1.25"),
    ("policy/v1beta1", "PodDisruptionBudget PodSecurityPolicy", "1.25"),
    ("discovery.k8s.io/v1beta1", "EndpointSlice", "1.25"),
    ("events.k8s.io/v1beta1", "Event", "1.25"),
    ("node.k8s.io/v1beta1", "RuntimeClass", "1.25"),
    ("autoscaling/v2beta1", "HorizontalPodAutoscaler", "1.25"),
    ("autoscaling/v2beta2", "HorizontalPodAutoscaler", "1.26"),
    ("flowcontrol.apiserver.k8s.io/v1beta1", "FlowSchema PriorityLevelConfiguration", "1.26"),
    ("flowcontrol.apiserver.k8s.io/v1beta2", "FlowSchema PriorityLevelConfiguration", "1.29"),
    ("flowcontrol.apiserver.k8s.io/v1beta3", "FlowSchema PriorityLevelConfiguration", "1.32"),
):
    for _kind in _kinds.split():
        REMOVED[(_version, _kind)] = _release
REMOVED_VERSIONS = {v for v, _ in REMOVED}


def finding(kind, sub, answer, subject, file="", line=0, note=""):
    return {"kind": kind, "sub": sub, "answer": answer, "subject": subject, "file": file, "line": line,
            "note": note}


# ---- templates -------------------------------------------------------------

OUT = "\x01"
CAPABILITY = re.compile(r"capabilit|apiversion|semver|kubeversion|isstable|supports", re.I)
SEPARATOR = re.compile(r"^---(\s|$)")


class Template:
    """One template file: masked lines, and what is open at each position."""

    def __init__(self, path, label, text):
        self.path, self.label = path, label
        self.raw = text.split("\n")
        self.defines = {}
        self.outputs = []  # (line number, action body, open blocks)
        self.marks, self.stacks = [0], [()]
        out, last, stack, define_from = [], 0, [], None
        masked_len = 0

        def emit(piece):
            nonlocal masked_len
            out.append(piece)
            masked_len += len(piece)

        line = 0
        for match in lookuptrace.actions(text):
            before = text[last:match.start()]
            emit(before)
            line += before.count("\n")
            body = match.group(1).strip("- \t\r\n")
            words = body.split(None, 1)
            word = words[0] if words else ""
            replacement = ""
            if body.startswith("/*") or not body:
                pass
            elif word in ("if", "with", "range", "define", "block"):
                if word == "define" and define_from is None:
                    define_from = (len(stack), match.end(), body)
                stack.append((word, body))
            elif word == "else" and stack:
                stack[-1] = (stack[-1][0], stack[-1][1] + " ; " + body)
            elif word == "end":
                if stack:
                    stack.pop()
                if define_from and len(stack) == define_from[0]:
                    name = re.search(r'"([^"]*)"', define_from[2])
                    if name:
                        self.defines[name.group(1)] = text[define_from[1]:match.start()]
                    define_from = None
            elif re.match(r"\$[\w]*\s*:?=", body):
                pass
            else:
                replacement = OUT
                if not define_from:
                    self.outputs.append((line, body, tuple(stack)))
            inside = define_from is not None
            count = match.group(0).count("\n")
            emit(("" if inside else replacement) + "\n" * count)
            line += count
            last = match.end()
            self.marks.append(masked_len)
            self.stacks.append(tuple(stack))
        emit(text[last:])
        masked = "".join(out)
        self.masked = masked.split("\n")
        self.offsets, at = [], 0
        for row in self.masked:
            self.offsets.append(at)
            at += len(row) + 1
        # Text inside a define is not part of any document of this file.
        for i, row in enumerate(self.masked):
            if any(k == "define" for k, _ in self.stack_at(i)):
                self.masked[i] = ""

    def stack_at(self, line):
        """Blocks open where the text of a line (0-based) starts."""
        row = self.masked[line]
        at = self.offsets[line] + (len(row) - len(row.lstrip()))
        return self.stacks[bisect.bisect_right(self.marks, at) - 1]

    def documents(self):
        start = 0
        for i, row in enumerate(self.masked + ["---"]):
            if SEPARATOR.match(row):
                if i > start:
                    yield Document(self, start, i)
                start = i + 1


class Document:
    def __init__(self, template, start, end):
        self.template, self.start, self.end = template, start, end
        self.masked = template.masked[start:end]
        self.raw = template.raw[start:end]
        self.kinds, self.kind_line = set(), start
        self.apis = []  # (line, value)
        for i, row in enumerate(self.masked):
            found = re.match(r"(kind|apiVersion):(.*)$", row)
            if not found:
                continue
            value = found.group(2).split(" #")[0].strip().strip("\"'")
            if found.group(1) == "kind":
                if not self.kinds:
                    self.kind_line = start + i
                self.kinds.add(value)
            else:
                self.apis.append((start + i, value))
        self.content = any(r.strip() and not r.strip().startswith("#") for r in self.masked)
        self.kind = next(iter(self.kinds)) if len(self.kinds) == 1 else ""
        text = "\n".join(self.raw)
        self.hook = "helm.sh/hook" in text

    def outputs(self):
        return [o for o in self.template.outputs if self.start <= o[0] < self.end]

    def name_line(self):
        inside = False
        for i, row in enumerate(self.masked):
            if row.startswith("metadata:"):
                inside = True
            elif inside and re.match(r"  name:", row):
                return self.raw[i].strip()
            elif inside and row[:1] not in (" ", "", OUT):
                inside = False
        return ""

    def block(self, field):
        """(line number, normalized text) of spec.<field>; (None, "") when absent."""
        spec = next((i for i, r in enumerate(self.masked) if re.match(r"spec:\s*$", r)), None)
        if spec is None:
            return None, ""
        indent = None
        for i in range(spec + 1, len(self.masked)):
            row = self.masked[i]
            if not row.strip() or row.lstrip().startswith(("#", OUT)):
                continue
            here = len(row) - len(row.lstrip())
            if here == 0:
                break
            indent = here if indent is None else indent
            if here == indent and row.lstrip().startswith(field + ":"):
                stop = i + 1
                while stop < len(self.masked):
                    nxt, raw = self.masked[stop], self.raw[stop].strip()
                    depth = len(nxt) - len(nxt.lstrip())
                    if nxt.strip() and not raw.startswith(("{{", "#")) and (
                            depth < indent or depth == indent and not nxt.lstrip().startswith("-")):
                        break
                    stop += 1
                return self.start + i, normal("\n".join(self.raw[i:stop]))
        return None, ""

    def spec_splices(self):
        """Is there an output line that may add whole fields to spec?"""
        return any(r.strip().startswith("{{") and re.search(r"toYaml|include|template|tpl", r) and
                   re.search(r"indent [0-4]\b|^\{\{-? *(include|template)", r.strip()) for r in self.raw)


def normal(text):
    text = re.sub(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", "", text, flags=re.S)
    rows = [r.rstrip() for r in text.split("\n")]
    return "\n".join(r for r in rows if r and not r.lstrip().startswith("#"))


class Package:
    def __init__(self, root, scratch):
        self.root = root
        self.charts, self.missing = chartread.load_package(root, scratch)
        optional = set()
        for chart in self.charts:
            for dep in chartread.dependencies(chart.root):
                if dep.get("condition") or dep.get("tags"):
                    optional.add(chart.prefix + (str(dep.get("alias") or dep["name"]),))
        self.optional = {c.prefix for c in self.charts if any(c.prefix[:len(o)] == o for o in optional)}
        self.templates, self.unread, self.traced = [], [], []
        for chart in self.charts:
            library = chartread.load_yaml_file(os.path.join(chart.root, "Chart.yaml")).get("type") == "library"
            self.traced.append((chart.root, "".join("charts/%s/" % p for p in chart.prefix), library, chart.values))
            base = os.path.join(chart.root, "templates")
            for folder, dirs, files in os.walk(base):
                dirs.sort()
                for name in sorted(files):
                    path = os.path.join(folder, name)
                    if name == "NOTES.txt" or not name.endswith((".yaml", ".yml", ".tpl", ".json", ".txt")):
                        continue
                    if os.path.getsize(path) > MAX_TEMPLATE:
                        self.unread.append(name)
                        continue
                    with open(path, "rb") as handle:
                        text = handle.read().decode("utf-8", "replace").replace("\r\n", "\n")
                    template = Template(path, label(chart, path), text)
                    template.prefix = chart.prefix
                    template.chart = chart
                    template.rendered = not library and not name.startswith("_")
                    self.templates.append(template)
        self.defines = {}
        for template in self.templates:
            for name, body in template.defines.items():
                self.defines.setdefault(name, []).append(normal(body))
        self.documents = [d for t in self.templates if t.rendered for d in t.documents() if d.content or d.outputs()]

    def unknown(self):
        """Documents whose kind the chart text does not say."""
        out = []
        for doc in self.documents:
            outputs = doc.outputs()
            if doc.kinds and not any(OUT in k for k in doc.kinds):
                continue
            if not doc.content or not doc.kinds and not outputs:
                continue
            if not doc.kinds and outputs and all(passthrough(o, doc.template.chart.values) for o in outputs) \
                    and not any(r.replace(OUT, "").strip() for r in doc.masked):
                continue
            out.append(doc)
        return out

    def values_at(self, path):
        node = self.charts[0].values
        for part in path:
            node = node.get(part) if isinstance(node, dict) else None
        return node


def label(chart, path):
    return "".join("charts/%s/" % p for p in chart.prefix) + os.path.relpath(path, chart.root)


def passthrough(output, values):
    """An output that only repeats what the user puts into an empty list or map."""
    for kind, body in output[2]:
        found = re.search(r"\$?\.Values((?:\.\w+)+)\s*$", body)
        if kind in ("range", "with") and found:
            node = values
            for part in found.group(1)[1:].split("."):
                node = node.get(part) if isinstance(node, dict) else None
            if node in (None, "", [], {}):
                return True
    return False


# ---- 1 and 2: values and schema ---------------------------------------------


def key_lines(path):
    """{key path: line} of a YAML or JSON file; empty when it cannot be composed."""
    out = {}
    try:
        with open(path, "rb") as handle:
            root = yaml.compose(handle.read(), Loader=yaml.SafeLoader)
    except (OSError, yaml.YAMLError, ValueError, RecursionError):
        return out

    def walk(node, prefix, depth):
        if depth > chartread.MAX_DEPTH or len(out) > chartread.MAX_PATHS or not isinstance(node, yaml.MappingNode):
            return
        for key, val in node.value:
            here = prefix + (str(key.value),)
            if here not in out:
                out[here] = key.start_mark.line + 1
                walk(val, here, depth + 1)

    walk(root, (), 0)
    return out


def schema_line(path, key):
    """Line of the object in the schema that does not admit the key."""
    try:
        with open(path, "rb") as handle:
            root = yaml.compose(handle.read(), Loader=yaml.SafeLoader)
    except (OSError, yaml.YAMLError, ValueError, RecursionError):
        return 1

    def child(node, name):
        if isinstance(node, yaml.MappingNode):
            return next((v for k, v in node.value if str(k.value) == name), None)
        return None

    def follow(node):
        for _ in range(20):
            ref = child(node, "$ref")
            if ref is None or not str(ref.value).startswith("#/"):
                break
            node = root
            for part in str(ref.value)[2:].split("/"):
                node = child(node, part.replace("~1", "/").replace("~0", "~"))
        return node

    node = follow(root)
    for part in key[:-1]:
        below = child(child(node, "properties"), part)
        if below is None:
            break
        node = follow(below)
    return node.start_mark.line + 1 if node is not None else 1


def shorten(keys):
    return [k for k in keys if not any(k[:n] in keys for n in range(1, len(k)))]


def check_values(old, new, found, why):
    absent = chartread.analyze(old.root, new.root)
    lines = key_lines(os.path.join(old.root, "values.yaml"))
    old_refs = chartread.scope_refs(old.charts)
    for key, info in absent.items():
        if info["status"] == "gone" and info["topmost"]:
            read_before = chartread.read_reason(key, old_refs, {c.prefix for c in old.charts})
            found.append(finding(
                1, "gone key", "finding", chartread.dotted(key), "old:values.yaml", lines.get(key, 1),
                "old chart read: %s; same name added: %s" % (read_before or "no", " ".join(info["renames"]) or "none")))
        elif info["status"] == "read" and info["reason"] != "direct":
            why[1].add("maybe-read keys")
        elif info["status"] == "subchart-default":
            why[1].add("absent key only in a subchart default")
        elif info["status"] == "dependency-not-carried":
            why[1].add("dependency chart missing from the package")
    new_refs = chartread.scope_refs(new.charts)
    exact = {r for r, _ in new_refs}
    whole_both = {r for r, k in new_refs if k == "whole"} & {r for r, k in old_refs if k == "whole"}
    defaults = set(chartread.paths(old.charts[0].values)) | set(chartread.paths(new.charts[0].values))
    for ref, _ in old_refs:
        if not ref or ref in defaults:
            continue
        if any(r[:len(ref)] == ref for r in exact) or any(ref[:len(r)] == r for r in whole_both):
            continue
        why[1].add("key outside the defaults read by old templates, not seen in new")
    return old_refs


def check_schema(old, new, old_refs, found, why):
    schemas = [c for c in new.charts if c.schema is not None]
    if not schemas:
        return
    defaults = chartread.paths(old.charts[0].values)
    fresh = chartread.paths(new.charts[0].values)

    def verdicts(key):
        out = []
        for chart in schemas:
            n = len(chart.prefix)
            if key[:n] == chart.prefix and len(key) > n:
                out.append((chartread.schema_verdict(chart.schema, key[n:]), chart))
        return out

    refused = {}
    for key in defaults:
        got = verdicts(key)
        bad = next((c for v, c in got if v == "refuses"), None)
        if bad is not None:
            if key in fresh:
                why[2].add("new schema seems to refuse the chart's own default")
            else:
                refused[key] = bad
        elif any(v == "unclear" for v, _ in got):
            why[2].add("schema uses combinations this program does not read")
    for key in shorten(refused):
        chart = refused[key]
        path = os.path.join(chart.root, "values.schema.json")
        sure = not chart.prefix
        found.append(finding(2, "refused key", "BLOCKED" if sure else "finding", chartread.dotted(key),
                             "new:" + label(chart, path), schema_line(path, key[len(chart.prefix):]),
                             "for a values file that sets the key" + ("" if sure else "; subchart schema")))
    for ref, _ in old_refs:
        if ref and ref not in defaults and any(v != "accepts" for v, _ in verdicts(ref)):
            why[2].add("schema may refuse a key outside the defaults that old templates read")


# ---- 3: immutable fields -----------------------------------------------------


def includes(text, package, seen):
    for name in re.findall(r'(?:include|template)\s+"([^"]*)"', text):
        if name not in seen:
            seen[name] = sorted(package.defines.get(name, []))
            for body in seen[name]:
                includes(body, package, seen)
    return seen


def inputs_changed(text, old, new, prefix):
    """Do helpers or default values behind this text differ between the packages?"""
    before, after = includes(text, old, {}), includes(text, new, {})
    if before != after:
        return "helper changed"
    joined = text + "".join(b for bodies in after.values() for b in bodies)
    for path in set(re.findall(r"\.Values((?:\.\w+)+)", joined)):
        key = prefix + tuple(path[1:].split("."))
        if old.values_at(key) != new.values_at(key):
            return "default value changed"
    return ""


def workloads(package):
    out = {}
    for doc in package.documents:
        if doc.kind in WORKLOADS and not doc.hook:
            out.setdefault((doc.template.prefix, doc.kind, doc.name_line()), []).append(doc)
    return out


def check_immutable(old, new, found, why):
    before, after = workloads(old), workloads(new)
    for package in (old, new):
        if package.unknown() or package.unread:
            why[3].add("needs render: documents built by helpers or a templated kind")
        if any(len(d.kinds) > 1 and d.kinds & set(WORKLOADS) for d in package.documents):
            why[3].add("needs render: several kinds in one document")
        for docs in workloads(package).values():
            if any("{{" in "\n".join(d.raw) for d in docs):
                why[3].add("needs render: templated workload or Service")
    for key, docs in after.items():
        others = before.get(key, [])
        for doc in docs:
            same = [d for d in others if d.template.label == doc.template.label]
            pair = same[0] if same else others[0] if len(others) == 1 and len(docs) == 1 else None
            if pair is None:
                continue
            for field in WORKLOADS[key[1]]:
                compare_field(old, new, pair, doc, field, key, found, why)


def compare_field(old, new, pair, doc, field, key, found, why):
    old_line, old_text = pair.block(field)
    new_line, new_text = doc.block(field)
    prefix, kind, name = key
    subject = "%s %s" % (kind, name or "(no name)")
    title = "%s %s" % (kind, field)
    line = (new_line if new_line is not None else doc.kind_line) + 1
    where = "new:" + doc.template.label
    templated = "{{" in old_text or "{{" in new_text

    def add(answer, note):
        found.append(finding(3, title, answer, subject, where, line, note))

    if old_text == new_text:
        if templated or "{{" in name:
            changed = inputs_changed(old_text + name, old, new, prefix)
            if changed:
                why[3].add("needs render: " + changed)
                add("needs-render", "same template text, " + changed)
        return
    absent_in_splice = (old_line is None and pair.spec_splices()) or (new_line is None and doc.spec_splices())
    if templated or absent_in_splice:
        def split(text):
            rows = [r for r in text.split("\n")]
            return ([r for r in rows if "{{" in r], [r for r in rows if "{{" not in r])

        old_split, new_split = split(old_text), split(new_text)
        if not absent_in_splice and old_split[0] == new_split[0] and old_split[1] != new_split[1]:
            add("finding", "literal lines of the block changed; block also templated")
        else:
            why[3].add("needs render: templated block changed")
            add("needs-render", "templated block changed")
        return
    conditional = any(d.template.stack_at(n if n is not None else d.kind_line) or
                      d.template.stack_at(d.kind_line) for d, n in ((pair, old_line), (doc, new_line)))
    renamed = "{{" in name and inputs_changed(name, old, new, prefix)
    sure = not conditional and not renamed and prefix not in new.optional and name
    note = "literal change" + ("" if sure else "; inside a condition, optional subchart or unsettled name")
    add("BLOCKED" if sure else "finding", note)


# ---- 4: definitions ----------------------------------------------------------


def without_descriptions(node):
    if isinstance(node, dict):
        return {k: without_descriptions(v) for k, v in node.items()
                if not (k == "description" and isinstance(v, str))}
    if isinstance(node, list):
        return [without_descriptions(v) for v in node]
    return node


def versions_of(spec):
    listed = spec.get("versions")
    if not listed and spec.get("version"):
        listed = [{"name": spec["version"], "served": True}]
    return {str(v.get("name")) for v in listed or [] if isinstance(v, dict) and v.get("served")}


def definition(doc):
    if not isinstance(doc, dict) or doc.get("kind") != "CustomResourceDefinition":
        return None
    spec = doc.get("spec")
    if not isinstance(spec, dict) or not isinstance(spec.get("names"), dict):
        return None
    return (str(spec.get("group")), str(spec["names"].get("kind"))), spec


def line_of(rows, pattern, start=0):
    return next((i + 1 for i in range(start, len(rows)) if re.search(pattern, rows[i])), start + 1)


def versions_templated(doc):
    rows = doc.raw
    start = next((i for i, r in enumerate(rows) if re.match(r"\s*versions:", r)), None)
    if start is None:
        return True
    indent = len(rows[start]) - len(rows[start].lstrip())
    for row in rows[start + 1:]:
        text = row.strip()
        if re.match(r"\{\{-?\s*(if|else|range|with)\b", text):
            return True
        if re.match(r"(- )?(name|served):.*\{\{", text) and len(row) - len(row.lstrip()) <= indent + 4:
            return True
        if text and not text.startswith(("{{", "#", "-")) and len(row) - len(row.lstrip()) <= indent:
            break
    return False


def definitions(package, why):
    """{(group, kind): entry} from crds/ and from template documents."""
    crds, templated = {}, {}
    for chart in package.charts:
        for folder, dirs, files in os.walk(os.path.join(chart.root, "crds")):
            dirs.sort()
            for name in sorted(files):
                if not name.endswith((".yaml", ".yml", ".json")):
                    continue
                path = os.path.join(folder, name)
                with open(path, "rb") as handle:
                    data = handle.read()
                docs, bad = chartread.parse_documents(data)
                if bad:
                    why[4].add("a crds/ file does not parse")
                rows = data.decode("utf-8", "replace").split("\n")
                for doc in docs:
                    got = definition(doc)
                    if got:
                        crds[got[0]] = {"spec": got[1], "file": label(chart, path), "rows": rows,
                                        "line": line_of(rows, r"^\s*versions?:"), "sure": False}
    for doc in package.documents:
        if "CustomResourceDefinition" not in doc.kinds:
            continue
        rows = []
        for masked, raw in zip(doc.masked, doc.raw):
            served = re.match(r"(\s*(?:- )?served:\s*)\{\{", raw)
            if served:
                # Only a plain default value says whether it is served; anything else is not counted.
                value = re.search(r"\{\{-?\s*\.Values((?:\.\w+)+)\s*-?\}\}\s*$", raw)
                on = value and doc.template.chart.values
                for part in value.group(1)[1:].split(".") if value else ():
                    on = on.get(part) if isinstance(on, dict) else None
                masked = served.group(1) + ("true" if on is True else "false")
                why[4].add("needs render: served is set by a value")
            if masked.strip() != OUT:
                rows.append(masked.replace(OUT, "x"))
        parsed, bad = chartread.parse_documents("\n".join(rows).encode("utf-8"))
        got = next(filter(None, map(definition, parsed)), None)
        if bad or not got or "x" == got[0][0] or "x" == got[0][1]:
            why[4].add("needs render: templated definition does not parse")
            continue
        partial = versions_templated(doc)
        if partial:
            why[4].add("needs render: templated version list")
        stack = doc.template.stack_at(doc.kind_line)
        templated[got[0]] = {
            "spec": got[1], "file": doc.template.label, "rows": doc.template.raw,
            "line": line_of(doc.template.raw, r"^\s*versions?:", doc.start),
            "sure": not partial and not stack and doc.template.prefix not in package.optional,
        }
    return crds, templated


def check_definitions(old, new, found, why):
    old_crds, old_tpl = definitions(old, why)
    new_crds, new_tpl = definitions(new, why)
    opaque = bool(new.unknown() or new.unread or new.missing)
    if opaque or old.unknown() or old.unread:
        why[4].add("needs render: documents built by helpers or a templated kind")
    before, after = dict(old_crds), dict(new_crds)
    before.update(old_tpl)
    after.update(new_tpl)
    for key, was in sorted(before.items()):
        name = "%s.%s" % (key[1], key[0])
        now = after.get(key)
        if now is None:
            if key in old_tpl and not opaque:
                found.append(finding(4, "definition gone", "finding", name, "old:" + was["file"], was["line"],
                                     "was in templates; the upgrade removes it unless it is marked keep"))
            continue
        for version in sorted(versions_of(was["spec"]) - versions_of(now["spec"])):
            sure = key in new_tpl and key in old_tpl and now["sure"] and was["sure"]
            found.append(finding(
                4, "served version lost", "BLOCKED" if sure else "finding", "%s %s" % (name, version),
                "new:" + now["file"], now["line"],
                "old:%s:%d" % (was["file"], line_of(was["rows"], r"name:\s*[\"']?%s\b" % re.escape(version),
                                                    was["line"] - 1))))
    for key, now in sorted(new_crds.items()):
        name = "%s.%s" % (key[1], key[0])
        if key in old_tpl and key not in old_crds:
            sub = "moved to crds/"
        elif key not in old_crds:
            sub = "crds/ new"
        elif without_descriptions(old_crds[key]["spec"]) != without_descriptions(now["spec"]):
            sub = "crds/ changed"
        else:
            continue
        found.append(finding(4, sub, "finding", name, "new:" + now["file"], now["line"],
                             "the tool does not apply crds/ on upgrade: kubectl apply --server-side -f <file>"))


# ---- 5: kubeVersion ----------------------------------------------------------

PART = re.compile(r"^(>=|<=|=>|=<|!=|~>|>|<|=|~|\^)?v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?"
                  r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def comparator(text):
    found = PART.match(text)
    if not found:
        raise Refused("kubeVersion not understood")
    op = found.group(1) or "="
    nums = []
    for part in found.groups()[1:]:
        if part is None or part in "xX*":
            break
        nums.append(int(part))
    if not nums:
        return lambda v: op not in ("!=", ">", "<")
    low = tuple(nums + [0] * (3 - len(nums)))
    # first version above everything the written parts cover
    high = tuple(nums[:-1] + [nums[-1] + 1] + [0] * (3 - len(nums)))
    exact = len(nums) == 3
    if op == "=":
        return lambda v: v == low if exact else low <= v < high
    if op == "!=":
        return lambda v: v != low if exact else not low <= v < high
    if op in (">=", "=>"):
        return lambda v: v >= low
    if op == ">":
        return lambda v: v > low if exact else v >= high
    if op == "<":
        return lambda v: v < low
    if op in ("<=", "=<"):
        return lambda v: v <= low if exact else v < high
    if op in ("~", "~>"):
        top = (low[0], low[1] + 1, 0) if len(nums) > 1 else (low[0] + 1, 0, 0)
    else:  # ^
        top = (low[0] + 1, 0, 0) if low[0] else (0, low[1] + 1, 0)
    return lambda v: low <= v < top


def constraint(text):
    text = str(text or "").strip()
    if not text:
        return lambda v: True
    if len(text) > 200:
        raise Refused("kubeVersion not understood")
    groups = []
    for alternative in text.split("||"):
        alternative = re.sub(r"(>=|<=|=>|=<|!=|~>|>|<|=|~|\^)\s+", r"\1", alternative.strip())
        span = re.match(r"^(\S+)\s+-\s+(\S+)$", alternative)
        if span:
            alternative = ">=%s <=%s" % span.groups()
        words = [w for w in re.split(r"[\s,]+", alternative) if w]
        if not words:
            raise Refused("kubeVersion not understood")
        groups.append([comparator(w) for w in words])
    return lambda v: any(all(test(v) for test in group) for group in groups)


def kube_excluded(old, new):
    """Versions 1.16 to 1.40 the old constraint allows and the new one does not."""
    was, now = constraint(old), constraint(new)
    patches = {0, 99}
    for number in re.findall(r"\d+\.\d+\.(\d+)", "%s %s" % (old, new)):
        patches |= {max(int(number) - 1, 0), int(number), int(number) + 1}
    return ["1.%d.%d" % (m, p) for m in range(16, 41) for p in sorted(patches)
            if was((1, m, p)) and not now((1, m, p))]


def chart_meta(package):
    return chartread.load_yaml_file(os.path.join(package.root, "Chart.yaml"))


def check_kube(old, new, found, why):
    was, now = chart_meta(old).get("kubeVersion"), chart_meta(new).get("kubeVersion")
    try:
        out = kube_excluded(was, now)
    except Refused as bad:
        why[5].add(str(bad))
        return
    if out:
        with open(os.path.join(new.root, "Chart.yaml"), encoding="utf-8", errors="replace") as handle:
            line = line_of(handle.read().split("\n"), r"^kubeVersion:")
        found.append(finding(5, "kubeVersion", "BLOCKED", "%s -> %s" % (was or "(none)", now), "new:Chart.yaml",
                             line, "excluded for a target in %s .. %s" % (out[0], out[-1])))


# ---- 6: removed API versions -------------------------------------------------


def check_removed(old, new, found, why):
    for package_doc in new.documents:
        if not package_doc.content or package_doc.hook:
            continue
        if package_doc.kinds:
            if not package_doc.apis or any(OUT in v or not v for _, v in package_doc.apis):
                why[6].add("needs render: templated apiVersion")
            if any(OUT in k for k in package_doc.kinds):
                why[6].add("needs render: templated kind")
    if new.unknown() or new.unread:
        why[6].add("needs render: documents built by helpers or a templated kind")
    old_apis = {v for t in old.templates for v in re.findall(r"(?m)^apiVersion:\s*[\"']?([\w./-]+)", "\n".join(t.raw))}
    for template in new.templates:
        docs = None
        for index, row in enumerate(template.raw):
            hit = re.match(r"\s{0,2}apiVersion:\s*[\"']?([\w./-]+)[\"']?\s*(#.*)?$", row) or re.search(
                r"\{\{-?\s*(?:print\s+)?\"([\w.]+\.k8s\.io/v\d+(?:alpha|beta)\d+|(?:extensions|apps|batch|policy|"
                r"autoscaling)/v\d+beta\d+)\"", row)
            if not hit or hit.group(1) not in REMOVED_VERSIONS:
                continue
            version = hit.group(1)
            docs = docs or list(template.documents())
            doc = next((d for d in docs if d.start <= index < d.end), None)
            kinds = {k for k in (doc.kinds if doc else ()) if OUT not in k}
            listed = sorted(k for k in kinds if (version, k) in REMOVED)
            if kinds and not listed:
                continue
            start = sum(len(r) + 1 for r in template.raw[:index]) + len(row) - len(row.lstrip())
            stack = stack_of_raw("\n".join(template.raw), start)
            guarded = any(CAPABILITY.search(body) for kind, body in stack if kind != "define")
            conditional = bool(stack) or template.prefix in new.optional or not template.rendered or not listed
            answer = "guarded" if guarded else "finding" if conditional else "BLOCKED"
            if guarded:
                why[6].add("capability-guarded API version")
            elif not listed:
                why[6].add("needs render: removed group version of unknown kind")
            found.append(finding(
                6, "removed API", answer, "%s %s" % (version, " ".join(listed) or "(kind not literal)"),
                "new:" + template.label, index + 1,
                "removed in %s; %s; %s" % (
                    min((REMOVED[(version, k)] for k in listed), default="?"),
                    "behind a capability check" if guarded else
                    "no capability check, inside a condition" if stack else "no capability check, unconditional",
                    "also in old" if version in old_apis else "not in old")))


def stack_of_raw(text, position):
    stack = []
    for match in lookuptrace.actions(text):
        if match.start() >= position:
            break
        body = match.group(1).strip("- \t\r\n")
        word = body.split(None, 1)[0] if body else ""
        if word in ("if", "with", "range", "define", "block"):
            stack.append((word, body))
        elif word == "else" and stack:
            stack[-1] = (stack[-1][0], stack[-1][1] + " ; " + body)
        elif word == "end" and stack:
            stack.pop()
    return stack


# ---- renders -----------------------------------------------------------------
#
# Renders are read, never made, here. One step's renders: the old version twice,
# the new one once, for one Kubernetes minor. A difference between the two old
# renders marks what differs as unstable: never a finding, never "done".

MAX_RENDER = 8 << 20


def read_render(path):
    """[(first line number, lines, parsed document)] and how many did not parse."""
    if os.path.getsize(path) > MAX_RENDER:
        return [], 1
    with open(path, encoding="utf-8", errors="replace") as handle:
        rows = handle.read().split("\n")
    out, bad, start = [], 0, 0
    for i, row in enumerate(rows + ["---"]):
        if SEPARATOR.match(row):
            docs, broken = chartread.parse_documents("\n".join(rows[start:i]).encode("utf-8"))
            bad += broken
            out += [(start + 1, rows[start:i], d) for d in docs if isinstance(d, dict)]
            start = i + 1
    return out, bad


def served_sets(documents):
    out = {}
    for first, rows, doc in documents:
        got = definition(doc)
        if got:
            out[got[0]] = (versions_of(got[1]), first + line_of(rows, r"^\s*versions?:") - 1)
    return out


def render_definitions_check(old, new, renders, texts, found, why):
    old_docs, again_docs, new_docs, bad = texts
    static = set()
    crds_new = definitions(new, {4: set()})[0]
    crds_old = definitions(old, {4: set()})[0]
    was, again, now = served_sets(old_docs), served_sets(again_docs), served_sets(new_docs)
    found[:] = [f for f in found if f["kind"] != 4 or f["sub"].startswith(("crds/", "moved to"))]
    why[4] = {r for r in why[4] if r == "a crds/ file does not parse"}
    if bad:
        why[4].add("a render does not parse")
    # crds/ files are never templated and are compared from the packages, so a
    # render made without them is still complete.
    for key in sorted(set(was) | set(again)):
        if was.get(key, (None,))[0] != again.get(key, (None,))[0]:
            static.add(key)
            why[4].add("unstable: the two old renders differ in a definition")
    for key, (served, _) in sorted(was.items()):
        name = "%s.%s" % (key[1], key[0])
        if key in static:
            continue
        if key not in now:
            if key in crds_new:
                if key not in crds_old:
                    listed = [f for f in found if f["kind"] == 4 and f["subject"] == name]
                    for row in listed:
                        row["sub"] = "moved to crds/"
                    if not listed:
                        found.append(finding(4, "moved to crds/", "finding", name,
                                             "render:%s" % os.path.basename(renders["old"]), was[key][1],
                                             "the upgrade does not apply crds/"))
            elif key not in crds_old and not bad:
                found.append(finding(4, "definition gone", "finding", name, "render:%s" % os.path.basename(
                    renders["old"]), was[key][1], "the upgrade removes it unless it is marked keep"))
            continue
        for version in sorted(served - now[key][0]):
            found.append(finding(
                4, "served version lost", "finding" if key in crds_new else "BLOCKED",
                "%s %s" % (name, version), "render:%s" % os.path.basename(renders["new"]), now[key][1],
                "in crds/, not applied by the upgrade" if key in crds_new else
                "old render serves it, new does not"))


def render_removed_check(renders, texts, found, why):
    new_docs, bad = texts[2], texts[3]
    target = int(renders["minor"].split(".")[1])
    found[:] = [f for f in found if f["kind"] != 6]
    why[6] = set()
    if bad:
        why[6].add("a render does not parse")
    for first, rows, doc in new_docs:
        version, kind = str(doc.get("apiVersion")), str(doc.get("kind"))
        release = REMOVED.get((version, kind))
        if release and int(release.split(".")[1]) <= target:
            found.append(finding(
                6, "removed API", "BLOCKED", "%s %s" % (version, kind),
                "render:%s" % os.path.basename(renders["new"]), first + line_of(rows, r"^apiVersion:") - 1,
                "removed in %s; render for %s" % (release, renders["minor"])))


def written(documents, target):
    """The documents of one render that write this object."""
    out = []
    for _, _, doc in documents:
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        if (doc.get("apiVersion"), doc.get("kind"), meta.get("name"), meta.get("namespace") or "") == (
                target.get("APIVersion"), target.get("Kind"), target.get("Name"), target.get("Namespace") or ""):
            out.append(doc)
    return out


def unchanged(texts, gap):
    """The object is written once in each render and all three are equal: no update, so no refusal."""
    if not (gap.get("Object") or {}).get("Name") or gap["Reason"] not in (
            "KIND_NOT_IN_TABLES", "API_VERSION_NOT_IN_TABLES"):
        return False
    was, again, now = (written(documents, gap["Object"]) for documents in texts[:3])
    return len(was) == len(again) == len(now) == 1 and same(was[0], again[0]) and same(was[0], now[0])


def same(a, b):
    """Equal as the server reads them: 1, 1.0 and true are three different values."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(map(same, a, b))
    return a == b


# The API groups Kubernetes itself serves. Check 3 is about these kinds; an
# object of any other group is a custom resource.
BUILTIN_GROUPS = frozenset(
    ["", "apps", "batch", "autoscaling", "policy", "extensions"] + [name + ".k8s.io" for name in (
        "admissionregistration", "apiextensions", "apiregistration", "authentication", "authorization",
        "certificates", "coordination", "discovery", "events", "flowcontrol.apiserver", "internal.apiserver",
        "networking", "node", "rbac.authorization", "resource", "scheduling", "storage", "storagemigration")])
NOT_COVERED = "not covered: "
# Why an object is not covered, in the order they are listed.
CLASSES = ("custom resource", "lookup template", "unread document")
# The parts of a comparison this program knows what to do with.
RESULT_PARTS = {"Checked", "NoFixedField", "Findings", "NotCovered", "NotChecked", "LeftOut", "Added", "Removed"}


def listed(text):
    return re.sub("[;,]", "?", clean(text))


def resource_name(target):
    """One line naming an object, safe to put in a list."""
    kind, name, space = (str(target.get(k) or "") for k in ("Kind", "Name", "Namespace"))
    group, slash, _ = str(target.get("APIVersion") or "").partition("/")
    return listed("%s%s %s%s" % (kind, "." + group if slash else "", "%s/" % space if space else "", name))


def identity(target):
    return tuple(str(target.get(k) or "") for k in ("APIVersion", "Kind", "Name", "Namespace"))


def target_of(doc):
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    return {"APIVersion": doc.get("apiVersion"), "Kind": doc.get("kind"), "Name": meta.get("name"),
            "Namespace": meta.get("namespace")}


def is_custom(version):
    group, slash, release = str(version).partition("/")
    return bool(slash and release and "/" not in release and "." in group and group not in BUILTIN_GROUPS)


def source_of(rows):
    """The template the renderer says a document comes from, without the chart name."""
    for row in rows:
        if row.startswith("# Source: "):
            return row[len("# Source: "):].strip().partition("/")[2]
        if row.strip() and not row.startswith("#"):
            break
    return ""


SERVING = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod", "Service"}


def is_workload(version, kind):
    """A built-in workload or Service."""
    group, slash, _ = str(version).partition("/")
    return str(kind) in SERVING and (not slash or group in ("apps", "batch", "extensions"))


def held_workloads(package, label_):
    """The workload kinds a template file writes literally."""
    return {kind for doc in package.documents if doc.template.label == label_ and
            not any(is_custom(v) for _, v in doc.apis) for kind in doc.kinds & SERVING}


def lookup_scope(old, new, renders, texts):
    """What a lookup can affect.

    ({identity}, {template: {names}}, {why not traced}, {templates that rendered nothing},
    {templates that did not render a workload they hold}).
    """
    reached, entries, problems, empty, missing = set(), {}, set(), set(), set()
    traces = {id(p): lookuptrace.affected(p.traced, renders.get("values")) for p in (old, new)}
    for package, documents in ((old, texts[0]), (old, texts[1]), (new, texts[2])):
        labels, known, why_not = traces[id(package)]
        if why_not:
            problems.add(why_not)
            continue
        if not labels:
            continue
        if texts[3]:
            problems.add("a render does not parse")
        rendered = {}
        for label_ in labels:
            entries.setdefault(label_, set())
            rendered[label_] = []
        for _, rows, doc in documents:
            source = source_of(rows)
            if source not in known:
                problems.add("a rendered object has no known template")
            elif source in labels:
                items = doc.get("items") if isinstance(doc.get("items"), list) else []
                for one in [doc] + [i for i in items if isinstance(i, dict)]:
                    reached.add(identity(target_of(one)))
                entries[source].add(resource_name(target_of(doc)))
                rendered[source] += [str(one.get("kind")) for one in [doc] + items if isinstance(one, dict)]
        # What a template writes only with a cluster is in no render and has no name.
        for label_, kinds in rendered.items():
            if not kinds:
                empty.add(label_)
            elif held_workloads(package, label_) - set(kinds):
                missing.add(label_)
    return reached, entries, problems, empty, missing


def read_stream(path):
    """Every document of a render, counted as the reader of the comparer counts them; None if unreadable."""
    try:
        if os.path.getsize(path) > MAX_RENDER:
            return None
        with open(path, "rb") as handle:
            return [d for d in yaml.load_all(handle.read(), Loader=chartread.LOADER) if d is not None]
    except (OSError, yaml.YAMLError, ValueError, RecursionError, UnicodeError):
        return None


def template_syntax(value):
    """The mark that makes the reader leave a document out, or ""."""
    if isinstance(value, str):
        return next((mark for mark in ("{{", "${") if mark in value), "")
    if isinstance(value, dict):
        value = list(value.keys()) + list(value.values())
    if isinstance(value, list):
        return next(filter(None, map(template_syntax, value)), "")
    return ""


def unread_object(gap, renders, texts, streams):
    """(object, its apiVersion, mark, why it cannot be named) of one unread document."""
    side, index = gap.get("Side"), gap.get("Document")
    key = {"old": "old", "old-again": "again", "new": "new"}.get(side)
    if key and key not in streams:
        streams[key] = read_stream(renders[key])
    stream = streams.get(key)
    if stream is None or type(index) is not int or not 0 <= index < len(stream):
        return None, "", "", "not located"
    doc = stream[index]
    if not isinstance(doc, dict):
        return None, "", "", "no kind and name"
    meta = doc.get("metadata")
    version, kind = doc.get("apiVersion"), doc.get("kind")
    name = meta.get("name") if isinstance(meta, dict) else None
    if not all(isinstance(v, str) and v for v in (version, kind, name)) or kind.endswith("List") \
            or not isinstance(meta.get("namespace") or "", str):
        return None, "", "", "no kind and name"
    mark = template_syntax(doc)
    target = target_of(doc)
    if not mark or not written(texts[{"old": 0, "again": 1, "new": 2}[key]], target):
        # The reader would not have left this document out: the place is wrong.
        return None, "", "", "not located"
    return target, version, mark, ""


def custom_resource(gap):
    """The name of the custom resource a gap is about only for want of tables; else ""."""
    target = gap.get("Object") or {}
    version, kind, name = (str(target.get(k) or "") for k in ("APIVersion", "Kind", "Name"))
    group, slash, release = version.partition("/")
    # A custom group has a dot; anything else not listed stays not compared.
    if gap["Reason"] != "KIND_NOT_IN_TABLES" or not (slash and release and kind and name) \
            or "." not in group or "/" in release or group in BUILTIN_GROUPS:
        return ""
    return resource_name(target)


def render_fixed_check(old, new, renders, texts, fixed, found, why, uncovered, detail):
    static = [f for f in found if f["kind"] == 3]
    found[:] = [f for f in found if f["kind"] != 3]
    why[3] = set()
    if fixed is None:
        why[3].add("no field comparison given")
        return
    try:
        result = fixed(renders)
    except Exception as err:
        why[3].add("field comparison refused: %s" % clean(err)[:120])
        return
    for part in sorted(set(result) - RESULT_PARTS):
        why[3].add("field comparison has an unknown part: %s" % re.sub("[;,]", "?", clean(part))[:60])
    uncovered["custom resource"].update(resource_name(t) for t in result.get("NotCovered") or [])
    looked, templates, untraced, empty, missing = lookup_scope(old, new, renders, texts)
    for title, labels in (("rendered no object", empty), ("did not render a workload it holds", missing)):
        if labels:
            why[3].add("a template that can reach a lookup %s: %s" % (title, listed(" ".join(sorted(labels)))))
    aside = {resource_name({"APIVersion": v, "Kind": k, "Name": n, "Namespace": s}): "lookup"
             for v, k, n, s in looked if is_workload(v, k)}
    if untraced:
        why[3].add("a template reads the live cluster (lookup), not traced: %s" % listed(" and ".join(untraced)))
    else:
        uncovered["lookup template"].update(
            listed(name) + " (%s)" % (" + ".join(sorted(objects)) or "no object rendered")
            for name, objects in templates.items())
    for hit in result.get("Findings") or []:
        target = hit["Object"]
        unsure = bool(untraced) or identity(target) in looked
        found.append(finding(
            3, "%s %s" % (target["Kind"], hit["Path"]), "finding" if unsure else "BLOCKED",
            "%s %s" % (target["Kind"], target["Name"]),
            "render:%s" % os.path.basename(renders["new"]), hit["New"]["Line"],
            "old render line %s; refused by %s:%s%s" % (
                hit["Old"]["Line"], hit["Evidence"]["File"], hit["Evidence"]["Line"],
                "; a lookup can affect this object" if unsure else "")))
    gaps, streams, named = [], {}, set(looked)
    for gap in result.get("NotChecked") or []:
        if gap["Reason"] != "DOCUMENT_NOT_READ":
            gaps.append(gap)
            continue
        target, version, mark, bad = unread_object(gap, renders, texts, streams)
        row = {"side": gap.get("Side"), "document": gap.get("Document"), "mark": mark, "outcome": bad}
        detail["unread"].append(row)
        if not bad:
            row["object"] = resource_name(target)
            was, again, now = (written(documents, target) for documents in texts[:3])
            if max(len(was), len(again), len(now)) > 1:
                bad = row["outcome"] = "written twice"
        if bad:
            why[3].add("not compared: DOCUMENT_NOT_READ, %s" % bad)
            continue
        named.add(identity(target))
        if len(was) == len(again) == len(now) == 1 and same(was[0], again[0]) and same(was[0], now[0]):
            row["outcome"] = "unchanged"
        elif identity(target) in looked:
            row["outcome"] = "lookup"
        else:
            row["outcome"] = "not covered"
            uncovered["custom resource" if is_custom(version) else "unread document"].add(row["object"])
            if is_workload(version, target["Kind"]):
                aside[row["object"]] = "unread document"
    for gap in gaps:
        if identity(gap.get("Object") or {}) in named or unchanged(texts, gap):
            continue
        if custom_resource(gap):
            uncovered["custom resource"].add(custom_resource(gap))
        else:
            why[3].add("not compared: %s" % gap["Reason"])
    detail["checked"] = sum(identity(t) not in looked for t in result.get("Checked") or [])
    if aside:
        # A workload set aside is the check not done; what the templates alone show is kept.
        found += static
        why[3].add("%s; the other %d objects compared" % (
            ", ".join("%s not compared (%s)" % row for row in sorted(aside.items())), detail["checked"]))


def user_values_check(old, new, renders, old_refs, found, why):
    """Check 1 over the keys the user sets, instead of the chart's defaults."""
    found[:] = [f for f in found if f["kind"] != 1]
    why[1] = {r for r in why[1] if r == "dependency chart missing from the package"}
    values = chartread.load_values(renders["values"], required=True)
    lines = key_lines(renders["values"])
    new_refs = chartread.scope_refs(new.charts)
    scopes = ({c.prefix for c in old.charts}, {c.prefix for c in new.charts})
    gone = []
    for key in chartread.paths(values):
        before = chartread.read_reason(key, old_refs, scopes[0])
        after = chartread.read_reason(key, new_refs, scopes[1])
        if before is None or after == "direct":
            continue  # never read before, or still read by name
        if after is None:
            gone.append(key)
        elif after != before:
            why[1].add("maybe-read keys")
    for key in shorten(set(gone)):
        found.append(finding(1, "gone key", "finding", chartread.dotted(key), "values:user", lines.get(key, 1),
                             "old chart read: yes; new: no"))


def apply_renders(old, new, renders, fixed, old_refs, found, why, uncovered, detail):
    errors = renders.get("error")
    if renders.get("user_values"):
        if renders.get("values"):
            user_values_check(old, new, renders, old_refs, found, why)
        else:
            why[1].add("user values file not given")
        found[:] = [f for f in found if f["kind"] != 2]
        why[2] = set()
    if errors or not all(renders.get(k) for k in ("old", "again", "new")):
        for number in (3, 4, 6):
            why[number].add("render failed or missing")
        if renders.get("user_values"):
            text = ""
            if errors:
                with open(errors, encoding="utf-8", errors="replace") as handle:
                    text = handle.read(4096)
            if renders.get("old") and "meet the specifications of the schema" in text:
                found.append(finding(2, "new chart refuses the values", "BLOCKED", "user values", "render:new.err", 1,
                                     "the old version renders them; the new schema does not admit them"))
            else:
                why[2].add("render failed or missing")
        return
    old_docs, bad_old = read_render(renders["old"])
    again_docs, bad_again = read_render(renders["again"])
    new_docs, bad_new = read_render(renders["new"])
    texts = (old_docs, again_docs, new_docs, bad_old + bad_again + bad_new)
    render_fixed_check(old, new, renders, texts, fixed, found, why, uncovered, detail)
    render_definitions_check(old, new, renders, texts, found, why)
    render_removed_check(renders, texts, found, why)


# ---- one step (files) --------------------------------------------------------


def assess(old_dir, new_dir, renders=None, fixed=None, detail=None):
    """(findings, {check: (state, reason)}); detail, when given, is filled with what check 3 set aside."""
    found, why, uncovered = [], {k: set() for k in CHECKS}, {k: set() for k in CLASSES}
    detail = {} if detail is None else detail
    detail.update(unread=[], checked=0, uncovered=uncovered)
    with tempfile.TemporaryDirectory() as scratch:
        old, new = Package(old_dir, scratch), Package(new_dir, scratch)
        if old.missing or new.missing:
            for number in (1, 2, 3, 4, 6):
                why[number].add("dependency chart missing from the package")
        old_refs = check_values(old, new, found, why)
        check_schema(old, new, old_refs, found, why)
        check_immutable(old, new, found, why)
        check_definitions(old, new, found, why)
        check_kube(old, new, found, why)
        check_removed(old, new, found, why)
        was, now = chart_meta(old).get("appVersion"), chart_meta(new).get("appVersion")
        if was != now:
            with open(os.path.join(new.root, "Chart.yaml"), encoding="utf-8", errors="replace") as handle:
                line = line_of(handle.read().split("\n"), r"^appVersion:")
            found.append(finding(7, "appVersion", "info", "%s -> %s" % (was, now), "new:Chart.yaml", line))
        if renders is not None:
            apply_renders(old, new, renders, fixed, old_refs, found, why, uncovered, detail)
    states = {}
    for number in CHECKS:
        if why[number]:
            states[number] = ("not-done", "; ".join(sorted(why[number])))
        elif any(f["kind"] == number and f["answer"] not in ("needs-render", "guarded") for f in found):
            states[number] = ("done-found", "")
        else:
            states[number] = ("done-nothing", "")
    # Named in the line of check 3; they do not change its state.
    for title in CLASSES:
        if uncovered[title]:
            state, reason = states[3]
            line = "%s%s %s" % (NOT_COVERED, title, ", ".join(sorted(uncovered[title])))
            states[3] = (state, "; ".join(filter(None, [reason, line])))
    return found, states


def compare(old_dir, new_dir):
    return assess(old_dir, new_dir)[0]


# ---- a directory of steps ----------------------------------------------------

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def clean(value):
    return " ".join(str(value).split())


def table(path, columns, rows):
    with open(path, "w", encoding="utf-8") as out:
        out.write("\t".join(columns) + "\n")
        for row in rows:
            out.write("\t".join(clean(row.get(c, "")) for c in columns) + "\n")


def package_dir(path, scratch):
    """The chart directory of one side: an unpacked chart, or one archive."""
    if os.path.isfile(os.path.join(path, "Chart.yaml")):
        return path
    names = sorted(os.listdir(path)) if os.path.isdir(path) else []
    archives = [n for n in names if n.endswith((".tgz", ".tar.gz"))]
    if len(archives) != 1:
        raise Refused("a side is not one chart archive")
    dest = tempfile.mkdtemp(dir=scratch)
    with open(os.path.join(path, archives[0]), "rb") as handle:
        tops = chartread.unpack(handle.read(), dest, [chartread.MAX_UNPACKED, chartread.MAX_MEMBERS])
    if len(tops) != 1:
        raise Refused("chart archive has not exactly one top directory")
    return os.path.join(dest, tops.pop())


def renders_of(path, minor):
    """The renders in one step's directory; None when there is no directory."""
    if not path or not os.path.isdir(path):
        return None
    out = {"minor": minor, "user_values": False}
    for key, name in (("old", "old-1.yaml"), ("again", "old-2.yaml"), ("new", "new.yaml"),
                      ("error", "new.error.txt"), ("values", "values.yaml")):
        full = os.path.join(path, name)
        if os.path.isfile(full):
            out[key] = full
    out["user_values"] = "values" in out
    return out


def field_comparer(binary):
    def compare_fields(renders):
        done = subprocess.run([binary, renders["old"], renders["again"], renders["new"], renders["minor"]],
                              capture_output=True, timeout=120, env={})
        if done.returncode:
            raise Refused(done.stderr.decode("utf-8", "replace")[:200] or "exit %d" % done.returncode)
        return json.loads(done.stdout)

    return compare_fields


def group_column(path):
    """{step name: group} from a tab separated list with step and source columns."""
    out = {}
    if path:
        with open(path, encoding="utf-8") as handle:
            rows = [line.rstrip("\n").split("\t") for line in handle]
        if not rows or "step" not in rows[0] or "source" not in rows[0]:
            raise Refused("index has not the columns step and source")
        step, source = rows[0].index("step"), rows[0].index("source")
        for row in rows[1:]:
            if len(row) > max(step, source):
                out[row[step]] = row[source]
    return out


def run(steps, out, renders=None, minor="1.34", fixed=None, groups=None, refused=None, apart=()):
    findings, statuses, apart_objects, unread = [], [], [], []
    for name in sorted(os.listdir(steps)):
        if not NAME.fullmatch(name) or not os.path.isdir(os.path.join(steps, name)):
            continue
        given = renders_of(os.path.join(renders, name) if renders else None, minor)
        status = {"step": name, "group": (groups or {}).get(name, "all"),
                  "render": "%s values, %s" % ("given" if given["user_values"] else "default", minor)
                  if given else "not rendered"}
        statuses.append(status)
        detail = {}
        try:
            if name in (refused or {}):
                raise Refused(refused[name])
            with tempfile.TemporaryDirectory() as scratch:
                found, states = assess(package_dir(os.path.join(steps, name, "old"), scratch),
                                       package_dir(os.path.join(steps, name, "new"), scratch), given, fixed, detail)
        except Exception as err:  # one bad input must not stop the run
            reason = "chart refused: %s: %s" % (type(err).__name__, clean(err)[:160])
            found, states = [], {k: ("not-done", reason) for k in CHECKS}
            status["refused"] = reason
        for check, (state, why) in states.items():
            status["c%d" % check], status["why%d" % check] = state, why
        status["c3checked"] = detail.get("checked", 0)
        apart_objects += [{"step": name, "class": title, "name": entry}
                          for title, entries in detail.get("uncovered", {}).items() for entry in sorted(entries)]
        unread += [dict(row, step=name) for row in detail.get("unread", [])]
        findings += [dict(f, step=name, group=status["group"]) for f in found]
        print(name, " ".join("%d=%s" % (k, v[0]) for k, v in states.items()), status.get("refused", ""),
              flush=True)
    table(os.path.join(out, "FINDINGS.tsv"),
          ["step", "group", "kind", "sub", "answer", "subject", "file", "line", "note"], findings)
    table(os.path.join(out, "STATUS.tsv"),
          ["step", "group", "render", "refused"] + [x for k in CHECKS for x in ("c%d" % k, "why%d" % k)]
          + ["c3checked"], statuses)
    table(os.path.join(out, "NOTCOVERED.tsv"), ["step", "class", "name"], apart_objects)
    table(os.path.join(out, "UNREAD.tsv"), ["step", "side", "document", "mark", "outcome", "object"], unread)
    text = summarize(statuses, findings, apart)
    with open(os.path.join(out, "summary.txt"), "w", encoding="utf-8") as handle:
        handle.write(text)
    print(text)


def component(step):
    return re.sub(r"^\d+-", "", step)


def summarize(statuses, findings, apart=()):
    real = [f for f in findings if f["kind"] != 7 and f["answer"] in ("BLOCKED", "finding")]
    with_finding = {f["step"] for f in real}
    groups = []
    for name in sorted({s["group"] for s in statuses}):
        members = [s for s in statuses if s["group"] == name]
        groups.append((name, members))
        if apart and any(component(s["step"]) in apart for s in members):
            groups.append((name + " without " + ",".join(apart),
                           [s for s in members if component(s["step"]) not in apart]))
    lines = []

    def named(chosen):
        return "%d [%s]" % (len(chosen), " ".join(s["step"].split("-")[0] for s in chosen))

    for title, group in groups:
        ids = {s["step"] for s in group}
        lines.append("== %s: %d steps" % (title, len(group)))
        for label_, wanted in (("all seven done", list(CHECKS)), ("six done, check 3 named as not checked",
                                                                  [k for k in CHECKS if k != 3])):
            done = [s for s in group if all(s["c%d" % k] != "not-done" for k in wanted)]
            lines.append("%s: %s; with a finding %s" % (
                label_, named(done), named([s for s in done if s["step"] in with_finding])))
        lines.append("with a finding: " + named([s for s in group if s["step"] in with_finding]))
        lines.append("with a BLOCKED finding: " + named(
            [s for s in group if any(f["step"] == s["step"] and f["answer"] == "BLOCKED" for f in real)]))
        lines.append("refused charts: " + named([s for s in group if s.get("refused")]))
        for check, name in CHECKS.items():
            rows = [f for f in findings if f["kind"] == check and f["step"] in ids]
            answers, reasons = {}, {}
            for f in rows:
                answers[f["answer"]] = answers.get(f["answer"], 0) + 1
            for s in group:
                if s["c%d" % check] == "not-done":
                    for reason in s["why%d" % check].split("; "):
                        if reason.startswith((NOT_COVERED, "the other ")):
                            continue
                        if " not compared (" in reason:
                            reason = "a built-in workload or Service not compared"
                        elif reason.startswith("a template that can reach a lookup"):
                            reason = reason.split(": ")[0]
                        reasons[reason] = reasons.get(reason, 0) + 1
            lines.append("check %d %s: done-found %d, done-nothing %d, not done %d; rows %s in %d steps; %s" % (
                check, name, sum(s["c%d" % check] == "done-found" for s in group),
                sum(s["c%d" % check] == "done-nothing" for s in group),
                sum(s["c%d" % check] == "not-done" for s in group),
                " ".join("%s=%d" % x for x in sorted(answers.items())) or "0", len({f["step"] for f in rows}),
                ", ".join("%s=%d" % x for x in sorted(reasons.items(), key=lambda x: -x[1]))))
            for title in CLASSES:
                start = NOT_COVERED + title + " "
                named_ = [part[len(start):].split(", ") for s in group
                          for part in s["why%d" % check].split("; ") if part.startswith(start)]
                if named_:
                    lines[-1] += "; not covered, %s: %d in %d steps" % (
                        title, sum(map(len, named_)), len(named_))
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("steps", help="directory of <step>/{old,new}/ (chart directory or one archive)")
    parser.add_argument("out", help="output directory")
    parser.add_argument("--renders", help="directory of <step>/{old-1,old-2,new}.yaml")
    parser.add_argument("--kube", default="1.34", help="Kubernetes minor the renders were made for")
    parser.add_argument("--fixedfields", help="built comparer of fields that may not change")
    parser.add_argument("--index", help="tab separated file with step and source columns, to group the counts")
    parser.add_argument("--refuse", action="append", default=[], metavar="STEP=REASON")
    parser.add_argument("--apart", default="", help="chart names to also leave out of each group, comma separated")
    args = parser.parse_args()
    if not re.fullmatch(r"1\.\d\d", args.kube):
        raise SystemExit("unknown Kubernetes minor")
    os.makedirs(args.out, exist_ok=True)
    run(args.steps, args.out, args.renders, args.kube,
        field_comparer(os.path.abspath(args.fixedfields)) if args.fixedfields else None,
        group_column(args.index), dict(x.split("=", 1) for x in args.refuse),
        tuple(x for x in args.apart.split(",") if x))


if __name__ == "__main__":
    main()


