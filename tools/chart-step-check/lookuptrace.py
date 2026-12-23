# SPDX-License-Identifier: AGPL-3.0-only
"""Which template files of a chart can be affected by a `lookup`.

The answer is an over-approximation from the text: a file is named when it, a
helper it calls (through any number of helpers), a file it includes, a name
built at run time or a string it evaluates can reach a lookup. When the result
of a lookup may move to other templates through shared values, or the text
cannot be followed, no answer is given. Nothing is rendered or run.

Limit: a template that builds the words `lookup` or `include` from pieces is
not traced.
"""

import os
import re

import yaml

ACTION = re.compile(r'\{\{((?:"(?:\\.|[^"\\\n])*"|`[^`]*`|/\*.*?\*/|[^"`}/]|\}(?!\})|/(?!\*))*)\}\}', re.S)
LITERAL = re.compile(r'"(?:\\.|[^"\\\n])*"|`[^`]*`|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/', re.S)
WORD = r"(?<![.\w$])(?:%s)(?![\w])"
LOOKUP = re.compile(WORD % "lookup")
TPL = re.compile(WORD % "tpl")
# A change of a map that may be shared; a fresh map as the target is not one.
MUTATOR = re.compile(WORD % "set|unset|merge|mergeOverwrite|mustMerge|mustMergeOverwrite"
                     + r"(?!\s*\(\s*(?:dict|deepCopy)\b)")
BUILDER = re.compile(WORD % "printf|print|cat|replace|b64dec|join|nospace|repeat|substr")
CALL = re.compile(r"(?<![.\w$])(include|template|block)(?![\w])\s*")
BY_PATH = re.compile(r"\(\s*(?:print\s+\$?\.Template\.BasePath\s+§(\d+)|"
                     r"printf\s+§(\d+)\s+\$?\.Template\.BasePath)\s*\)")
BY_NAME = re.compile(r"§(\d+)")
SUSPECT = re.compile(WORD % "lookup|include|template|tpl")
MAX_FILE = 4 * 1024 * 1024
MAX_STRINGS = 20000


class Unit:
    """One define, one template file outside its defines, or one string."""

    def __init__(self):
        self.lookup = self.dynamic = self.tpl = self.built = self.mutator = False
        self.defines, self.paths = set(), set()


class Trace:
    def __init__(self):
        self.files, self.defines, self.strings = {}, {}, []
        self.problems = set()
        self.queue = []

    # ---- reading ---------------------------------------------------------

    def read(self, text, unit, in_string=False):
        """Adds what the actions of text do to unit, or to the define they are in."""
        current, stack, last, left = unit, [], 0, []
        for match in ACTION.finditer(text):
            left.append(text[last:match.start()])
            last = match.end()
            body = match.group(1).strip("- \t\r\n")
            if body.startswith("/*") or not body:
                continue
            literals = []

            def keep(found):
                if found.group(0).startswith("/*"):
                    return " "
                literals.append(found.group(0)[1:-1])
                return "§%d" % (len(literals) - 1)

            code = LITERAL.sub(keep, body)
            word = code.split(None, 1)[0] if code.split() else ""
            if word in ("define", "block"):
                name = literals[0] if literals else ""
                if word == "block":
                    current.defines.add(name)
                stack.append((word, current))
                current = self.defines.setdefault(name, Unit())
            elif word in ("if", "with", "range"):
                stack.append((word, None))
            elif word == "end":
                if not stack:
                    self.problems.add("a template does not balance")
                    continue
                kind, before = stack.pop()
                if kind in ("define", "block"):
                    current = before
            if word not in ("define", "block"):
                self.action(code, literals, current)
            for literal in literals:
                if "{{" in literal and SUSPECT.search(literal):
                    self.queue.append(literal.replace('\\"', '"'))
        left.append(text[last:])
        # A string may quote braces; a template action left unread may not.
        if not in_string and any(SUSPECT.search(piece)
                                 for piece in re.findall(r"\{\{(?:(?!\}\})[^\x00])*", "\x00".join(left))):
            self.problems.add("a template action is not understood")

    def action(self, code, literals, unit):
        unit.lookup |= bool(LOOKUP.search(code))
        unit.mutator |= bool(MUTATOR.search(code))
        if TPL.search(code):
            unit.tpl = True
            unit.built |= bool(BUILDER.search(code))
        for call in CALL.finditer(code):
            rest = code[call.end():]
            path, name = BY_PATH.match(rest), BY_NAME.match(rest)
            if path:
                unit.paths.add(literals[int(path.group(1) or path.group(2))].replace("%s", "", 1).lstrip("/"))
            elif name:
                unit.defines.add(literals[int(name.group(1))])
            else:
                unit.dynamic = True

    def string(self, text):
        if "{{" not in text:
            return
        if len(self.strings) >= MAX_STRINGS:
            self.problems.add("too many strings with actions")
            return
        unit = Unit()
        self.strings.append(unit)
        self.read(text, unit, in_string=True)

    def values(self, node, depth=0):
        if depth > 40:
            self.problems.add("values too deep")
        elif isinstance(node, str):
            self.string(node)
        elif isinstance(node, dict):
            for key, child in node.items():
                self.values(key, depth + 1)
                self.values(child, depth + 1)
        elif isinstance(node, list):
            for child in node:
                self.values(child, depth + 1)

    def text_of(self, path):
        try:
            if os.path.getsize(path) > MAX_FILE:
                self.problems.add("a chart file is too large to read")
                return ""
            with open(path, "rb") as handle:
                return handle.read().decode("utf-8", "replace").replace("\r\n", "\n")
        except OSError:
            self.problems.add("a chart file cannot be read")
            return ""

    def chart(self, root, label_prefix, library):
        for folder, dirs, files in os.walk(root):
            dirs.sort()
            inside = os.path.relpath(folder, root).split(os.sep)[0]
            if folder == root:
                dirs[:] = [d for d in dirs if d not in ("charts", "crds")]
            for name in sorted(files):
                path = os.path.join(folder, name)
                if inside == "templates":
                    label = label_prefix + os.path.relpath(path, root)
                    unit = self.files[label] = Unit()
                    unit.rendered = not library and not name.startswith("_") and name != "NOTES.txt"
                    self.read(self.text_of(path), unit)
                elif name not in ("README.md", "Chart.yaml", "values.yaml", "values.schema.json"):
                    self.string(self.text_of(path))

    # ---- following -------------------------------------------------------

    def called(self, unit):
        """The units this one calls by a literal name or path."""
        out = [self.defines[n] for n in unit.defines if n in self.defines]
        for path in unit.paths:
            suffix = "templates/" + path
            out += [u for label, u in self.files.items() if label == suffix or label.endswith("/" + suffix)]
        return out

    def affected(self):
        """(labels of rendered files a lookup can reach, why they cannot be named or "")."""
        while self.queue:
            self.string(self.queue.pop())
        units = list(self.files.values()) + list(self.defines.values()) + self.strings
        if not any(u.lookup for u in units):
            # Nothing to follow; an unread part may still hide one.
            return set(), " and ".join(sorted(self.problems))
        if self.problems:
            return set(), " and ".join(sorted(self.problems))
        reach = {u for u in units if u.lookup or u.dynamic}
        while True:
            strings = any(u in reach for u in self.strings)
            more = {u for u in units if u not in reach and (
                any(c in reach for c in self.called(u)) or u.tpl and (u.built or strings))}
            if not more:
                break
            reach |= more
        # What a reaching unit calls may receive the looked up value.
        near, todo = set(), list(reach)
        while todo:
            unit = todo.pop()
            if unit in near:
                continue
            near.add(unit)
            todo += self.called(unit)
            if unit.dynamic:
                todo += list(self.defines.values())
            if unit.tpl:
                todo += [u for u in self.strings if u in reach]
        if any(u.mutator for u in near):
            return set(), "shared values are changed where a looked up value can be"
        return {label for label, u in self.files.items() if u.rendered and u in reach}, ""


def affected(charts, user_values=None):
    """(affected file labels, all template file labels, why not or "") for one package.

    charts: (root, label prefix, is a library, default values) of each of its charts.
    """
    trace = Trace()
    for root, prefix, library, values in charts:
        trace.chart(root, prefix, library)
        trace.values(values)
    if user_values:
        try:
            with open(user_values, "rb") as handle:
                trace.values(yaml.load(handle.read(MAX_FILE), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)))
        except (OSError, yaml.YAMLError, ValueError, RecursionError):
            trace.problems.add("the values file cannot be read")
    labels, why = trace.affected()
    return labels, set(trace.files), why
