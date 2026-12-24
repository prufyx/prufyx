"""The records "seen on a test cluster": from fixture databases of the kind lane. No cluster and no network."""
# SPDX-License-Identifier: AGPL-3.0-only
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

import kind_lane
import kind_seen
import kind_seen_record as rec

HERE = Path(__file__).resolve().parent
RULES = HERE.parents[1] / "cli/internal/cncfcheck/data/rules.json"
FROM, TO = "sha256:" + "a" * 64, "sha256:" + "b" * 64
COMMIT = "c" * 40
SCRIPT = b"#!/bin/sh\nv1.35.8@" + b"d" * 64 + b"\n"
LANE = hashlib.sha256(SCRIPT).hexdigest()
HELM = "helm upgrade demo /home/x/to.tgz --namespace demo"
OURS = "kubectl apply --server-side --force-conflicts -f /home/x/new-crds.yaml"
STORED = ('CustomResourceDefinition.apiextensions.k8s.io "%s" is invalid: status.storedVersions[0]: Invalid value: '
          '"v1beta2": missing from spec.versions; v1beta2 was previously a storage version, and must remain in '
          'spec.versions until a storage migration ensures no data remains persisted in v1beta2')
REFUSED = ["Error from server (Invalid): " + STORED % name for name in ("kafkas.kafka.example.io",
                                                                         "users.kafka.example.io")]
CLOSED_MEMBERS = ("result", "message", "appliesWhen", "stepScript", "key")


def verdict_of(lines):
    return ("no object tested; the old release's controller still ready; no served version removed; upgrade refused: "
            + " ".join(" ".join(lines).split()))[:300]


def a_step(**change):
    return dict({"id": "chart.demo", "project": "demo", "repo": "github.com/example/demo", "answer": "unknown",
                 "from": {"line": "1.0", "releases": ["1.0.0"]}, "to": {"line": "2.0", "releases": ["2.0.0"]},
                 "chart": {"repository": "https://charts.example.test", "name": "demo", "from": "1.0.0",
                           "to": "2.0.0"}}, **change)


def an_entry(**change):
    ends = {side: {"chartRepository": "https://charts.example.test", "chartName": "demo", "chartVersion": version,
                   "appVersion": version, "chartSha256": digest}
            for side, version, digest in (("from", "1.0.0", FROM), ("to", "2.0.0", TO))}
    return dict({"id": "chart.demo", "line": "1.35", "namespace": "demo", "release": "demo"}, **ends, **change)


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.step, self.entry, self.number = a_step(), an_entry(), 0

    def key(self):
        return kind_lane.key_of(self.step, self.entry, (FROM, TO), LANE)

    def run_of(self, result="observed-ok", reason="no object tested; controller ready; no served version removed",
               log=(), key=None, pods="ran", command=HELM, images=None, **change):
        """A row of the runs table, with its logs on disk."""
        self.number += 1
        run = self.tmp / "out" / "steps" / self.step["id"] / str(self.number)
        (run / "run").mkdir(parents=True)
        word = {"could-not-run": "could not run", "pull-failed": "pull failed"}.get(result, result)
        (run / "queue.log").write_text("run %d\nverdict: %s%s\n" % (self.number, word,
                                                                   " (%s)" % reason if reason else ""))
        if pods in ("ran", "none"):
            (run / "run" / "pods").write_text(pods + "\n")
        if images:
            (run / "run" / "images").write_text("".join(one + "\n" for one in images))
        (run / "run" / "run.log").write_text("\n".join(
            [command, *log, "kubectl get crd -o json", "run %d" % self.number]) + "\n")
        (run / "run" / "fetched.txt").write_text("fetched from %s a\nfetched to %s b\n" % (FROM, TO))
        finished = "2026-12-24T%02d:00:00Z" % self.number
        record = {"versions": {"from": "1.0.0", "to": "2.0.0"}, "objects": 0, "pods": pods, "cluster": "alone",
                  "started": "2026-12-24T%02d:00:00Z" % (self.number - 1), "definitionsRead": "package"}
        return dict({"step": self.step["id"], "key": key or self.key(), "result": result, "reason": reason,
                     "reason_type": "", "from_digest": FROM, "to_digest": TO, "lane": LANE, "finished": finished, "ran": 1,
                     "log": str(run / "queue.log"), "record": json.dumps(record)}, **change)

    def refused(self, lines=REFUSED, **change):
        return self.run_of("observed-failed", verdict_of(lines), log=lines, **change)

    def records(self, rows, machine="lane-1"):
        plan = types.SimpleNamespace(steps={self.step["id"]: self.step}, entries={self.step["id"]: self.entry},
                                     script=SCRIPT, lane=LANE)
        where = (machine, hashlib.sha256(machine.encode()).hexdigest(), self.tmp / "out")
        return kind_seen.records_of(plan, {self.step["id"]: rows}, {}, where, COMMIT)

    def one(self, rows, **more):
        made, left = self.records(rows, **more)
        self.assertEqual((len(made), dict(left)), (1, {}))
        return made[0]

    def none(self, rows, why):
        made, left = self.records(rows)
        self.assertEqual((made, dict(left)), ([], {why: 1}))

    def disputed(self, rows):
        one = self.one(rows)
        self.assertEqual([one[k] for k in ("status", "object") + CLOSED_MEMBERS],
                         ["disputed", []] + [None] * len(CLOSED_MEMBERS))
        return one


class Results(Fixture):
    def test_runs_of_one_machine_are_one_run(self):
        first = self.one([self.run_of()])
        self.assertEqual((first["result"], first["status"], first["message"], first["kubernetes"], first["values"]),
                         ("install-ok", "one-run", None, "1.35.8", "default"))
        both = self.one([self.run_of(), self.run_of()])
        self.assertEqual((both["status"], len(both["proof"])), ("one-run", 2))
        self.assertIsNone(both["action"])

    def test_the_same_state_gives_the_same_bytes(self):
        rows = [self.run_of(), self.run_of()]
        self.assertEqual(rec.encode(self.one(rows)), rec.encode(self.one(rows)))

    def test_a_refusal_has_the_servers_words_from_the_log(self):
        one = self.one([self.refused(), self.refused()])
        self.assertEqual(one["result"], "apply-refused")
        self.assertEqual(one["message"], 'CustomResourceDefinition "kafkas.kafka.example.io" is invalid: '
                         'status.storedVersions[0]: Invalid value: "v1beta2": missing from spec.versions')
        self.assertEqual([o["name"] for o in one["object"]], ["kafkas.kafka.example.io", "users.kafka.example.io"])
        self.assertEqual(one["appliesWhen"], {
            "when": "unless", "unless": "stored-versions-lack",
            "definitions": [{"name": "kafkas.kafka.example.io", "version": "v1beta2"},
                            {"name": "users.kafka.example.io", "version": "v1beta2"}]})

    def test_the_other_refusal_forms(self):
        for line in ('Error: UPGRADE FAILED: cannot patch "j" with kind Job: Job.batch "j" is invalid: spec.template: '
                     "Invalid value: x: field is immutable",
                     'Error: UPGRADE FAILED: things.example.io "a" is forbidden: User "u" cannot patch',
                     'Error: UPGRADE FAILED: admission webhook "v.example.io" denied the request: no'):
            self.assertEqual(self.one([self.refused([line])])["result"], "apply-refused", line)

    def test_not_ready(self):
        state = self.one([self.run_of("observed-failed",
                                      "no object tested; controller not ready; no served version removed")])
        self.assertEqual((state["result"], state["message"]), ("not-ready", None))
        lines = ["Error: UPGRADE FAILED: context deadline exceeded"]
        waited = self.one([self.refused(lines)])
        self.assertEqual((waited["result"], waited["message"]), ("not-ready", lines[0]))

    def test_a_documented_step_is_part_of_the_record(self):
        plain = self.one([self.run_of()])
        self.entry = an_entry(definitionsApply={"when": "before", "source": "https://example.test/upgrade"},
                              beforeUpgrade={"source": "https://example.test/upgrade", "groups": []})
        self.step = a_step(variant="with the documented step")
        other = self.one([self.run_of()])
        self.assertEqual(other["definitionsApplied"]["when"], "before")
        self.assertNotEqual(rec.file_name(plain), rec.file_name(other))


class Excluded(Fixture):
    def test_what_a_condition_cannot_say(self):
        self.entry = an_entry(values={"replicas": 2})
        self.none([self.run_of()], "set values")
        self.entry = an_entry(seed=[{"kind": "Thing"}])
        self.none([self.run_of()], "seeded objects")
        self.entry, self.step = an_entry(), a_step(variant="without the documented step")
        self.none([self.refused()], "a variant without the documented step")

    def test_accepted_only_when_every_run_had_pods(self):
        why = "accepted, but not every run saw its pods run"
        for pods in ("none", "unknown", None):
            self.none([self.run_of(), self.run_of(pods=pods)], why)

    def test_a_version_no_longer_served_has_no_kind_in_the_state(self):
        why = "the state does not give the kind of a version no longer served"
        self.none([self.run_of("observed-failed", "no object tested; controller ready; served versions removed: "
                                                  "a.example.io v1")], why)
        self.none([self.run_of("disagree", "served version removed: a.example.io v1")], why)
        self.none([self.run_of("observed-failed", "no object tested; controller not ready; served versions removed: "
                                                  "a.example.io v1")], why)

    def test_the_error_of_a_step_of_ours_is_not_the_charts(self):
        self.entry = an_entry(definitionsApply={"when": "after", "source": "https://example.test/upgrade"})
        self.none([self.refused(command=OURS)], "the server's words are not in the upgrade's own output")
        self.assertEqual(self.one([self.refused()])["result"], "apply-refused")

    def test_a_manifest_is_refused_only_by_its_own_apply(self):
        for side in ("from", "to"):
            end = self.entry[side]
            self.entry[side] = {"manifestUrl": "https://example.test/%s.yaml" % side,
                                "appVersion": end["appVersion"], "manifestSha256": end["chartSha256"]}
        self.step.pop("chart")
        apply = "kubectl apply --server-side --force-conflicts -f /home/x/to.yaml"
        self.assertEqual(self.one([self.refused(command=apply)])["result"], "apply-refused")
        self.none([self.refused(command=OURS)], "the server's words are not in the upgrade's own output")

    def test_nothing_but_a_result_of_the_present_key(self):
        self.none([self.run_of(key="0" * 64)], "no run of the present key")
        self.none([self.run_of(lane="0" * 64)], "no run of the present key")
        for result in ("could-not-run", "pull-failed", "not-attempted"):
            self.none([self.run_of(result, "x")], "no run of the present key saw anything")

    def test_a_rerun_with_no_later_result(self):
        waits = "observed-failed in a shared cluster: x"
        self.none([self.run_of(), self.run_of("rerun", waits)], "waiting to run alone")
        self.none([self.run_of(), self.run_of("rerun", waits), self.run_of("could-not-run", "x")],
                  "waiting to run alone")
        self.one([self.run_of("rerun", waits), self.run_of()])

    def test_runs_that_disagree_stay_as_disputed(self):
        self.disputed([self.run_of(), self.refused()])
        self.disputed([self.run_of(pods="none"), self.refused()])
        other = ['Error from server (Forbidden): things is forbidden']
        self.disputed([self.refused(), self.refused(other)])

    def test_digests_of_the_key(self):
        row = self.run_of(to_digest="sha256:" + "e" * 64)
        self.none([row], "a run fetched other bytes than its key names")

    def test_in_doubt(self):
        row = self.run_of()
        record = json.loads(row["record"])
        del record["definitionsRead"]
        row["record"] = json.dumps(record)
        (Path(row["log"]).parent / "run" / "run.log").write_text("helm show crds /x\n")
        self.none([row], "in doubt")

    def test_failures_this_program_cannot_name(self):
        self.none([self.run_of("observed-failed", "objects kept 0 of 1, lost X/y; controller ready; "
                                                  "no served version removed")],
                  "a failure this program cannot name")
        for line in ("Error: UPGRADE FAILED: pre-upgrade hooks failed: job failed: BackoffLimitExceeded",
                     'Error from server (InternalError): failed calling webhook "x": connection refused',
                     "Error from server (InternalError): Internal error occurred: x is invalid",
                     "Error from server (ServiceUnavailable): x is forbidden",
                     'Error from server (Conflict): Operation cannot be fulfilled on x "y": the object has been '
                     "modified",
                     'Error: UPGRADE FAILED: unable to build: no matches for kind "X" in version "a.io/v1"',
                     'Error: UPGRADE FAILED: things "a" already exists'):
            self.none([self.refused([line])], "a failure that is no known refusal")

    def test_logs_and_digests(self):
        row = self.run_of()
        Path(row["log"]).unlink()
        self.none([row], "a run log is gone or cannot be read")
        row = self.run_of()
        (Path(row["log"]).parent / "run" / "fetched.txt").write_text("fetched from %s a\n" % FROM)
        self.none([row], "the digests of a run are not the ones it fetched")
        self.none([self.run_of("observed-failed", verdict_of(REFUSED), log=["other words"])],
                  "the server's words are not in the upgrade's own output")

    def test_an_object_named_after_the_run_namespace(self):
        line = 'Error: UPGRADE FAILED: Deployment.apps "demo" is invalid: spec.selector: field is immutable'
        self.none([self.refused([line])], "an object name holds something of the run")

    def test_machines_are_a_closed_list(self):
        with self.assertRaises(kind_lane.kq.Refused):
            kind_seen.write(str(self.tmp), "buildbox7", str(self.tmp / "o"), str(self.tmp))


class Words(unittest.TestCase):
    def test_nothing_of_the_run_or_of_a_secret_stays(self):
        said = kind_seen.clean(
            'error: namespaces "x": open /home/pfgate/work/tmp/kind-upgrade.abc/values.json\n in namespace "demo" at '
            "127.0.0.1:4433 by web.demo.svc and api.demo of kind-upgrade-q1 for demo. or demo/x (demo)", ("demo",))
        for gone in ("/home", "pfgate", "kind-upgrade", "127.0.0.1", "demo"):
            self.assertNotIn(gone, said)
        self.assertNotIn("\n", said)
        kept = "things.kafka.demo.io demo-webhook demo.example.io"
        self.assertEqual(kind_seen.clean(kept, ("demo",)), kept)

    def test_secret_values(self):
        for message in ('spec.adminPassword: Invalid value: "hunter2": too short',
                        'Secret "s" is invalid: data.x: Invalid value: "hunter2": bad',
                        "login failed: token=hunter2 was refused",
                        'env {Name:"DB_PASSWORD", Value:"hunter2"} refused',
                        'env {"name":"api_token","value":"hunter2"} refused',
                        "env {value: hunter2, name: clientSecret} refused",
                        'Job "j" is invalid: spec.template: Invalid value: core.PodTemplateSpec{Value:"hunter2"}: '
                        "field is immutable",
                        "see https://user:hunter2@example.test/x",
                        "bad Zm9vYmFyQmF6MTIzNDU2Nzg5MGFiY2RlZkdISg"):
            said = kind_seen.clean(message, ())
            self.assertNotIn("hunter2", said, message)
            self.assertIn("(value)", said, message)
        kept = 'status.storedVersions[0]: Invalid value: "v1beta2": missing from spec.versions'
        self.assertEqual(kind_seen.clean(kept, ("demo",)), kept)
        self.assertEqual(len(kind_seen.clean("a " * 400, ())), 299)


class Reader(Fixture):
    def test_anything_unknown_is_refused(self):
        good = self.one([self.refused()])
        rec.check(good)
        changes = [{"extra": 1}, {"schema": "prufyx.io/kind-seen/v2"}, {"result": "pass"}, {"status": "seen"},
                   {"action": "upgrade first"}, {"message": "x" * 301}, {"message": "two\nlines"},
                   {"message": "open /home/a/b"}, {"message": None}, {"kubernetes": "1.35"},
                   {"from": dict(good["from"], digest="sha256:1")}, {"to": dict(good["to"], version="latest")},
                   {"appliesWhen": {"when": "sometimes"}}, {"seen": "2026-01-01"}, {"proof": []},
                   {"proof": good["proof"] * 2}, {"values": {"a": 1}}, {"objectsCreated": "yes"},
                   {"variant": "without it"}, {"status": "disputed"},
                   {"proof": [dict(good["proof"][0], machine="buildbox7")]}]
        for change in changes:
            with self.assertRaises(rec.Refused, msg=change):
                rec.check(dict(copy.deepcopy(good), **change))
        accepted = self.one([self.run_of()])
        with self.assertRaises(rec.Refused):
            rec.check(dict(accepted, pods="none"))
        unserved = dict(good, result="version-not-served", message=None,
                        object=[{"kind": "CustomResourceDefinition", "name": "a.example.io", "version": "v1"}],
                        appliesWhen={"when": "file-holds", "holds": [{"apiVersion": "example.io/v1", "kind": "A"}]})
        rec.check(unserved)
        with self.assertRaises(rec.Refused):
            rec.check(dict(unserved, appliesWhen={"when": "file-holds", "holds": [{"apiVersion": "example.io/v1"}]}))
        data = rec.encode(good)
        self.assertEqual(rec.decode(data), good)
        for bad in (b"[]", b"{", data.replace(b'"action": null', b'"action": null, "action": null'),
                    b" " * (rec.FILE_MAX + 1)):
            with self.assertRaises(rec.Refused):
                rec.decode(bad)


class Findings(Fixture):
    """What must never come out, or never be claimed."""

    def gone(self, messages):
        for message in messages:
            said = kind_seen.clean(message, ())
            self.assertNotIn("hunter2", said, message)

    def test_names_of_keys_and_certificates(self):
        self.gone(["bad accessKey=hunter2", 'env {Name:"ENCRYPTION_KEY",Value:"hunter2"} refused',
                   'tls.certificate: "hunter2" refused', "cert=hunter2", "ssh_key: hunter2", "key=hunter2",
                   "--client-cert hunter2"])

    def test_json_headers_and_any_userinfo(self):
        self.gone(['{"password":"hunter2"}', '{\\"token\\":\\"hunter2\\"}', "Authorization: Bearer hunter2",
                   "dial redis://u:hunter2@cache:6379", "dial amqp://:hunter2@q", "password: correct hunter2"])
        good = self.one([self.refused()])
        for message in ("x accessKey=hunter2", '{"password":"hunter2"}', "Authorization: Bearer hunter2"):
            with self.assertRaises(rec.Refused, msg=message):
                rec.check(dict(good, message=message))

    def test_free_text_of_the_run_is_not_published(self):
        line = 'Error: UPGRADE FAILED: admission webhook "v.example.io" denied the request: the database is hunter2'
        one = self.one([self.refused([line])])
        self.assertNotIn("hunter2", json.dumps(one))
        with self.assertRaises(rec.Refused):
            rec.check(dict(one, message="the database is hunter2"))

    def test_a_refusal_or_a_wait_beside_an_accepted_run(self):
        for reason in ("upgrade apply refused: x", "the release is not ready after the upgrade",
                       "could-not-run in a shared cluster: upgrade apply refused: x"):
            result = "rerun" if "shared" in reason else "could-not-run"
            self.disputed([self.run_of(result, reason), self.run_of()])

    def test_one_state_is_not_two_machines(self):
        made = rec.merge([self.one([self.run_of()]), self.one([self.run_of()], machine="lane-2")])[0]
        self.assertEqual([r["status"] for r in made], ["one-run"])

    def test_a_log_outside_the_state(self):
        for change in ("moved", "linked"):
            row = self.run_of()
            run, away = Path(row["log"]).parent, self.tmp / ("away-" + change)
            run.rename(away)
            if change == "linked":
                run.symlink_to(away)
            else:
                row["log"] = str(away / "queue.log")
            made, _ = self.records([row])
            self.assertEqual(made, [], change)

    def test_the_result_and_the_pods_are_the_runs_own(self):
        row = self.run_of()
        Path(row["log"]).write_text("verdict: could not run (x)\n")
        self.assertEqual(self.records([row])[0], [])
        row = self.run_of()
        (Path(row["log"]).parent / "run" / "pods").write_text("none\n")
        self.assertEqual(self.records([row])[0], [])

    def test_no_digest_of_a_log_that_held_a_secret(self):
        row = self.run_of(log=["password=hunter2"])
        one = self.one([row])
        self.assertEqual([(p["runLog"], p["verdictLog"]) for p in one["proof"]], [(None, None)])


IMAGE, OTHER_IMAGE = "sha256:" + "1" * 64, "sha256:" + "2" * 64


class Forms(Fixture):
    def message(self, line):
        return self.one([self.refused([line])])["message"]

    def test_the_known_forms_are_built_from_checked_fields(self):
        self.assertEqual(self.message('Error: UPGRADE FAILED: cannot patch "j" with kind Job: Job.batch "j" is invalid: '
                                      'spec.template: Invalid value: core.PodTemplateSpec{Value:"hunter2"}: field is '
                                      "immutable"), 'Job "j" is invalid: spec.template: field is immutable')
        sts = ("spec: Forbidden: updates to statefulset spec for fields other than 'replicas', 'template', and "
               "'updateStrategy' are forbidden")
        self.assertEqual(self.message('Error from server (Invalid): StatefulSet.apps "db" is invalid: ' + sts),
                         'StatefulSet "db" is invalid: ' + sts)

    def test_anything_else_is_our_sentence(self):
        said = "; the server's words are of no known Kubernetes form"
        self.assertEqual(self.message('Error from server (Forbidden): Deployment.apps "a" is forbidden: hunter2'),
                         'the upgrade of Deployment "a" was refused' + said)
        self.assertEqual(self.message('Error: UPGRADE FAILED: admission webhook "v" denied the request: Secret "hunter2" '
                                      "is invalid"), "the upgrade was refused" + said)
        self.assertEqual(self.message('Error from server (Invalid): Secret "s" is invalid: data.tlsKey: field is '
                                      "immutable"), 'the upgrade of Secret "s" was refused' + said)

    def test_stored_versions_of_an_unknown_form_give_nothing(self):
        line = "Error: UPGRADE FAILED: x is invalid: status.storedVersions is odd"
        self.none([self.refused([line])], "a refusal for stored versions of an unknown form")

    def test_the_filter_is_stable(self):
        for text in ('{"password":"hunter2"}', "Authorization: Bearer hunter2", "a redis://u:p@h@cache b",
                     "password: correct hunter2", "--token hunter2 x", "key=hunter2; cert: x"):
            once = rec.mask(text)
            self.assertEqual(rec.mask(once), once, text)


class Merge(Fixture):
    def seen_by(self, machine, images=(IMAGE,), **more):
        return self.one([self.run_of(images=images, **more)], machine=machine)

    def status(self, first, second):
        return [r["status"] for r in rec.merge([first, second])[0]]

    def test_a_second_machine_makes_it_seen(self):
        first, second = self.seen_by("lane-1"), self.seen_by("lane-2")
        made, left = rec.merge([first, second])
        self.assertEqual((len(made), left, made[0]["status"]), (1, [], "seen"))
        self.assertEqual({p["machine"] for p in made[0]["proof"]}, {"lane-1", "lane-2"})
        rows = [self.run_of(images=[IMAGE])]
        self.assertEqual(self.status(self.one(rows), self.one(rows, machine="lane-2")), ["one-run"])

    def test_what_does_not_prove_a_second_machine(self):
        first = self.seen_by("lane-1")
        for name, other in (("same id", "machineId"), ("same label", "machine"), ("same log", "runLog")):
            second = self.seen_by("lane-2")
            second["proof"][0][other] = first["proof"][0][other]
            self.assertEqual(self.status(first, second), ["one-run"], name)
        for images in (None, [OTHER_IMAGE]):
            self.assertNotEqual(self.status(first, self.seen_by("lane-2", images)), ["seen"], images)
        self.assertEqual(self.status(first, self.seen_by("lane-2", [OTHER_IMAGE])), ["disputed"])
        hidden = self.seen_by("lane-2", log=["token=hunter2"])
        self.assertEqual(self.status(first, hidden), ["one-run"])
        with self.assertRaises(rec.Refused):  # a set that claims more than its runs prove is not read
            rec.check(dict(first, status="seen"))

    def test_other_digests_are_another_pair(self):
        first = self.one([self.run_of()])
        other = self.one([self.run_of()], machine="lane-2")
        other["to"] = dict(other["to"], digest="sha256:" + "e" * 64)
        self.assertEqual([r["status"] for r in rec.merge([first, other])[0]], ["one-run", "one-run"])

    def test_disputed_and_withdrawn_win_every_later_merge(self):
        first, other = self.one([self.run_of()]), self.one([self.refused()], machine="lane-2")
        disputed = rec.merge([first, other])[0]
        self.assertEqual([r["status"] for r in disputed], ["disputed"])
        rec.check(disputed[0])
        third = self.one([self.run_of()], machine="lane-2")
        self.assertEqual([r["status"] for r in rec.merge(disputed + [first, third])[0]], ["disputed"])
        withdrawn = rec.closed([first], "withdrawn")
        for records in ([withdrawn, third], disputed + [withdrawn]):
            self.assertEqual([r["status"] for r in rec.merge(records)[0]], ["withdrawn"])
        later = dict(third, stepScript="0" * 64)  # a closed entry also holds against a newer step script
        self.assertEqual([r["status"] for r in rec.merge([withdrawn, later])[0]], ["withdrawn"])

    def test_the_same_words_of_another_test_give_nothing(self):
        first = self.one([self.run_of()])
        made, left = rec.merge([first, dict(first, key="0" * 64)])
        self.assertEqual((made, len(left)), ([], 1))

    def test_sets_out_of_date(self):
        first = self.one([self.run_of()])
        with self.assertRaises(rec.Refused):
            rec.merge([first, dict(first, stepScript="0" * 64)])

    def test_sets_on_disk(self):
        rec.write_set(self.tmp / "a", [self.seen_by("lane-1")])
        rec.write_set(self.tmp / "b", [self.seen_by("lane-2")])
        merge = ["merge", "--out", str(self.tmp / "c"), str(self.tmp / "a"), str(self.tmp / "b")]
        self.assertEqual(kind_seen.main(merge), 0)
        record, = rec.read_set(self.tmp / "c")
        self.assertEqual(record["status"], "seen")
        self.assertEqual(kind_seen.main(merge), 2)
        withdraw = ["withdraw", "--out", str(self.tmp / "d"), str(self.tmp / "c")]
        self.assertEqual(kind_seen.main(withdraw + ["--record", "none.json"]), 2)
        self.assertEqual(kind_seen.main(withdraw + ["--record", rec.file_name(record)]), 0)
        self.assertEqual([r["status"] for r in rec.read_set(self.tmp / "d")], ["withdrawn"])
        (self.tmp / "c" / "note.txt").write_text("x")
        self.assertEqual(kind_seen.main(["check", str(self.tmp / "c")]), 2)


class Command(unittest.TestCase):
    """The writer on a state directory, with the steps of this very commit."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.state, self.repo, self.host = self.tmp / "state", self.tmp / "clone", self.tmp / "machine-id"
        self.host.write_text("0123456789abcdef" * 2 + "\n")
        shutil.copytree(HERE, self.repo / "scripts" / "qa-auto",
                        ignore=shutil.ignore_patterns("__pycache__", "testdata"))
        self.git("init", "--quiet")
        self.git("add", "scripts")
        self.git("-c", "user.name=test", "-c", "user.email=test@example.test", "commit", "--quiet", "-m", "tree")
        commit = self.git("rev-parse", "HEAD").strip()
        self.tree = self.state / "trees" / commit / "scripts" / "qa-auto"
        shutil.copytree(self.repo / "scripts" / "qa-auto", self.tree)
        shutil.copyfile(RULES, self.state / "rules.json")
        plan = kind_lane.Plan(self.tree, self.state / "rules.json", [], "none", None, None)
        step_id = next(i for i in plan.requested
                       if not {"values", "seed"} & set(plan.entries[i]) and not plan.steps[i].get("variant"))
        step, entry = plan.steps[step_id], plan.entries[step_id]
        digests = (entry["from"]["chartSha256"], entry["to"]["chartSha256"])
        db = kind_lane.State(self.state / "state.db")
        db.add_pin(commit, "test", "test")
        for number in (1, 2):
            run = self.state / "out" / "steps" / step_id / str(number)
            (run / "run").mkdir(parents=True)
            (run / "queue.log").write_text("run %d\nverdict: observed-ok\n" % number)
            (run / "run" / "pods").write_text("ran\n")
            (run / "run" / "run.log").write_text("run %d\n" % number)
            (run / "run" / "fetched.txt").write_text("fetched from %s a\nfetched to %s b\n" % digests)
            record = {"versions": {"from": entry["from"]["appVersion"], "to": entry["to"]["appVersion"]},
                      "objects": 0, "pods": "ran", "cluster": "shared", "started": "2026-12-24T0%d:00:00Z" % number,
                      "definitionsRead": "package"}
            db.add({"step": step_id, "key": kind_lane.key_of(step, entry, digests, plan.lane),
                    "result": "observed-ok", "reason": "", "from_digest": digests[0], "to_digest": digests[1],
                    "lane": plan.lane, "finished": "2026-12-24T0%d:30:00Z" % number, "ran": 1,
                    "log": str(run / "queue.log"), "record": json.dumps(record)})
        db.db.close()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), "-c", "core.hooksPath=/dev/null", *args], check=True,
                              capture_output=True, text=True, timeout=120).stdout

    def seen(self, *args):
        """The program in a process of its own, with a machine id of the test."""
        code = ("import sys; sys.path.insert(0, %r); import kind_seen; kind_seen.HOST_ID = %r; "
                "sys.exit(kind_seen.main(sys.argv[1:]))" % (str(HERE), str(self.host)))
        return subprocess.run([sys.executable, "-I", "-c", code, *args], capture_output=True, text=True, timeout=300)

    def bind(self, machine="lane-1"):
        return self.seen("bind", "--state", str(self.state), "--machine", machine)

    def write(self, out, machine="lane-1"):
        return self.seen("write", "--state", str(self.state), "--repo", str(self.repo), "--machine", machine,
                         "--out", str(self.tmp / out))

    def refused(self, why, **more):
        got = self.write("refused", **more)
        self.assertEqual(got.returncode, 2, got.stdout + got.stderr)
        self.assertIn(why, got.stdout)
        self.assertFalse((self.tmp / "refused").exists())

    def test_only_a_state_bound_to_this_machine_and_label(self):
        self.refused("bound to no machine")
        self.assertEqual((self.bind().returncode, self.bind("lane-2").returncode), (0, 2))
        self.refused("another machine or label", machine="lane-2")
        self.host.write_text("f" * 32 + "\n")
        self.refused("another machine or label")
        self.host.write_text("")
        self.refused("no id")

    def test_writes_and_leaves_the_state_as_it_was(self):
        self.assertEqual(self.bind().returncode, 0)
        before = (self.state / "state.db").read_bytes()
        first, second = self.write("one"), self.write("two")
        self.assertEqual((first.returncode, second.returncode), (0, 0), first.stdout + first.stderr)
        self.assertEqual((self.state / "state.db").read_bytes(), before)
        files = sorted((self.state.parent / "one").iterdir())
        self.assertEqual(len(files), 1, first.stdout)
        self.assertEqual(files[0].read_bytes(), (self.state.parent / "two" / files[0].name).read_bytes())
        self.assertEqual(rec.read_set(self.state.parent / "one")[0]["status"], "one-run")

    def test_a_tree_that_is_not_the_commits_writes_nothing(self):
        self.assertEqual(self.bind().returncode, 0)
        why = "not what the clone holds"
        extra = self.tree / "planted.json"
        extra.write_text("{}")
        self.refused(why)
        extra.unlink()
        with open(self.tree / "kind_queue_rows.json", "ab") as f:
            f.write(b"\n")
        self.refused(why)

    def test_other_code_than_the_pinned_writes_nothing(self):
        self.assertEqual(self.bind().returncode, 0)
        with open(self.tree / "kind_step.sh", "ab") as f:
            f.write(b"#\n")
        self.refused("pinned commit")


if __name__ == "__main__":
    unittest.main()
