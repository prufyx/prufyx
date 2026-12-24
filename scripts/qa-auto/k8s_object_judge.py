"""Judging for k8s_object_seen.py. Pure functions, no cluster.

An observation is {"state": ..., "message": ...}. States:

  working  accepted, and the thing was seen to do its job
  refused  the server, component or client refused it, with its own message
  dead     accepted, and seen not to work
  blocked  accepted and tried, but it needs a backend or cloud that is not here
  error    the check itself did not finish

Anything else, or a missing observation, is not decided.
"""
import re

STATES = ("working", "refused", "dead", "blocked", "error")

SEEN = "removal seen"
SEEN_NO_BACKEND = "removal seen (old side tried, not seen working: no backend)"
STILL = "not seen removed"
NOT_DECIDED = "not decided"

# Kubelet and controller words for "nothing handles this any more".
DEAD_WORDS = re.compile(
    r"no volume plugin matched|volume plugin has been disabled|has been disabled|has been removed",
    re.I)


def normalize(message):
    """Drop what differs between two runs of the same failure."""
    text = message or ""
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "ID", text)
    text = re.sub(r"\b[0-9a-f]{12,}\b", "ID", text)
    text = re.sub(r"\d+", "N", text)
    return " ".join(text.split())


def judge(subject_old, subject_new, control_old, control_new):
    """Return (verdict, reason) for one row."""
    observations = (subject_old, subject_new, control_old, control_new)
    if any(not o or o.get("state") not in STATES or o["state"] == "error" for o in observations):
        return NOT_DECIDED, "a check did not finish"
    if control_old["state"] != "working" or control_new["state"] != "working":
        return NOT_DECIDED, "the control failed"
    old, new = subject_old["state"], subject_new["state"]
    if old == "working" and new == "working":
        return STILL, "works on both versions"
    if old == new and normalize(subject_old.get("message")) == normalize(subject_new.get("message")):
        return NOT_DECIDED, "same result on both versions"
    if old == "working" and new in ("refused", "dead"):
        return SEEN, ""
    if old == "blocked" and new in ("refused", "dead"):
        return SEEN_NO_BACKEND, ""
    return NOT_DECIDED, "old side %s, new side %s" % (old, new)


def pod_state(running, messages):
    """A pod that was given time to start. messages: event and kubelet lines,
    the most telling first."""
    if running:
        return {"state": "working", "message": "pod Running"}
    for message in messages:
        if DEAD_WORDS.search(message):
            return {"state": "dead", "message": message}
    for message in messages:
        if message:
            return {"state": "blocked", "message": message}
    return {"state": "error", "message": "not running and no message"}


def claim_state(bound, messages):
    """A claim on a StorageClass. messages: (reason, message) events."""
    if bound:
        return {"state": "working", "message": "claim Bound"}
    for _, message in messages:
        if DEAD_WORDS.search(message):
            return {"state": "dead", "message": message}
    for reason, message in messages:
        if reason == "ProvisioningFailed":
            return {"state": "blocked", "message": "ProvisioningFailed: " + message}
    for reason, message in messages:
        if reason == "ExternalProvisioning":
            return {"state": "dead", "message": "ExternalProvisioning: " + message}
    return {"state": "error", "message": "claim not bound and no provisioning event"}


# A cloud provider that was recognised and then failed for lack of a cloud.
NEEDS_CLOUD = re.compile(
    r"could not init cloud provider|cloud provider could not be initialized|"
    r"error building .* cloud|metadata|Failed to get uuid", re.I)
NO_PROVIDER = re.compile(r"unknown cloud.?provider|unsupported|not supported|has been removed|was removed|"
                         r"no cloud provider|disabled", re.I)


def component_state(still_running, started, message):
    """A component started alone for some seconds."""
    if still_running:
        if started:
            return {"state": "working", "message": "started and kept running"}
        return {"state": "error", "message": "running but no start line: " + message}
    if not message:
        return {"state": "error", "message": "exited with no message"}
    if NO_PROVIDER.search(message):
        return {"state": "refused", "message": message}
    if NEEDS_CLOUD.search(message):
        return {"state": "blocked", "message": message}
    return {"state": "refused", "message": message}
