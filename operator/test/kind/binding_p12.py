#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""One isolated dispatch of P12 on the own/keys runner. Never grades normal AA-11."""

from collections import Counter
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from importlib import import_module
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

from binding_p12_capture import TimingCapture
from binding_p12_timing import verify_timings
from binding_p12_writers import attribute_writers
from binding_probe_fixture import P12_CLEANUP_FAILURES, P12CleanupError, cleanup_p12, prepare_p12, refresh_p12, rights
from binding_probe_stats import NS


class InvalidRun(Exception):
    """The reason is a fixed stage name. Child errors never reach the report."""


def require(ok, phase):
    if not ok:
        raise InvalidRun(phase)


@dataclass(frozen=True)
class Plan:
    mode: str
    arm: str
    replicas: int
    series: str
    rate: float
    repetition: int

    @classmethod
    def parse(cls, spec):
        if spec in ("Gen1/scale", "FULL/scale"):
            return cls(spec.split("/")[0], "none", 5, "scale", 0, 0)
        match = re.fullmatch(
            r"(Gen1|FULL)/(ArmAnchor|ArmNames)/([135])/(short|long)/(0\.25|1|2|4|8|16|32)/([012])", spec)
        require(match, "plan")
        mode, arm, count, series, rate, repetition = match.groups()
        require((series == "short") == (repetition == "0"), "repetition")
        return cls(mode, arm, int(count), series, float(rate), int(repetition))

    @property
    def windows(self):
        if self.series == "scale":
            return ()
        if self.series == "long":
            return ((self.repetition, 300, int(self.rate * 300)),)
        seconds = 40 if self.rate == .25 else 15
        return tuple((i, seconds, int(self.rate * seconds)) for i in (1, 2))

    @property
    def total(self):
        return 2 + sum(size for _, _, size in self.windows) if self.windows else 0


def fingerprint(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def digest(image):
    match = re.search(r"sha256:([0-9a-f]{64})$", image)
    require(match, "image_digest")
    return match[0]


def operator_image(site, revision):
    selector = "app.kubernetes.io/name=kaname-installation-operator"
    pods = json.loads(site.k("get", "pods", "-l", selector, "-o", "json"))["items"]
    require(len(pods) == 1 and not pods[0]["metadata"].get("deletionTimestamp"), "operator")
    [container] = [item for item in pods[0]["spec"]["containers"] if item["name"] == "operator"]
    [actual] = [item for item in pods[0]["status"]["containerStatuses"] if item["name"] == "operator"]
    require(actual["ready"] and container["image"] == "kaname-installation-operator:" + revision, "operator")
    return digest(actual["imageID"])


# Only the identity fingerprint and fixed fields survive the private query.
# Do not use the cached exec endpoint to infer which server CNPG currently routes to.
PRIMARY = ("BEGIN READ ONLY;\n" +
           Path(__file__).with_name("pg-binding-p12-primary.sql").read_text(encoding="utf-8") +
           "COMMIT;\n")


# The control must run on the unchanged 213 prefix. The next revision may
# append only its own migration. No caller-supplied schema version or digest.
def release_ledger():
    files = sorted((Path(__file__).resolve().parents[3] / "internal/migrations").glob("*.sql"))
    numbers = [int(path.name.split("_", 1)[0]) for path in files]
    require(len(files) in (213, 214) and numbers == sorted(set(numbers)), "migration_count")
    rows = [f"{path.name} {sha256(path.read_bytes()).hexdigest()}\n" for path in files]
    require(sha256("".join(rows[:213]).encode()).hexdigest() ==
            "3872b6fe03eeb862c84d043cbc3b6f787b7e1818ac88c6f3bdea788e78686ffc", "migration_prefix")
    return numbers, sha256("".join(rows).encode()).hexdigest()


def primary(site, mode):
    return primary_observation(site, mode)[0]


def primary_observation(site, mode):
    cluster = json.loads(site.k("get", "cluster.postgresql.cnpg.io/kaname-pg", "-o", "json"))
    name = cluster["status"]["currentPrimary"]
    require(cluster["spec"]["instances"] == cluster["status"]["readyInstances"] == 1
            and re.fullmatch("kaname-pg-[0-9]+", name), "primary")
    uid = site.k("get", "pod/" + name, "-o", "jsonpath={.metadata.uid}")
    require(uid and name in site.database_command(), "observer")
    record = site.query(PRIMARY, deadline=time.monotonic() + 15)
    contract = 1 if mode == "Gen1" else 2
    numbers, files_digest = release_ledger()
    require(record and record["writable"] is True and record["server"] // 10000 == 16 and
            record["max"] == 128 and record["ordinary"] >= 114 and record["mode"] == [contract, contract]
            and record["ledger"] == numbers and len(record["model"]) == 3 and all(record["model"])
            and all(record[key] for key in ("postmaster", "timeline", "instance"))
            and all(record[key] == "on" for key in ("fsync", "sync", "full_pages")), "database_contract")
    # Bracket each window by exact MVCC versions. A Gen1 entry checks the
    # required writer but permits a staged transition. Even a transition
    # 1/1 -> 1/2 -> 1/1 invalidates this observation. No extra SQL runs in
    # either measured transaction.
    record = dict(record)
    versions = record.pop("versions", None)
    require(record["contract_valid"] is True and type(versions) is list and len(versions) == 4
            and all(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*/[0-9]+/\([0-9]+,[1-9][0-9]*\)", value)
                    for value in versions), "authority_snapshot")
    public = {"identity": fingerprint((cluster["metadata"]["uid"], name, uid, record)),
            "model": fingerprint(record["model"]), "version": numbers[-1], "migrations": len(numbers),
            "migration_digest": files_digest, **{k: record[k] for k in
               ("max", "ordinary", "mode", "server", "fsync", "sync", "full_pages")}}
    return public, (tuple(record["model"]), fingerprint(versions))


class Topology:
    def __init__(self, probe, site, plan, report):
        self.probe, self.site, self.plan, self.report = probe, site, plan, report
        self.pki = site.work / "binding-pki"
        self.revision = report["head_sha"]
        self.operator = operator_image(site, self.revision)
        report.update(operator_digest=self.operator, installation=fingerprint(site.uid))
        self.db = primary(site, plan.mode)
        report["postgres"] = self.db
        self.spec = self.verify_spec(1)
        self.pods = site.wait_ready(1)
        self.initial = site.ready_revision
        self.image = None
        self.checkpoint("initial")

    def verify_spec(self, count):
        obj = self.site.resource()
        spec = dict(obj["spec"])
        require(obj["metadata"]["uid"] == self.site.uid and spec["authorityProtocol"]["mode"] == self.plan.mode
                and spec.get("diagnostics", {}).get("bindingTiming") is True
                and spec["maxReplicas"] == 5 and spec.pop("replicas") == count
                and obj["status"]["databaseEndpoint"] == "kaname-pg-rw.kaname.svc:5432"
                and spec["postgres"]["tls"]["sslMode"] == "verify-full"
                and spec["postgres"]["cloudNativePG"]["cluster"]["instances"] == 1
                and spec["postgres"]["cloudNativePG"]["cluster"]["postgresql"]["maxConnections"] == 128,
                "profile")
        return fingerprint(spec)

    def verify(self):
        count = len(self.pods)
        require(self.site.ready(count) == self.pods and self.site.ready_revision == self.initial
                and self.spec == self.verify_spec(count), "topology")
        db, snapshot = primary_observation(self.site, self.plan.mode)
        require(db == self.db, "primary_changed")
        require(operator_image(self.site, self.revision) == self.operator, "operator_changed")
        return snapshot

    def peers(self, forwarding, first=None):
        ordered = sorted(self.pods.items(), key=lambda item: (item[0] != first, item[0]))
        return [self.probe.session.Pod(name, uid, f"p{i}", self.pki, forwarding, None)
                for i, (name, uid) in enumerate(ordered)]

    def checkpoint(self, phase):
        self.verify()
        images = {digest(self.probe.session.pod_image(self.site, peer, self.revision))
                  for peer in self.peers(None)}
        require(len(images) == 1 and (self.image is None or self.image in images), "product")
        self.image = images.pop()
        self.report["product_digest"] = self.image
        self.report["topology"].append({"phase": phase, "replicas": len(self.pods),
                                        "revision": fingerprint(self.initial),
                                        "pods": [fingerprint(x) for x in sorted(self.pods.values())]})

    def scale(self, count):
        previous = len(self.pods)
        before = self.site.scale_baseline(previous)
        require(before == (self.initial, self.pods), "before_scale")
        after = self.site.scale(previous, count)
        self.probe.active.verify_scale(previous, count, before, (self.site.ready_revision, after))
        self.pods = after
        self.checkpoint("scale")

    def restore(self):
        obj = self.site.resource()
        actual = obj["spec"]["replicas"]
        require(actual in self.probe.TOPOLOGIES and self.verify_spec(actual) == self.spec, "restore_identity")
        if actual != 1:
            if actual == len(self.pods) and self.site.ready(actual) == self.pods:
                self.scale(1)
            else:
                # Even a failed upscale must be undone. Never grade that transition.
                self.site.scale(actual, 1)
                raise InvalidRun("incomplete_transition")
        self.verify()
        self.report["restored"] = True

    def replace_one(self):
        original = self.peers(None)[0]
        self.verify()
        self.probe.session.delete_source(self.site, original)
        after = self.site.wait_ready(len(self.pods))
        surviving = {name: uid for name, uid in self.pods.items() if name != original.name}
        require(surviving.items() <= after.items() and len(after) == len(self.pods)
                and original.uid not in after.values() and self.site.ready_revision == self.initial, "replacement")
        [name] = after.keys() - surviving.keys()
        self.pods = after
        self.checkpoint("replacement")
        return name


def public_seed(probe, topo, forwarding):
    ceremony = rights.ceremony
    # Only the login lane uses the edge client certificate. Operations and token
    # exchange have dedicated API listeners outside the edge route.
    ports = {key: forwarding.open("service/" + name, port) for key, name, port in (
        ("ownRestBaseUrl", "kaname-api", 9098),
        ("iamRegistryTokenBaseUrl", "kaname-api", 9096),
        ("loginLaneBaseUrl", "kaname-internal", 9100),
        ("standMailboxUrl", "kaname-ci-mail", 8025),
    )}
    grpc = forwarding.open("service/kaname-internal", 9091)
    stand = ceremony.Surfaces(topo.pki, "localhost:" + str(grpc),
                              "https://localhost:" + str(ports["iamRegistryTokenBaseUrl"]),
                              "https://localhost:" + str(ports["ownRestBaseUrl"]),
                              ceremony.ROOT / "proto", verify_grpc=True)
    _, principal = ceremony.bootstrap(stand)
    client, secret = ceremony.create_confidential(stand, principal, "probe-" + secrets.token_hex(6),
                                                  [ceremony.REDIRECT])
    return probe.Endpoints({"oauthClientId": client, "oauthClientSecret": secret,
                            "oauthRedirectUri": ceremony.REDIRECT}, ports, topo.pki)


def backend_evidence(evidence, rows, bindings, operations, states, mode, before, after):
    """Join confirmed commits only inside one unchanged authority snapshot.

    Driver and observer see the same effect. A slow ACK does not imply a late
    COMMIT. Keep both independent brackets even when their intersection narrows
    a threshold, and never substitute the driver for a missing primary sample.
    """
    proof = verify_timings(evidence.records, rows, bindings, operations, mode=mode,
                           identity=before[0], clock_verified=evidence.clock_verified)
    proof.update(capture_complete=evidence.complete, capture_reason=evidence.reason,
                 authority_stable=before == after, clock_verified=evidence.clock_verified)
    proof["complete"] = (proof["complete"] and evidence.complete and before == after
                         and len(states) == len(rows))
    if not proof["complete"]:
        return proof, states
    joined = []
    for slot, row, state in zip(proof["slots"], rows, states):
        start = row["start"]
        if not state.get("same_subject") or "binding" not in state or "subject" not in state:
            proof["complete"] = False
            slot["intersection"] = "missing_primary"
            continue
        lo = max(start, state["binding"][0], state["subject"][0])
        hi = min(state["binding"][1], state["subject"][1])
        slot["primary_bounds_ns_from_post"] = [lo - start, hi - start]
        send, ack = slot["commit_bounds_ns_from_post"]
        lo, hi = max(lo, start + send), min(hi, start + ack)
        if lo > hi or any(state[key][1] < lo for key in ("object", "ledger") if key in state):
            proof["complete"] = False
            slot["intersection"] = "conflict"
            continue
        slot["intersection"] = "consistent"
        slot["joined_bounds_ns_from_post"] = [lo - start, hi - start]
        joined.append(dict(state, binding=(lo, hi), subject=(lo, hi)))
    return proof, joined if proof["complete"] else states


# Only the finite vocabulary emitted by InviteDecisions may enter the
# supplemental setup report. Concurrent work on this pod is deliberately
# counted as a window, never attributed to a particular request.
_INVITE_PHASES = frozenset((
    "acquire-connection", "reserve-discovery", "open-discovery", "discover-invite",
    "discover-policy", "issue-service-origin", "open-writer", "invite-preflight",
    "recheck-invite", "hold-policy", "recheck-grant-source", "recheck-policy",
    "authorize-invite", "apply-invite", "commit-invite",
))
_INVITE_SOURCES = frozenset((
    "policy-guard-missing", "policy-footprint-changed", "full-policy-population-changed",
))


def membership_conflict_summary(lines):
    counts = Counter()
    records = invalid = 0
    for line in lines:
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(event, dict) or event.get("msg") != "invite serialization retry budget exhausted":
            continue
        conflicts = event.get("serialization_conflicts")
        if not isinstance(conflicts, list) or len(conflicts) != 3:
            invalid += 1
            continue
        sample = []
        for index, item in enumerate(conflicts, 1):
            if not isinstance(item, dict):
                break
            stage, source = item.get("stage"), item.get("source", "")
            if not isinstance(stage, str) or stage not in _INVITE_PHASES or not isinstance(source, str):
                break
            if source and (stage not in ("hold-policy", "recheck-policy") or source not in _INVITE_SOURCES):
                break
            sample.append((index, stage, source or "unclassified"))
        if len(sample) != 3:
            invalid += 1
            continue
        records += 1
        counts.update(sample)
    return {"records": records, "invalid": invalid, "attempts": [
        {"attempt": n, "stage": stage, "source": source, "count": count}
        for (n, stage, source), count in sorted(counts.items())
    ]}


def membership_setup_window(topo, since):
    result = {"scope": "setup-pod-window", "operation_correlated": False, "read": False}
    if len(topo.pods) != 1:
        return result
    name = next(iter(topo.pods))
    try:
        process = subprocess.run(
            [*topo.site.kubectl, "logs", "pod/" + name, "-c", "kaname", "--tail=1000",
             "--limit-bytes=1048576", "--since-time=" + since],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=2, check=False)
        if process.returncode == 0:
            result.update(read=True, **membership_conflict_summary(process.stdout.splitlines()))
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    return result


class Series:
    def __init__(self, topo):
        self.topo, self.plan, self.report = topo, topo.plan, topo.report
        self.probe = topo.probe
        self.entries, self.ids, self.unsettled = [], [], set()
        self.next_index = 0
        self.confirmed_operations = []

    def prepare(self, forwarding, deadline):
        self.endpoints = public_seed(self.probe, self.topo, forwarding)
        # Choose a fixed cohort for every frequency. Never add identities when
        # encountering a quota failure, which is an outcome of the experiment.
        timings = self.report["setup_times"] = {}
        counters = {}
        since = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            self.front, self.entries = prepare_p12(
                self.endpoints, self.plan.total, self.plan.arm, owners=8, readers=16,
                timeout=min(5400, deadline - time.monotonic()), min_token_seconds=600,
                timings=timings, membership_counts=counters)
        except Exception:
            if counters and "memberships_ns" not in timings:
                self.report["membership_counts"] = counters
                self.report["membership_conflicts"] = membership_setup_window(self.topo, since)
            raise
        self.report["cohort"] = self.front.cohort
        self.ids = [None] * self.plan.total
        require(len(self.entries) == self.plan.total, "fixture_count")
        self.report["prepared"] = len(self.entries)
        from binding_p12_preflight import check_rotation, verify_p12
        begin = time.monotonic_ns()
        check_rotation(self.entries, self.plan.arm)
        self.report["preflight"] = verify_p12(self.topo.site, self.entries, self.plan.arm, deadline=deadline)
        timings["preflight_ns"] = time.monotonic_ns() - begin

    def reserve(self, phase, entries, seconds):
        if phase == "window":
            refresh_p12(self.front, entries, min_token_seconds=seconds + 240 + 180)
        return self.warmup_deadline(phase, entries, seconds)

    def warmup_deadline(self, phase, entries, seconds):
        # Use a monotonic deadline for warmup, re-check wall-clock expiry
        # against the same bearers immediately before measuring. A cold
        # backend may only see the TLS handshake before its first POST.
        now = time.monotonic()
        expiry = float("inf")
        reason = "window_token" if phase == "window" else "cold_token"
        for entry in entries:
            for side in ("owner", "reader"):
                actor = self.front._actors[entry[side + "_id"]]
                require(actor.token == entry[side + "_token"], reason)
                expiry = min(expiry, actor.expires_at)
        remaining = expiry - time.time() - seconds - 240
        require(remaining > 0, reason)
        return now + remaining

    def capture(self, phase, peers, size, rate, seconds, repetition=0):
        topo, probe = self.topo, self.probe
        authority_before = topo.verify()
        index = self.next_index
        self.next_index += size
        entries = self.entries[index:self.next_index]
        require(len(entries) == size, "pairs")
        warmup_deadline = self.reserve(phase, entries, seconds)
        fronts = [peer.front for peer in peers]
        step = {"phase": phase, "repeat": repetition, "rate": rate, "seconds": seconds,
                "size": size, "offset": index, "status": "invalid",
                "route_pods": [fingerprint(peer.uid) for peer in peers]}
        self.report["measurements"].append(step)
        from binding_p12_debt import drain_check, start_check
        step["debt_start"] = start_check(topo.site, entries, deadline=time.monotonic() + 25,
                                         prior_operation_ids=self.confirmed_operations)
        require(step["debt_start"]["complete"], "initial_debt")
        receipts, operations = [], []
        step["resource_pods"] = [fingerprint(topo.pods[name]) for name in sorted(topo.pods)]
        with (probe.ProbeResources(topo.site, topo.pods) as counters,
              TimingCapture(topo.site, peers, max_records=size) as evidence):
            with probe.Monitor(topo.site, entries, long_series=True) as monitor:
                def before_send():
                    counters.start(deadline=min(time.monotonic() + 15, warmup_deadline))
                    self.warmup_deadline(phase, entries, seconds)

                def begin_window(start_ns, offsets):
                    monitor.begin_window(start_ns, offsets)
                    self.unsettled.update(range(index, index + size))

                start, rows = probe.run_http(
                    self.endpoints, fronts, entries, rate, receipt_ids=receipts,
                    before_send=before_send, warmup_deadline=warmup_deadline,
                    strict_p12=True, window_ns=seconds * NS, cold=phase != "window", operation_ids=operations,
                    begin_window=begin_window, settle=monitor.settle, binding_for=monitor.binding_for)
                require(len(receipts) == len(operations) == len(rows) == size, "receipts")
                for position, (identifier, row) in enumerate(zip(receipts, rows), index):
                    if identifier and "receipt" in row and row.get("settled") is True:
                        self.ids[position] = identifier
                        self.unsettled.remove(position)
                    elif ("start" not in row or row.get("rejected") is True
                          or (row.get("settled") is True and row.get("errors", {}).get("receipt") in
                              ("operation_rejected", "operation_failed", "operation_conflict"))):
                        self.unsettled.remove(position)
                end = start + seconds * NS
                time.sleep(max(0, (end - time.monotonic_ns()) / NS))
                step["drain_start_ns"] = time.monotonic_ns()
                deadline = step["drain_start_ns"] / NS + 90
                monitor.drain(rows, timeout=90)
            observed = monitor.observations
            matched = (receipts == observed.binding_ids and all(
                bool(identifier) == ("receipt" in row) for identifier, row in zip(receipts, rows)))
            routed = all(row.get("route") == i % len(fronts) for i, row in enumerate(rows))
            # Keep the independent primary/HTTP sample if a later diagnostic
            # or identity check cannot be completed.
            params = dict(rate=rate, window_start_ns=start, rows=rows, replicas=len(fronts),
                          offered=size, monitor_ok=not monitor.error and matched and routed,
                          strict_p12=True, window_ns=seconds * NS)
            step.update(probe.measure_step(states=observed.states, **params))
            if matched and not monitor.error and not self.unsettled:
                step["debt_end"] = drain_check(topo.site, entries, receipts, deadline=deadline,
                                               operation_ids=operations,
                                               prior_operation_ids=self.confirmed_operations)
                if step["debt_end"]["complete"]:
                    self.confirmed_operations.extend(value for value in operations if value)
            ids = [value for value in receipts if value] if matched else []
            step.update(receipt_ids_match=matched, monitor_samples=observed.count,
                        max_query_ms=observed.max_query_ns / 1e6,
                        resources=counters.finish(start, end, deadline=time.monotonic() + 20, binding_ids=ids))
            # The log snapshot has its own deadline outside the original
            # primary drain budget. Followers continue throughout the check.
            evidence.finish(operations, deadline=time.monotonic() + 15)
        authority_after = topo.verify()
        proof, joined = backend_evidence(evidence, rows, receipts, operations, observed.states,
                                         self.plan.mode, authority_before, authority_after)
        step["backend"] = proof
        if proof["complete"] and params["monitor_ok"] and "p12" in step:
            measured = probe.measure_step(states=joined, **params)
            require("p12" in measured, "joined_intervals")
            measured["p12"]["commit_evidence"] = "primary_intersect_driver"
            step.update(measured)
            writers = attribute_writers(step, evidence, receipts)
            if writers is not None:
                step["materialization_writers"] = writers
        require(authority_before == authority_after, "authority_changed")
        require(not monitor.error and matched and routed and step["resources"]["topology"] == "stable",
                "observation")
        # Retain an incomplete or over-budget sample. Always run both planned
        # repeats when outcomes settled and there is no ambiguity about the site.
        require(not self.unsettled, "unsettled")
        require(step.get("debt_end", {}).get("complete"), "pending_debt")

    def run(self, files, permanent, directory):
        site, topo, probe = self.topo.site, self.topo, self.probe
        with ExitStack() as stack:
            initial = probe.session.Forwarding(site, files, stack)
            self.capture("first", topo.peers(initial), 1, 1, 1)
            save_progress(directory, self.report)
        # Renew the next pair on the previous backend before deleting it.
        refresh_p12(self.front, self.entries[self.next_index:self.next_index + 1], min_token_seconds=600)
        new = topo.replace_one()
        save_progress(directory, self.report)
        # kubectl chose one backend at port-forward startup. Reattach to the
        # verified replacement before renewing or cleaning up the same sessions.
        self.front.reconnect(topo.peers(permanent, first=new)[0].front)
        with ExitStack() as stack:
            current = probe.session.Forwarding(site, files, stack)
            peers = topo.peers(current, first=new)
            self.capture("replacement", peers, 1, 1, 1)
            save_progress(directory, self.report)
            for repeat, seconds, size in self.plan.windows:
                self.capture("window", peers, size, self.plan.rate, seconds, repeat)
                save_progress(directory, self.report)
        require(self.next_index == self.plan.total, "coverage")

    def cleanup(self, deadline):
        if not self.entries:
            return
        # cleanup_p12 renews the original authorizations inside the same
        # deadline before each batch, including the first one.
        removed = cleanup_p12(self.front, self.entries, self.ids, unsettled=self.unsettled,
                              timeout=min(1500, deadline - time.monotonic()))
        self.report["revoked"] = removed
        require(removed == sum(value is not None for value in self.ids), "cleanup_count")
        self.report["without_grant"] = sum(value is None for value in self.ids)


def prepare_deadline():
    return int(os.environ["KANAME_P12_STARTED_NS"]) / NS + 90 * 60


def boundary(directory, phase):
    # Signal files carry no credentials. The harness owns the directory and
    # never reads shell commands, object names or data from another step.
    (directory / phase).touch(mode=0o600, exist_ok=False)


def save_progress(directory, report):
    # Only the public report is written, after capture and drain have returned.
    # If the worker stops mid-write, collect can still read the previous copy.
    stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False)
    pending = Path(stream.name)
    try:
        with stream:
            json.dump(report, stream, sort_keys=True, allow_nan=False, separators=(",", ":"))
        pending.replace(directory / "checkpoint.json")
    finally:
        pending.unlink(missing_ok=True)


def wait_for(directory, phase, deadline):
    while time.monotonic() < deadline:
        if (directory / phase).is_file():
            return
        if (directory / "done").is_file():
            # A quick worker may have posted both markers between these reads.
            if (directory / phase).is_file():
                return
            raise InvalidRun("worker_stopped_before_" + phase)
        if phase == "start" and (directory / "cancel").exists():
            raise InvalidRun("cancelled_before_start")
        time.sleep(.15)
    raise InvalidRun("deadline_" + phase)


CRITERIA = ("commit", "project_get", "own_v_get", "materialization", "joint")


def confirmed_refusals(step):
    """Prove a failed window without manufacturing a commit for a refusal.

    A synchronous refusal has no operation. A terminal refusal has a
    confirmed operation but no binding. In either case require a matching
    negative census on the primary, a complete schedule, and independent
    backend evidence for every successful neighbour. Never infer success.
    """
    backend = step.get("backend", {})
    p12, debt = step.get("p12", {}), step.get("debt_end", {})
    requests = p12.get("requests", [])
    census, slots = debt.get("rows", []), backend.get("slots", [])
    if (step["status"] != "failed" or not backend.get("authority_stable") or not backend.get("clock_verified")
            or backend.get("capture_reason") not in ("complete", "operation_coverage")
            or not debt.get("complete") or debt.get("unaccounted_operations") != 0
            or not requests or not (len(requests) == len(slots) == len(census) == step["size"])
            or any(item["status"] != "failed" for item in p12["criteria"].values())):
        return False
    refused = 0
    for index, (request, state, slot) in enumerate(zip(requests, census, slots)):
        if (request["ordinal"] != index or slot["ordinal"] != index or state["ordinal"] != index
                or request["submission"] != "on_time" or "start" not in request):
            return False
        errors = request["errors"]
        if (state["outcome"] == "no_admission" and slot["outcome"] == "rejected"
                and request.get("rejected") is True and errors.get("post") in ("http_client", "http_conflict")):
            refused += 1
        elif (state["outcome"] == "refused_without_effect" and slot["outcome"] == "unconfirmed"
              and request.get("settled") is True and "receipt" not in request
              and errors.get("receipt") in ("operation_rejected", "operation_failed", "operation_conflict")):
            refused += 1
        elif state["outcome"] != "completed" or slot["outcome"] != "verified" or errors:
            return False
    return refused > 0


def coverage(series, report):
    """Keep proven outcomes for each threshold even when another straddles.

    A complete measurement may be over budget. Neither the overall status
    nor one partial measurement qualifies a rate as sustained.
    """
    counts = {name: [] for name in CRITERIA}
    steps = report["measurements"]
    if (series.next_index != series.plan.total or series.unsettled
            or len(series.ids) != series.plan.total or len(steps) != 2 + len(series.plan.windows)
            or report.get("revoked") != sum(value is not None for value in series.ids)
            or report.get("without_grant") != sum(value is None for value in series.ids)):
        return {name: {"complete": False, "outcomes": []} for name in counts}
    for step in steps:
        p12 = step.get("p12", {})
        criteria = p12.get("criteria", {})
        valid = (step["status"] in ("passed", "failed", "indeterminate")
                 and set(criteria) == set(CRITERIA) and step["status"] == criteria["joint"]["status"]
                 and (step.get("backend", {}).get("complete") is True or confirmed_refusals(step))
                 and step["resources"]["status"] == "observed"
                 and step["debt_start"]["complete"] and step["debt_end"]["complete"]
                 and step["receipt_ids_match"] and step["monitor_ok"] and p12["schedule"]["complete"])
        for name in counts:
            counts[name].append(criteria[name]["status"] if valid else "invalid")
    return {name: {"complete": all(x in ("passed", "failed") for x in outcomes),
                   "outcomes": outcomes} for name, outcomes in counts.items()}


def complete(series, report):
    if series is None:
        return [item["replicas"] for item in report["topology"]] == [1, 3, 5, 1]
    report["criterion_coverage"] = coverage(series, report)
    return all(item["complete"] for item in report["criterion_coverage"].values())


def experiment(directory, plan, report):
    probe = import_module("binding-probe")
    os.environ["no_proxy"] = "localhost,127.0.0.1," + os.environ.get("no_proxy", "")
    revision = probe.session.image_revision()
    require(revision == report["head_sha"], "revision")
    site = probe.active.Installation()
    images = Path(os.environ["RUNNER_TEMP"]) / "kaname-images" / "image-ids.txt"
    product, operator = images.read_text(encoding="ascii").splitlines()
    require(product != operator, "imported_images")
    report["imported_images"] = {"product": digest(product), "operator": digest(operator)}
    topo = Topology(probe, site, plan, report)
    save_progress(directory, report)
    series = None
    cleanup_by = None
    with tempfile.TemporaryDirectory(dir=site.work, prefix="p12-") as files, ExitStack() as stack:
        try:
            if plan.windows:
                series = Series(topo)
                forwards = probe.session.Forwarding(site, files, stack)
                series.prepare(forwards, prepare_deadline())
            topo.verify()
            require(time.monotonic() < prepare_deadline(), "setup_time")
            report["stage"] = "prepared"
            save_progress(directory, report)
            boundary(directory, "ready")
            wait_for(directory, "start", min(time.monotonic() + 90, prepare_deadline() + 90))
            report["stage"] = "measurement"
            save_progress(directory, report)
            begin = time.monotonic()
            for count in (3, 5):
                if plan.replicas >= count:
                    topo.scale(count)
                    save_progress(directory, report)
            if series:
                # The permanent forwarding still targets the original pod.
                # Cover the first control after both scale transitions; no
                # exchange is allowed on the subsequent replacement.
                refresh_p12(series.front, series.entries[:1], min_token_seconds=600)
                series.run(files, forwards, directory)
            require(time.monotonic() - begin < 1200, "measurement_time")
            boundary(directory, "measured")
        finally:
            cleanup_by = time.monotonic() + 25 * 60
            try:
                if series is not None:
                    series.cleanup(cleanup_by)
            finally:
                topo.restore()
        require(time.monotonic() < cleanup_by and report["restored"], "cleanup_time")
    report["stage"] = "finished"
    if complete(series, report):
        report["status"] = "observed" if series else "scale_verified"


def record_failure(report, error):
    """Keep numeric source locations even when the fixture hides its cause.

    Never format an exception, read frame locals or publish external paths.
    A setup error is usually wrapped several times before reaching the worker.
    """
    import traceback
    kind = Path(__file__).resolve().parent
    fixtures = kind.parents[2] / "tests" / "authz-fixtures"
    seeds = {"seed_login_lane.py", "seed_own_stand.py", "seed_ceremony.py"}
    seen, frames = set(), []
    while error is not None and id(error) not in seen and len(seen) < 6:
        seen.add(id(error))
        if isinstance(error, P12CleanupError) and "cleanup_failure" not in report:
            # Copy only non-negative counts for known stages, even if a
            # nested error supplies extra data. Never publish fixture values.
            counts = error.cleanup
            keys = ("confirmed_revocations", "expected_revocations", "unresolved_slots",
                    "unverified_roles", "unverified_pairs")
            if isinstance(counts, dict) and isinstance(counts.get("failures"), dict):
                def numeric(source, fields):
                    return {k: source[k] for k in fields if type(source.get(k)) is int and source[k] >= 0}

                report["cleanup_failure"] = {
                    **numeric(counts, keys),
                    "failures": numeric(counts["failures"], sorted(P12_CLEANUP_FAILURES)),
                }
        if isinstance(error, rights.OperationFailed) and "operation_failure" not in report:
            # OperationFailed bounds HTTP and gRPC codes at construction.
            report["operation_failure"] = {
                "admission_http": error.accept_http, "poll_http": error.poll_http,
                "rpc_code": error.rpc_status, "serialization_conflict": error.serialization_conflict is True,
            }
        for frame, line in traceback.walk_tb(error.__traceback__):
            path = Path(frame.f_code.co_filename)
            if ((path.parent == kind and path.name.startswith(("binding", "session")) and path.suffix == ".py")
                    or (path.parent == fixtures and path.name in seeds)):
                frames.append([path.name, line])
        error = error.__cause__ if error.__cause__ is not None else error.__context__
    report["locations"] = frames[-8:]


def report_identity(plan, run, attempt):
    return {"schema_version": 3, "report_type": "binding_p12", "supplemental": True,
            "head_sha": os.environ["GITHUB_SHA"], "run_id": run, "attempt": attempt, "plan": asdict(plan),
            "clock": "monotonic_ns"}


def new_report(identity):
    return {**identity, "stage": "setup", "topology": [], "restored": False, "measurements": [],
            "status": "incomplete", "database_limit_confirmed": False}


def read_report(path, identity):
    require(not path.is_symlink(), "report")
    report = json.loads(path.read_text(encoding="utf-8"))
    # Compare JSON types too: true and 1 have different meanings in this identity.
    require(type(report) is dict and
            json.dumps({key: report.get(key) for key in identity}, sort_keys=True) ==
            json.dumps(identity, sort_keys=True), "report")
    return report


def serve(directory, plan, run, attempt):
    report = new_report(report_identity(plan, run, attempt))
    try:
        save_progress(directory, report)
        experiment(directory, plan, report)
    except InvalidRun as exc:
        report["failure"] = str(exc)
        record_failure(report, exc)
    except Exception as exc:
        report["failure"] = "experiment_failed"
        record_failure(report, exc)
    with (directory / "report.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, sort_keys=True, allow_nan=False, separators=(",", ":"))
    boundary(directory, "done")


def collect(directory, identity):
    require(not directory.is_symlink(), "workdir")
    if not directory.exists():
        report = new_report(identity)
        report["failure"] = "worker_not_started"
    else:
        require(directory.is_dir() and not directory.stat().st_mode & 0o077, "workdir")
        if not (directory / "start").exists():
            boundary(directory, "cancel")
        try:
            wait_for(directory, "done", time.monotonic() + 1490)
        except InvalidRun as exc:
            if exc.args != ("deadline_done",):
                raise
            try:
                report = read_report(directory / "checkpoint.json", identity)
                require(report.get("stage") in ("setup", "prepared", "measurement")
                        and report.get("status") == "incomplete" and report.get("restored") is False
                        and report.get("database_limit_confirmed") is False
                        and type(report.get("topology")) is list and type(report.get("measurements")) is list,
                        "checkpoint")
            except (InvalidRun, OSError, ValueError, RecursionError):
                report = new_report(identity)
            report["failure"] = "deadline_done"
        else:
            report = read_report(directory / "report.json", identity)
    print(json.dumps(report, sort_keys=True, allow_nan=False, separators=(",", ":")))
    require(report["restored"] and report["status"] in ("observed", "scale_verified"), "incomplete")


def dispatch(command, plan):
    run, attempt = (int(os.environ[key]) for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    require(run > 0 and attempt > 0 and os.environ.get("KANAME_KIND_PROFILE") == "own"
            and os.environ.get("KANAME_BINDING_LOAD") == "true"
            and os.environ.get("KANAME_KIND_CLUSTER") == f"kaname-own-keys-{run}-{attempt}"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and re.fullmatch("[a-f0-9]{40}", os.environ["GITHUB_SHA"]), "job")
    if command == "configure":
        require(os.environ["KANAME_OPERATOR_ONLY"] == "true", "dispatch")
        with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as stream:
            print(f"KANAME_P12_STARTED_NS={time.monotonic_ns()}", file=stream)
            print(f"KANAME_BINDING_AUTHORITY_MODE={plan.mode}", file=stream)
        return
    require(plan.mode == os.environ["KANAME_BINDING_AUTHORITY_MODE"], "mode")
    work = Path(os.environ["KANAME_KIND_WORKDIR"])
    require(work.is_absolute() and work.resolve() == work and work.is_dir()
            and work.parent == Path(os.environ["RUNNER_TEMP"]).resolve()
            and work.name.startswith("kaname-own.") and not work.stat().st_mode & 0o077, "workdir")
    directory = work / "p12"
    if command == "prepare":
        directory.mkdir(mode=0o700)
        # Explicitly disconnect the worker from the runner's output pipes. It
        # holds ephemeral human sessions until this same job collects the run.
        subprocess.Popen([sys.executable, "-B", __file__, "serve"], start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_for(directory, "ready", prepare_deadline())
    elif command == "serve":
        serve(directory, plan, run, attempt)
    elif command == "measure":
        require((directory / "ready").is_file(), "not_prepared")
        boundary(directory, "start")
        wait_for(directory, "measured", time.monotonic() + 1195)
    elif command == "collect":
        collect(directory, report_identity(plan, run, attempt))
    else:
        raise InvalidRun("command")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        dispatch(sys.argv[1], Plan.parse(os.environ["KANAME_P12_EXPERIMENT"]))
    except InvalidRun as exc:
        sys.exit(f"P12 stopped at {exc}")
    except Exception:
        sys.exit("P12 runner failed")
