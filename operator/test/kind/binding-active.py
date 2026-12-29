#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the production queue in the isolated own Kind installation."""

import argparse
import importlib.util
from collections import Counter
import json
import math
import os
from pathlib import Path
import re
import signal
from statistics import median
import subprocess
import sys
import time
import traceback

INSTALLATION = "kanameinstallation.install.kaname.cloud/kaname"
DEPLOYMENT = "deployment.apps/kaname-api"
REVISION = "install.kaname.cloud/revision"
SERVICE_LABEL = "kubernetes.io/service-name"
DELETION_COST = "controller.kubernetes.io/pod-deletion-cost"
COST_PATH = "/metadata/annotations/" + DELETION_COST.replace("/", "~1")
PREFERENCE = "binding-return-preference.json"
# The public API and login routes in public-edge.yaml.
READINESS_PORTS = {"kaname-api": ("http-rest", 9098), "kaname-internal": ("http-login-lane", 9100)}
SCALE = (1, 3, 5, 3, 1)
DURATION = 900
POD = re.compile(r"kaname-api-[a-z0-9]+-[a-z0-9]+")
BINDING = re.compile(r"acb[a-z0-9]{17}")
USER = re.compile(r"usr[a-z0-9]{17}")
RUN = re.compile(r"[0-9a-f]{12}")
NS = 1_000_000_000

# The same effective project right has two independent sources. Check
# both without deduplicating a repeated effect from the same source.
PERSONAL_CENSUS = """
    SELECT g.subject,count(DISTINCT binding) AS bindings,
           count(*) FILTER(WHERE t.object='project:'||g.project AND t.source='binding') AS direct,
           count(*) FILTER(WHERE t.object='project:'||g.project AND t.source='member'
               AND t.member_object_type='iam.project' AND t.member_object_id=g.project) AS member,
           count(t.binding_id) AS total
    FROM grants g LEFT JOIN kaname.access_binding_emitted_tuples t ON t.binding_id=g.binding
        AND t.fga_user='user:'||g.subject AND t.relation='admin' AND t.object LIKE 'project:%'
    GROUP BY g.subject
"""
INVALID_GRANT = "bindings<>1 OR direct<>1 OR member<>1 OR total<>2"


def tooling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"binding-{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Failed(Exception):
    pass


def trial_check_location(error, cohort, trial):
    # The workflow pins the source revision. Report the validator and
    # assertion line on that revision, never exception text, data or paths.
    location = "benchmark"
    for frame, line in traceback.walk_tb(error.__traceback__):
        name = frame.f_code.co_name
        if name in ("require", "exact") or not name.isidentifier():
            continue
        if frame.f_globals is cohort.__dict__:
            location = f"cohort.{name}:{line}"
        elif frame.f_globals is trial.__dict__:
            location = f"trial.{name}:{line}"
    return location


def expect(condition, message):
    if not condition:
        raise Failed(message)


def write(path, result):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf8")
    temporary.replace(path)


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


ROOT_WAIT_FIELDS = ("shared_waiters", "exclusive_waiters", "oldest_wait_ms", "blocking_holders")
ROOT_ATTRIBUTION_FIELDS = (
    "granted_shared_holders",
    "granted_exclusive_holders",
    "blocking_shared_holders",
    "blocking_exclusive_holders",
    "snapshot_barrier_or_legacy_fence_waiters",
    "writer_admission_waiters",
    "other_exclusive_waiters",
)


def root_wait_minutes(start, observations, fields=ROOT_WAIT_FIELDS):
    minutes = [{"minute": minute, "samples": 0, **{f"max_{field}": 0 for field in fields}}
               for minute in range(DURATION // 60)]
    for at, waits in observations:
        offset = at - start
        if not 0 <= offset < DURATION or type(waits) is not dict:
            continue
        if not all(type(waits.get(field)) is int and waits[field] >= 0 for field in fields):
            continue
        minute = minutes[int(offset // 60)]
        minute["samples"] += 1
        for field in fields:
            key = f"max_{field}"
            minute[key] = max(minute[key], waits[field])
    return minutes


def wait_for(description, timeout, check, poll=1):
    return wait_until(description, time.monotonic() + timeout, lambda _: check(), poll)


def wait_until(description, deadline, check, poll=1):
    while time.monotonic() < deadline:
        value = check(deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if value:
            return value
        time.sleep(min(poll, remaining))
    raise Failed("Timeout waiting for " + description)


def observe_cohort(site, checker, values, jobs_sql, batch, deadline):
    """Save the first on-time ACK for each target. Only a complete snapshot can finish a trial."""
    jobs = batch["jobs"]
    submitted = batch["enqueued_us"]
    seen = {}

    def observations(expires):
        result = checker.capture(site, values, jobs_sql, submitted, deadline=expires)
        # A late poll cannot replace earlier evidence or complete the trial.
        if time.monotonic() >= expires:
            return None
        expect(type(result) is dict, "Missing cohort observation")
        if set(result) == {"pending"}:
            rows = result["pending"]
        else:
            checker.exact(result, (set(checker.TRIAL_FIELDS) - set(checker.SUBMISSION_FIELDS)) | {"last_us"})
            rows = [[r["id"], r["target"], r["last"], r["outcome"], r["ack_us"]]
                    for r in result["receipts"]]
        expect(type(rows) is list and len(rows) <= len(jobs), "Invalid cohort observation")
        current = {}
        for row in rows:
            expect(type(row) is list and len(row) == 5, "Invalid cohort receipt")
            key, target, generation, outcome, ack = row
            expect(key in jobs and key not in current and checker.natural(target, 1) and target == jobs[key][0]
                   and checker.natural(generation, target) and outcome in ("converged", "deferred")
                   and checker.natural(ack, submitted + 1), "Invalid cohort receipt")
            current[key] = row
        expect(all(current.get(k) == row for k, row in seen.items()), "Cohort receipt disappeared or changed")
        if "pending" in result:
            if time.monotonic() < expires:
                seen.update(current)
            return None
        expect(set(current) == set(jobs) and checker.natural(result["last_us"], submitted + 1)
               and result["last_us"] == max(row[-1] for row in rows), "Invalid cohort ACK time")
        return result

    try:
        return wait_until("successful completion of the same cohort", deadline, observations, 0.35)
    except (Failed, ValueError, TypeError, KeyError, IndexError, OSError):
        # Keep the observations with their original queue generations and
        # CPU experiment. They can never become a complete throughput sample.
        batch["incomplete"] = {"receipts": seen,
                               "unconfirmed": {k: jobs[k][0] for k in jobs if k not in seen},
                               "reason": "deadline" if time.monotonic() >= deadline else "observation_failed"}
        raise


def ready_condition(document, kind, generation=None):
    return any(c["type"] == kind and c["status"] == "True"
               and (generation is None or c.get("observedGeneration") == generation)
               for c in document["status"].get("conditions", []))


def readiness_counts(pods):
    """Count fixed state categories before the failure trap scales back to one."""
    counts = Counter(pods=len(pods))
    for pod in pods:
        status = pod["status"]
        if pod["metadata"].get("deletionTimestamp"):
            counts["terminating"] += 1
        if ready_condition(pod, "Ready"):
            counts["ready"] += 1
        if not ready_condition(pod, "PodScheduled"):
            counts["unscheduled"] += 1
        for section in ("initContainerStatuses", "containerStatuses"):
            for row in status.get(section, []):
                name = row["name"]
                if name not in ("db-check", "initialize-db", "kaname"):
                    name = "other"
                state = row["state"]
                if "running" in state:
                    category = "ready" if row.get("ready") is True else "starting"
                elif "terminated" in state:
                    category = "completed" if state["terminated"].get("exitCode") == 0 else "failed"
                else:
                    reason = state.get("waiting", {}).get("reason")
                    category = reason if reason in ("CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff",
                                                    "CreateContainerConfigError", "PodInitializing") else "waiting"
                counts[f"{name}.{category}"] += 1
                if row.get("restartCount", 0) > 0:
                    counts[f"{name}.restarted"] += 1
                if row.get("lastState", {}).get("terminated", {}).get("reason") == "OOMKilled":
                    counts[f"{name}.oom"] += 1
    return dict(counts)


def verify_scale(previous, count, before, after):
    """A pure scale changes only the number of pods on the same ReplicaSet."""
    old_revision, old = before
    new_revision, new = after
    expect(old_revision == new_revision and len(old_revision) == 3 and all(old_revision),
           "API Deployment, revision or ReplicaSet changed during scale")
    expect(len(old) == len(set(old.values())) == previous and len(new) == len(set(new.values())) == count,
           "Invalid pod identities during scale")
    small, large = (old, new) if previous <= count else (new, old)
    expect(small.items() <= large.items(), "Scale replaced a surviving API pod")


def cohort_values(ids):
    expect(len(ids) >= 10 and len(set(ids)) == len(ids) and all(BINDING.fullmatch(i) for i in ids),
           "Need at least ten independent owner bindings for the benchmark")
    return ",".join(f"('{binding}')" for binding in ids)


def simultaneous_workers(rows):
    # Count distinct replicas with overlapping claim-to-ACK intervals. All
    # timestamps come from the same PostgreSQL clock.
    edges = [(row["claimed"], 1, row["worker"]) for row in rows]
    edges += [(row["finished"], -1, row["worker"]) for row in rows]
    active = Counter()
    maximum = 0
    for _, direction, worker in sorted(edges):
        active[worker] += direction
        if active[worker] == 0:
            del active[worker]
        maximum = max(maximum, len(active))
    return maximum


class Installation:
    def __init__(self, *, require_binding_load=True):
        self.work = Path(os.environ["KANAME_KIND_WORKDIR"])
        cluster = os.environ["KANAME_KIND_CLUSTER"]
        config = Path(os.environ["KUBECONFIG"])
        expect(re.fullmatch(r"kaname-[a-z0-9]+(?:-[a-z0-9]+)*", cluster) and config == self.work / "kubeconfig"
               and self.work.is_absolute() and not self.work.is_symlink() and not config.is_symlink()
               and os.environ["KANAME_KIND_PROFILE"] == "own"
               and (not require_binding_load or os.environ.get("KANAME_BINDING_LOAD") == "true"),
               "Expected an isolated own Kind installation with binding load enabled")
        self.kubectl = ["kubectl", "--context", "kind-" + cluster, "--kubeconfig", str(config), "-n", "kaname"]
        server = self.k("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
        expected = subprocess.run(["kind", "get", "kubeconfig", "--name", cluster],
                                  capture_output=True, text=True, check=True, timeout=20).stdout
        actual = subprocess.run(["kubectl", "--kubeconfig", "/dev/stdin", "config", "view", "--minify",
                                 "-o", "jsonpath={.clusters[0].cluster.server}"], input=expected,
                                capture_output=True, text=True, check=True, timeout=20).stdout
        expect(re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", server) and server == actual,
               "The Kubernetes endpoint does not match the local Kind cluster")
        resource = self.resource()
        self.uid = resource["metadata"]["uid"]
        spec = resource["spec"]
        expect(spec["exposure"]["type"] == "ClusterIP" and spec["postgres"]["provider"] == "CloudNativePG"
               and spec["access"]["domain"] == "kaname.example.test"
               and spec["access"]["encryptionKeys"]["source"] == {"secret": {"name": "kaname-ci-authn"}},
               "The resource is not the synthetic own keys installation")
        self._db = None

    def database_command(self):
        if self._db is None:
            primary = self.k("get", "cluster.postgresql.cnpg.io/kaname-pg", "-o", "jsonpath={.status.currentPrimary}")
            expect(re.fullmatch(r"kaname-pg-[0-9]+", primary), "Missing CNPG primary")
            self._db = [*self.kubectl, "exec", "-i", primary, "-c", "postgres", "--",
                        "env", "PGOPTIONS=-c statement_timeout=15000", "psql", "-XqAtw", "-v", "ON_ERROR_STOP=1",
                        "-v", "VERBOSITY=sqlstate", "-U", "postgres", "-d", "kaname"]
        return self._db

    def k(self, *args):
        process = subprocess.run([*self.kubectl, *args], capture_output=True, text=True, timeout=30)
        if process.returncode:
            raise Failed("Kind command failed during " + args[0])
        return process.stdout.strip()

    def query(self, sql, *, deadline=None):
        timeout = 25
        command = self.database_command()
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            expect(timeout >= 0.001, "CNPG observation deadline expired")
            command = [f"PGOPTIONS=-c statement_timeout={min(15000, int(timeout * 1000))}"
                       if arg == "PGOPTIONS=-c statement_timeout=15000" else arg for arg in command]
        try:
            process = subprocess.run(command, capture_output=True, text=True, timeout=timeout, input=sql)
        except subprocess.TimeoutExpired as error:
            raise Failed("CNPG observation exceeded its deadline") from error
        if process.returncode:
            state = re.search(r"^ERROR:\s+([A-Z0-9]{5})\b", process.stderr, re.MULTILINE)
            raise Failed("CNPG observation failed" + (" with SQLSTATE " + state[1] if state else ""))
        return json.loads(process.stdout.strip() or "null")

    def resource(self):
        return json.loads(self.k("get", INSTALLATION, "-o", "json"))

    def api_pods(self):
        return json.loads(self.k("get", "pods", "-l", f"install.kaname.cloud/instance={self.uid},"
                                 "install.kaname.cloud/workload=api", "-o", "json"))["items"]

    def ready(self, count):
        self.readiness_stage = "installation"
        installation = self.resource()
        generation = installation["metadata"]["generation"]
        status = installation["status"]
        expect(installation["metadata"]["uid"] == self.uid, "The test installation was replaced")
        if not (installation["spec"]["replicas"] == status["desiredReplicas"] == status["readyReplicas"] == count
                and status.get("observedGeneration") == generation
                and all(ready_condition(installation, condition, generation)
                        for condition in ("DatabaseReady", "MigrationsReady", "Ready"))):
            return None
        self.readiness_stage = "deployment"
        deployment = json.loads(self.k("get", DEPLOYMENT, "-o", "json"))
        expect(any(ref.get("controller") and ref["uid"] == self.uid for ref in deployment["metadata"]["ownerReferences"]),
               "The API deployment is not owned by the test installation")
        status = deployment["status"]
        if not (status.get("observedGeneration") == deployment["metadata"]["generation"]
                and all(status.get(replicas) == count
                        for replicas in ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas"))):
            return None
        revision = deployment["spec"]["template"]["metadata"]["annotations"][REVISION]
        self.readiness_stage = "pods"
        items = self.api_pods()
        if len(items) != count:
            return None
        pods = {}
        owners = set()
        for pod in items:
            metadata = pod["metadata"]
            if (metadata.get("deletionTimestamp") or metadata.get("annotations", {}).get(REVISION) != revision
                    or not ready_condition(pod, "Ready") or not any(
                        c["name"] == "kaname" and c["ready"] for c in pod["status"].get("containerStatuses", []))):
                return None
            expect(POD.fullmatch(metadata["name"]), "Unexpected name for an API pod")
            replicasets = [ref["uid"] for ref in metadata["ownerReferences"]
                           if ref.get("controller") and ref["kind"] == "ReplicaSet"]
            expect(len(replicasets) == 1, "Missing API ReplicaSet owner")
            owners.add(replicasets[0])
            completed = [c["name"] for c in pod["status"].get("initContainerStatuses", [])
                         if c["state"].get("terminated", {}).get("exitCode") == 0]
            expect(completed == ["install-launcher", "db-check", "initialize-db"],
                   "Current API pod did not complete database initialization")
            pods[metadata["name"]] = metadata["uid"]
        if len(owners) != 1:
            return None
        self.ready_revision = (deployment["metadata"]["uid"], revision, owners.pop())
        self.readiness_stage = "endpoints"
        selector = f"{SERVICE_LABEL} in ({','.join(READINESS_PORTS)})"
        slices = json.loads(self.k("get", "endpointslice.discovery.k8s.io", "-l", selector, "-o", "json"))["items"]
        serving = {service: set() for service in READINESS_PORTS}
        for item in slices:
            service = item["metadata"].get("labels", {}).get(SERVICE_LABEL)
            if service not in READINESS_PORTS:
                return None
            name, port = READINESS_PORTS[service]
            has_port = any(p.get("name") == name and p.get("port") == port and p.get("protocol") == "TCP"
                           for p in item.get("ports") or [])
            for endpoint in item.get("endpoints") or []:
                conditions = endpoint.get("conditions", {})
                ready = conditions.get("ready")
                if ready is False or conditions.get("terminating") is True:
                    continue
                target = endpoint.get("targetRef") or {}
                # Kubernetes may route to endpoints with unset readiness.
                # Require the controller to confirm readiness explicitly.
                if not (ready is True and has_port and target.get("kind") == "Pod"):
                    return None
                serving[service].add((target.get("name"), target.get("uid")))
        expected = set(pods.items())
        return pods if all(targets == expected for targets in serving.values()) else None

    def wait_ready(self, count):
        self.readiness_stage = "installation"
        try:
            return wait_for(f"{count} ready API endpoints at the current generation", 300, lambda: self.ready(count), 2)
        except Failed:
            # The normal workflow diagnostics run after the trap has undone
            # this transition. The failed check remains final for this run.
            try:
                snapshot = readiness_counts(self.api_pods())
            except (Failed, OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, subprocess.SubprocessError):
                snapshot = None
            print("API readiness at failure:", json.dumps({"desired": count, "stage": self.readiness_stage,
                                                           "counts": snapshot}, sort_keys=True), file=sys.stderr)
            raise

    def scale_baseline(self, previous):
        expect(self.resource()["spec"].get("maxReplicas") == 5, "Missing planned capacity for five replicas")
        pods = self.ready(previous)
        expect(pods, "API was not ready before scale")
        return self.ready_revision, pods

    def scale(self, previous, count):
        if previous != count:
            patch = json.dumps([
                {"op": "test", "path": "/metadata/uid", "value": self.uid},
                {"op": "test", "path": "/spec/replicas", "value": previous},
                {"op": "replace", "path": "/spec/replicas", "value": count},
            ])
            self.k("patch", INSTALLATION, "--type=json", "--patch", patch)
        return self.wait_ready(count)

    def return_to_measured_pod(self, baseline):
        """Keep the original one-pod placement comparable across CPU controls."""
        original = read(self.work / "binding-early-served-1-1.json")
        expect(read(self.work / "binding-early-installation-1-1.json") == self.uid
               and read(self.work / "binding-early-installation-3-5.json") == self.uid
               and read(self.work / "binding-early-served-3-5.json") == baseline
               and len(original) == 1 and original.items() <= baseline.items(),
               "Throughput series lost its original API pod")
        name, uid = next(iter(original.items()))
        current = {pod["metadata"]["name"]: pod["metadata"] for pod in self.api_pods()}
        expect({key: meta["uid"] for key, meta in current.items()} == baseline
               and all(DELETION_COST not in meta["annotations"] and not meta.get("deletionTimestamp")
                       for meta in current.values()), "Throughput pod set or deletion costs changed")
        # Pod deletion cost is a preference. Verify the survivor separately.
        # A per-attempt value also identifies a patch whose response was lost.
        value = str(1 + int.from_bytes(os.urandom(3), "big"))
        marker = self.work / PREFERENCE
        expect(not os.path.lexists(marker), "Outstanding throughput pod preference")
        version = current[name]["resourceVersion"]
        write(marker, [self.uid, name, uid, version, value])
        try:
            self.patch_preference(name, uid,
                                  {"op": "test", "path": "/metadata/resourceVersion", "value": version},
                                  {"op": "add", "path": COST_PATH, "value": value})
            pods = self.scale(5, 1)
            expect(pods == original, "ReplicaSet did not retain the measured API pod")
            return pods
        finally:
            self.clear_preference()

    def patch_preference(self, name, uid, *changes):
        self.k("patch", "pod/" + name, "--type=json", "--patch", json.dumps([
            {"op": "test", "path": "/metadata/uid", "value": uid}, *changes,
        ]))

    def clear_preference(self):
        # The shell restore trap can resume cleanup if kubectl was interrupted.
        marker = self.work / PREFERENCE
        if not os.path.lexists(marker):
            return
        expect(marker.is_file() and not marker.is_symlink(), "Invalid pod preference record")
        installation, name, uid, version, value = read(marker)
        expect(installation == self.uid and POD.fullmatch(name) and uid and version
               and re.fullmatch(r"[1-9][0-9]{0,7}", value)
               and read(self.work / "binding-early-served-1-1.json") == {name: uid},
               "Pod preference belongs to a different installation or series")

        def cleared():
            try:
                for pod in self.api_pods():
                    meta = pod["metadata"]
                    if (meta["name"], meta["uid"]) != (name, uid):
                        continue
                    # An unanswered ADD can still succeed at this version.
                    # Only a later version proves that its test cannot pass.
                    if meta["resourceVersion"] == version:
                        return False
                    if meta["annotations"].get(DELETION_COST) == value:
                        self.patch_preference(name, uid,
                                              {"op": "test", "path": COST_PATH, "value": value},
                                              {"op": "remove", "path": COST_PATH})
                        return False  # Confirm removal after a lost response too.
                return True
            except (Failed, subprocess.SubprocessError):
                return False

        wait_for("confirmed cleanup of throughput pod preference", 45, cleared, poll=0.25)
        marker.unlink()

    def sample(self, start):
        expect(type(start) is int and start > 0, "Invalid registration start time")
        return self.query(f"""
            WITH root_locks AS MATERIALIZED (
              SELECT mode,granted,waitstart,pid,virtualtransaction FROM pg_locks
              WHERE locktype='advisory'
                AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                AND classid=1262569283::oid AND objid=0 AND objsubid=2
                AND mode IN ('ShareLock','ExclusiveLock')
            ), root_holders AS MATERIALIZED (
              -- Conflict with another backend's waiter in the root lock snapshot.
              SELECT h.mode,h.pid,h.virtualtransaction,EXISTS (
                SELECT 1 FROM root_locks w WHERE NOT w.granted AND w.pid IS DISTINCT FROM h.pid
                  AND (h.mode='ExclusiveLock' OR w.mode='ExclusiveLock')
              ) AS blocking FROM root_locks h WHERE h.granted
            ), root_holder_counts AS (
              SELECT count(DISTINCT (pid,virtualtransaction)) FILTER (WHERE blocking) AS blocking_holders,
                count(*) FILTER (WHERE mode='ShareLock') AS granted_shared_holders,
                count(*) FILTER (WHERE mode='ExclusiveLock') AS granted_exclusive_holders,
                count(*) FILTER (WHERE mode='ShareLock' AND blocking) AS blocking_shared_holders,
                count(*) FILTER (WHERE mode='ExclusiveLock' AND blocking) AS blocking_exclusive_holders
              FROM root_holders
            ), activity AS MATERIALIZED (
              SELECT a.pid,a.state,a.wait_event_type,
                a.usename IN ('kaname_runtime','kaname_role_writer','kaname_migrator') AS counted_connection,
                CASE WHEN a.state='active' AND a.wait_event_type='Lock' AND a.wait_event='advisory'
                  AND EXISTS (
                    SELECT 1 FROM root_locks w WHERE NOT w.granted AND w.mode='ExclusiveLock'
                      AND w.pid=a.pid AND a.query_start<=w.waitstart
                  )
                THEN CASE
                  -- awaitSnapshotWriters and the legacy AuthorityWriter send the same statement.
                  WHEN a.query COLLATE "C"='SELECT pg_catalog.pg_advisory_xact_lock($1::int, $2::int)'
                    THEN 'snapshot_barrier_or_legacy_fence'
                  -- Identity and binding apply share the typed entry. The operation kind is bound.
                  WHEN a.query COLLATE "C" IN (
                    'SELECT kaname.authority_protocol_enter_typed_v2($1,$2::text[],$3::jsonb,$4,$5,$6,$7,$8)',
                    'SELECT kaname.authority_protocol_enter_typed_v3($1,$2::text[],$3::jsonb,$4,$5,$6,$7,$8)',
                    'SELECT kaname.authority_protocol_enter_full_v2($1,$2::text[],$3::jsonb,$4,$5,$6,$7,$8,$9::jsonb)',
                    'SELECT kaname.authority_protocol_enter_full_v3($1,$2::text[],$3::jsonb,$4,$5,$6,$7,$8,$9::jsonb)'
                  ) THEN 'writer_admission'
                END END AS root_exclusive_kind
              FROM pg_stat_activity a WHERE a.datname=current_database()
            ), root_waiter_counts AS (
              SELECT count(*) FILTER (WHERE w.mode='ShareLock') AS shared_waiters,
                count(*) FILTER (WHERE w.mode='ExclusiveLock') AS exclusive_waiters,
                greatest(0,floor(extract(epoch FROM clock_timestamp()-min(w.waitstart))*1000))::bigint AS oldest_wait_ms,
                count(*) FILTER (WHERE a.root_exclusive_kind='snapshot_barrier_or_legacy_fence')
                  AS snapshot_barrier_or_legacy_fence_waiters,
                count(*) FILTER (WHERE a.root_exclusive_kind='writer_admission') AS writer_admission_waiters,
                count(*) FILTER (WHERE w.mode='ExclusiveLock' AND a.root_exclusive_kind IS NULL)
                  AS other_exclusive_waiters
              FROM root_locks w LEFT JOIN activity a ON a.pid=w.pid AND w.mode='ExclusiveLock'
              WHERE NOT w.granted
            )
            SELECT json_build_object(
              'at',extract(epoch FROM statement_timestamp()),
              'root_revision',(kaname.authority_binding_epoch_read(ARRAY[]::text[])->>'')::bigint,
              'root_advisory_waits',(SELECT json_build_object(
                'shared_waiters',shared_waiters,
                'exclusive_waiters',exclusive_waiters,
                'oldest_wait_ms',oldest_wait_ms,
                'blocking_holders',blocking_holders
              ) FROM root_waiter_counts CROSS JOIN root_holder_counts),
              'root_advisory_attribution',(SELECT json_build_object(
                'granted_shared_holders',granted_shared_holders,
                'granted_exclusive_holders',granted_exclusive_holders,
                'blocking_shared_holders',blocking_shared_holders,
                'blocking_exclusive_holders',blocking_exclusive_holders,
                'snapshot_barrier_or_legacy_fence_waiters',snapshot_barrier_or_legacy_fence_waiters,
                'writer_admission_waiters',writer_admission_waiters,
                'other_exclusive_waiters',other_exclusive_waiters
              ) FROM root_waiter_counts CROSS JOIN root_holder_counts),
              'connections',(SELECT json_build_object(
                  'open',count(*),'active',count(*) FILTER(WHERE state='active'),
                  'waiting',count(*) FILTER(WHERE wait_event_type='Lock'),
                  'available_slots',current_setting('max_connections')::int
                      -current_setting('superuser_reserved_connections')::int-current_setting('reserved_connections')::int)
                FROM activity WHERE counted_connection),
              'active',(SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE'),
              'pending',count(*) FILTER (WHERE completed<requested),
              'oldest',coalesce(extract(epoch FROM statement_timestamp()-min(queued_at)
                      FILTER (WHERE completed<requested)),0),
              'busy',count(DISTINCT holder) FILTER (WHERE lease_until>statement_timestamp()),
              'completed',coalesce(sum(successes),0),
              'failures',coalesce(max(failures),0),
              'failed_pass',(SELECT count(*) FROM kaname.binding_reconcile_report WHERE finished_at>=to_timestamp({start})
                AND finished_at<=statement_timestamp() AND finished_at<to_timestamp({start+DURATION})
                AND (failed<>0 OR deferred<>0 OR expected=0 OR examined<>expected OR converged<>expected OR witnessed<>expected)),
              'pass',(SELECT json_build_object('started',extract(epoch FROM started_at),
                  'finished',extract(epoch FROM finished_at),'expected',expected,'examined',examined,
                  'converged',converged,'witnessed',witnessed)
                FROM kaname.binding_reconcile_report WHERE started_at>=to_timestamp({start})
                ORDER BY finished_at DESC LIMIT 1)
            ) FROM kaname.binding_reconcile_work;
        """)

    def enqueue(self, values):
        return self.query(f"""
            {tooling("interrupt").enqueue_jobs_sql(values)}
            SELECT json_build_object(
                'jobs',json_object_agg(binding_id,json_build_array(requested,successes,recoveries,completed)),
                'enqueued_us',(extract(epoch FROM statement_timestamp())*1e6)::bigint,
                'initial_revision',(kaname.authority_binding_epoch_read(ARRAY[]::text[])->>'')::bigint,
                'initial_pending',(SELECT count(*) FROM kaname.binding_reconcile_work WHERE completed<requested),
                'initial_population',{tooling("cohort").population_sql()},
                'active_passes',(SELECT count(*) FROM kaname.binding_reconcile_schedule
                                  WHERE pass_id IS NOT NULL AND finished_at IS NULL),
                'initial_fixture',{tooling("cohort").fixture_sql(values)}) FROM jobs;
        """)

    def benchmark(self, replicas):
        pods = self.wait_ready(replicas)
        cohort = self.work / "binding-cohort.json"
        if replicas == 1:
            ids = self.query("""
                SELECT coalesce(json_agg(id ORDER BY id),'[]'::json) FROM (
                  SELECT DISTINCT ON (a.id) b.id FROM kaname.access_bindings b
                  JOIN kaname.accounts a ON a.id=b.resource_id
                  JOIN kaname.users u ON u.id=a.owner_user_id AND u.id=b.subject_id
                  WHERE b.resource_type='account' AND b.status='ACTIVE'
                  AND b.role_id='rol'||substr(md5('owner'),1,17)
                  AND a.name LIKE 'personal-cloud-%'
                  AND u.email NOT LIKE 'binding-inviter-%' ORDER BY a.id,b.id LIMIT 12
                ) owners;
            """)
            expect(len(ids) == 12, "The initial twelve independent account owners are missing")
            write(cohort, ids)
        ids = read(cohort)
        values = cohort_values(ids)
        checker = tooling("cohort")
        trial = tooling("trial")
        baseline = read(self.work / "binding-population.json")
        checker.check_baseline(baseline, read(self.work / "binding-original-28.json"),
                               installation=self.uid, revision=os.environ["GITHUB_SHA"],
                               plan=read(self.work / "binding-invitations.json"))
        rates, overlaps, workers = [], [], set()
        evidence = {"replicas": replicas, "ids": ids, "pods": sorted(pods), "trials": []}
        trial_path = self.work / f"binding-trials-{replicas}.json"
        admission_path = self.work / f"binding-trial-admissions-{replicas}.json"
        # A fresh run can reuse this directory after an unsubmitted group.
        write(admission_path, [])
        rejected = []
        history = {}
        iteration = None
        try:
            with trial.TrialDiagnostics(self, pods) as observer:
                for iteration in range(4):
                    refusals = Counter()
                    deadline = time.monotonic() + 90
                    fixture = evidence.get("fixture")
                    try:
                        while True:
                            wait_until("a comparable scheduled sweep boundary", deadline,
                                       lambda expires: checker.ready_for_trial(self, deadline=expires, refusals=refusals))
                            if iteration:
                                observer.start(deadline=deadline)
                            expect(time.monotonic() < deadline, "Cohort admission expired before submission")
                            completion_deadline = time.monotonic() + 300
                            batch = checker.enqueue_trial(self, values, deadline=deadline)
                            answered_in_time = time.monotonic() < deadline
                            if not checker.proven_enqueue_refusal(batch, refusals):
                                if iteration:
                                    evidence["trials"].append(batch)
                                else:
                                    evidence["warmup"] = batch
                                write(trial_path, evidence)
                                expect(answered_in_time, "Cohort submission answered after the admission deadline")
                                break

                            # Only this SQL outcome proves that no group was
                            # queued and a fresh resource boundary is safe.
                            refusals["at_submission"] += 1
                            rejected.append({"iteration": iteration, "snapshot": batch})
                            write(admission_path, rejected)
                            print(json.dumps({"replicas": replicas, "iteration": iteration, "enqueue_refused":
                                              sorted(name for name, blocked in batch["admission_refusal"].items()
                                                     if blocked)}, sort_keys=True), flush=True)
                            expect(answered_in_time, "Cohort submission answered after the admission deadline")
                            expect(checker.matches_initial_baseline(batch, baseline),
                                   "The active population, revision or invitations changed before cohort submission")
                            checked_fixture = checker.aligned_fixture(batch["initial_fixture"], ids)
                            expect(fixture is None or fixture == checked_fixture,
                                   "The owner binding fixture changed before cohort submission")
                            fixture = checked_fixture
                            if iteration:
                                observer.discard_unenqueued()
                    except Failed as exc:
                        summary = json.dumps(dict(refusals), sort_keys=True, separators=(",", ":"))
                        raise Failed(f"{exc} (replicas={replicas}, iteration={iteration}, blocked={summary})") from exc
                    expect(isinstance(batch, dict) and "admission_refusal" not in batch
                           and isinstance(batch.get("jobs"), dict),
                           "The scheduled background changed at cohort submission")
                    jobs = batch["jobs"]
                    expect(set(jobs) == set(ids) and all(type(row) is list and len(row) == 4 and
                           all(type(n) is int and n >= 0 for n in row) for row in jobs.values()),
                           "Incomplete account cohort")
                    expect(fixture is None or checker.aligned_fixture(batch["initial_fixture"], ids) == fixture,
                           "The owner binding fixture changed at cohort submission")
                    jobs_sql = ",".join(f"('{i}',{row[0]})" for i, row in jobs.items())

                    try:
                        result = observe_cohort(self, checker, values, jobs_sql, batch, completion_deadline)
                        end = result.pop("last_us")
                        batch.update(result)
                    finally:
                        write(trial_path, evidence)
                    if iteration:
                        batch["resources"] = observer.finish(batch["enqueued_us"] / 1e6, end / 1e6)
                    else:
                        evidence["fixture"] = batch["initial_fixture"]
                    write(trial_path, evidence)
                    summary, latest, _, _ = checker.summarize(
                        batch, ids, sorted(pods), history, trial.validate_trial_diagnostics if iteration else None)
                    expect(latest == end, "The measured receipt boundary changed")
                    checker.link_baseline(baseline, [evidence])
                    print(json.dumps({"replicas": replicas, "iteration": iteration, "warmup": iteration == 0,
                                      "confirmed": summary["confirmed"], "concurrent": summary["concurrent"],
                                      "per_second": summary["per_second"],
                                      "enqueue_to_ack_per_second": summary["enqueue_to_ack_per_second"]},
                                     sort_keys=True), flush=True)
                    if iteration:
                        workers.update(row["worker"] for row in batch["receipts"])
                        overlaps.append(summary["concurrent"])
                        rates.append(summary["per_second"])
                    expect(checker.aligned_fixture(batch["initial_fixture"], ids) == evidence["fixture"]
                           == checker.aligned_fixture(batch["fixture"], ids),
                           "The measured owner binding fixture changed")
        except (trial.TrialDiagnosticsError, ValueError, TypeError, KeyError, IndexError) as exc:
            detail = ("Incomplete trial resource observations" if isinstance(exc, trial.TrialDiagnosticsError)
                      else "Invalid trial evidence")
            location = trial_check_location(exc, checker, trial)
            raise Failed(f"{detail} (replicas={replicas}, iteration={iteration}, check={location})") from None
        write(trial_path, evidence)
        expect(self.ready(replicas) == pods and workers == set(pods),
               "Not all ready replicas completed measured work")
        expect(max(overlaps) == replicas, "The benchmark did not show all replicas working concurrently")
        result = {"replicas": replicas, "bindings": len(ids), "workers": len(workers), "concurrent": max(overlaps),
                  "rates": rates, "median_per_second": median(rates)}
        # The IDs stay in the private workspace for the independent cross-run
        # check. Publish only aggregate rates and counts to stdout.
        write(self.work / f"binding-rate-{replicas}.json", {**result, "ids": ids})
        print(json.dumps(result, sort_keys=True), flush=True)

    def interrupt(self):
        # The separate PostgreSQL test controls the exact COMMIT/ACK boundary.
        pods = self.wait_ready(3)
        values = cohort_values(read(self.work / "binding-cohort.json"))
        start = int((self.work / "binding-start").read_text(encoding="ascii").strip())
        interrupt = tooling("interrupt")
        try:
            row, replay, replacement, ready_at_ns = interrupt.run(
                self, pods, values, start * NS, (start + DURATION) * NS)
        except interrupt.InterruptFailed as error:
            raise Failed(str(error)) from error
        started = row["delete_started_at_ns"]
        result = {"started": started / NS, "recovery_seconds": (replay["completed_at_ns"] - started) / NS,
                  "finished": ready_at_ns / NS, "recovered": True, "claimed_generation": row["generation"],
                  "completed_generation": replay["generation"], "before": pods, "after": replacement,
                  "lost": row["pod"], "binding": row["binding"], "prior_recoveries": row["recoveries"],
                  "ready_at_ns": ready_at_ns, **{key: row[key] for key in (
                      "claimed_at_ns", "selected_at_ns", "lease_until_ns",
                      "delete_started_at_ns", "delete_returned_at_ns")}}
        write(self.work / "binding-recovery.json", result)
        return replacement

    def observe(self, start):
        samples = []
        root_waits = []
        root_attribution = []
        delay = start - time.time()
        expect(-10 < delay < 60, "Registration load start is outside the expected schedule")
        time.sleep(max(0, delay))
        initial = self.ready(3)
        expect(initial, "Missing ready endpoints at the beginning of the window")
        topology = {"initial_pods": initial, "initial_ready_at_ns": time.time_ns()}
        deadline = time.monotonic() + DURATION + 15
        reported_failures = attempts = 0
        while time.monotonic() < deadline:
            sample = self.sample(start)
            root_waits.append((sample["at"], sample.pop("root_advisory_waits", None)))
            root_attribution.append((sample["at"], sample.pop("root_advisory_attribution", None)))
            if len(samples) % 20 == 0:
                print(json.dumps(sample, sort_keys=True), flush=True)
            samples.append(sample)
            if sample["at"] >= start + DURATION:
                print(json.dumps({"root_advisory_wait_minutes": root_wait_minutes(start, root_waits)},
                                 sort_keys=True), flush=True)
                print(json.dumps({"root_advisory_attribution_minutes":
                                 root_wait_minutes(start, root_attribution, ROOT_ATTRIBUTION_FIELDS)},
                                 sort_keys=True), flush=True)
            # An unsuccessful P8 is already a failed window. Capture the
            # matching ACKs before census retention can discard the evidence,
            # even when the client report will prevent the final evaluation.
            if sample["failed_pass"] > reported_failures:
                reported_failures, attempts = sample["failed_pass"], 3
            while attempts:
                counters = tooling("pass-failures").collect(self, start, sample)
                print(json.dumps({"p8_failures": counters}, sort_keys=True), flush=True)
                # Retry an unavailable or incomplete join on later snapshots.
                # Never overwrite the failed sample or block new measurements.
                incomplete = any(counters.get(k, 0) for k in ("unavailable", "missing", "ambiguous", "census_missing",
                                                              "observation_missing", "attempt_missing"))
                attempts = attempts - 1 if incomplete else 0
                if sample["at"] < start + DURATION:
                    break
                # On the last snapshot no later sample can retry the query.
                if attempts:
                    time.sleep(0.25)
            if sample["at"] >= start + DURATION:
                topology.update(final_pods=self.ready(3), final_ready_at_ns=time.time_ns())
                expect(topology["final_pods"], "Missing ready endpoints at the end of the window")
                write(self.work / "binding-window-topology.json", topology)
                write(self.work / "binding-queue.json", samples)
                return
            time.sleep(2)
        raise Failed("The CNPG observations did not reach the scheduled end of registration load")

    def diagnostics(self, load, samples):
        start, end = load["start_at_unix_ns"], load["end_at_unix_ns"]
        expect(type(start) is int and type(end) is int and 0 < start < end < 2**63
               and end - start == DURATION * NS, "Invalid database observation window")
        sql = Path(__file__).with_name("binding-observations.sql").read_text(encoding="utf8")
        measurements = self.query(sql.replace("$1", str(start)).replace("$2", str(end)))
        connections = [s["connections"] for s in samples]
        expect(len(connections) >= 150 and all(
            set(c) == {"open", "active", "waiting", "available_slots"}
            and all(type(n) is int for n in c.values())
            and 0 <= c["waiting"] <= c["active"] <= c["open"] <= c["available_slots"]
            and c["open"] > 0 and c["available_slots"] == connections[0]["available_slots"]
            for c in connections), "Incomplete or inconsistent database connection samples")
        measurements["connections"] = {
            "samples": len(connections), "available_slots": connections[0]["available_slots"],
            **{f"max_{name}": max(c[name] for c in connections) for name in ("open", "active", "waiting")},
        }
        return measurements

    def complete(self, load):
        # The immutable inventory and deadline originate at scale-down,
        # including the time consumed by the final API and quota probes.
        drain = tooling("drain").finish(self)
        write(self.work / "binding-drained.json", drain)
        result = self.confirm_registrations(load)
        result["inventory"] = drain["closed_pairs"]
        return result

    def confirm_registrations(self, load):
        run_id = load["run_id"]
        registrations = load["registrations"]
        expect(RUN.fullmatch(run_id) and registrations and all(USER.fullmatch(row["user_id"])
               and type(row["slot"]) is int and 0 <= row["slot"] < 450 and type(row["invited"]) is bool
               and row["invited"] == (row["slot"] % 15 != 0) for row in registrations)
               and len({row["slot"] for row in registrations}) == len(registrations)
               and len({row["user_id"] for row in registrations}) == len(registrations),
               "Invalid synthetic registration inventory")
        registered = ",".join(f"('{row['user_id']}',{row['slot']},{str(row['invited']).lower()})" for row in registrations)
        result = self.query(f"""
            WITH requested(subject,slot,invited) AS (VALUES {registered}), observed AS (
                SELECT r.*,u.account_id,u.invite_status,u.invited_by,u.email_verified_at,
                       a.owner_user_id,p.id AS project
                FROM requested r LEFT JOIN kaname.users u ON u.id=r.subject
                  AND u.email=format('binding-reg-{run_id}-%s@kaname.example.test',r.slot)
                LEFT JOIN kaname.accounts a ON a.id=u.account_id
                LEFT JOIN kaname.projects p ON p.account_id=a.id AND p.name='default'
            ), registered AS (
                SELECT o.* FROM observed o
                WHERE o.email_verified_at IS NULL
                  AND (SELECT count(*)=1 FROM kaname.user_login_methods m WHERE m.user_id=o.subject)
                  AND (SELECT count(*)=1 AND bool_and(a.tenant_account_id=o.account_id
                             AND (a.event_payload->'invited') IS NOT DISTINCT FROM to_jsonb(o.invited)
                             AND EXISTS(SELECT FROM kaname.human_sessions s WHERE s.user_id=o.subject
                                 AND s.id=a.event_payload->>'session_id' AND s.assurance_level='1'))
                       FROM kaname.audit_outbox a WHERE a.event_type='iam.user.registered'
                           AND a.event_payload->>'user_id'=o.subject)
                  AND EXISTS(SELECT FROM kaname.memberships m
                      WHERE m.user_id=o.subject AND m.account_id=o.account_id AND
                      -- Registration creates a login and a session. An invite
                      -- becomes an active membership only after email verification.
                      CASE WHEN o.invited THEN m.state='PENDING' AND o.invite_status='PENDING'
                           AND m.invited_by=o.invited_by AND o.invited_by=o.owner_user_id
                           AND NOT EXISTS(SELECT FROM kaname.accounts owned WHERE owned.owner_user_id=o.subject)
                           AND NOT EXISTS(SELECT FROM kaname.access_bindings b
                               WHERE b.subject_type='user' AND b.subject_id=o.subject AND b.status='ACTIVE')
                      ELSE m.state='ACTIVE' AND o.invite_status='ACTIVE' AND o.owner_user_id=o.subject
                      END)
            ), grants AS (
                SELECT r.subject,r.project,b.id AS binding
                FROM registered r JOIN kaname.access_bindings b ON b.subject_id=r.subject
                    AND b.resource_type='project' AND b.role_id='rol21232f297a57a5a74' AND b.status='ACTIVE'
                WHERE NOT r.invited AND r.owner_user_id=r.subject AND b.resource_id=r.project
            ), census AS (
                {PERSONAL_CENSUS}
            )
            SELECT json_build_object('personal',count(*),
                'invalid',count(*) FILTER(WHERE {INVALID_GRANT}),
                'registrations',(SELECT count(*) FROM registered),
                'invited',(SELECT count(*) FROM registered WHERE invited AND subject<>owner_user_id))
            FROM census;
        """)
        return result


def evaluate(load, rights, recovery, samples, benchmarks, stages, drained):
    measurements = _window_measurements(load, rights, recovery, samples, benchmarks, stages, drained)
    ratio, five_ratio = measurements["speedup"], measurements["five_vs_one_speedup"]
    expect(ratio > 1 and five_ratio > 1,
           f"Adding workers did not improve measured throughput, three={ratio:.3f}, five={five_ratio:.3f}")
    return measurements


def _window_measurements(load, rights, recovery, samples, benchmarks, stages, drained):
    start, end = load["start_at_unix_ns"], load["end_at_unix_ns"]
    expect(load["passed"] and end - start == DURATION * NS and 0 < load["max_commit_gap_upper_bound_ns"] < 5 * NS,
           "Registration window is incomplete")
    expect(load["fresh_registered"] >= 28 and load["invited_registered"] >= 400,
           "Both personal and invited registrations must succeed throughout the test")
    expect(drained["registrations"] == len(load["registrations"]) and drained["personal"] == load["fresh_registered"]
           and drained["invited"] == load["invited_registered"] and drained["invalid"] == 0,
           "The database did not confirm registrations and personal grants")
    previous = start
    for name in ("allow", "deny"):
        phase = rights[name]
        expect(phase["observed_replicas"] == 3 and previous <= phase["started_at_unix_ns"] <= phase["operation_done_at_unix_ns"]
               <= phase["observed_at_unix_ns"] < end and 0 < phase["latency_ms"] < 60_000,
               "Access change was not observed during registration traffic")
        previous = phase["observed_at_unix_ns"]
    expect(recovery["recovered"] is True and 0 < recovery["claimed_generation"] == recovery["completed_generation"]
           and start/NS < recovery["started"] < recovery["finished"] < end/NS
           and 0 < recovery["recovery_seconds"] <= 300,
           "Busy worker replacement was not proven during traffic")
    expect(len(samples) >= 150 and 0 <= samples[0]["at"] - start/NS < 15 and 0 <= samples[-1]["at"] - end/NS < 15
           and all(0 < b["at"] - a["at"] < 15 for a, b in zip(samples, samples[1:])),
           "Queue observations have a gap")
    usable = [s for s in samples if start/NS <= s["at"] < end/NS]
    completed = usable[-1]["completed"] - usable[0]["completed"]
    stable = [s for s in usable if not recovery["started"] <= s["at"] <= recovery["finished"]]
    expect(completed > 0 and max(s["busy"] for s in stable) == 3,
           "Three concurrent consumers were not observed in the load window")
    expect(any(p and start/NS < p["started"] <= p["finished"] <= s["at"]
               and 0 < p["expected"] == p["examined"] == p["converged"] == p["witnessed"]
               for s in usable for p in [s["pass"]]),
           "No full pass started and completed during continued registration traffic")
    # Invited signups build traffic but do not necessarily alter the root
    # revision. Each 90s slice needs fresh registrations, revision advances,
    # and acknowledgements from the real consumers.
    for offset in range(0, DURATION, 90):
        left, right = start + offset * NS, start + (offset + 90) * NS
        observed = [s for s in usable if left <= s["at"] * NS < right]
        expect(len(observed) > 1, "Dependency observation interval is missing")
        fresh = sum(not r["invited"] and observed[0]["at"] * NS < r["post_started_at_unix_ns"]
                    and r["response_received_at_unix_ns"] < observed[-1]["at"] * NS for r in load["registrations"])
        expect(fresh and observed[-1]["root_revision"] > observed[0]["root_revision"]
               and observed[-1]["completed"] > observed[0]["completed"],
               f"Registration, root revision or queue progress missing in interval {offset // 90 + 1}")
    oldest = max(s["oldest"] for s in samples)
    expect(oldest <= 600 and all(s["pending"] <= s["active"] + 5 and not s["failed_pass"] for s in samples),
           f"Queue exceeded its bound or a full pass failed, oldest={oldest:.1f}s")
    expect(stages == list(SCALE), "The installation did not confirm the requested scale sequence")
    expect(len(benchmarks) == 3, "Missing topology benchmarks")
    ids = benchmarks[0]["ids"]
    cohort_values(ids)
    expect(type(drained["inventory"]) is int and drained["inventory"] >= len(ids), "Empty or incomplete final inventory")
    expect(all(
        bench["replicas"] == bench["workers"] == bench["concurrent"] == size
        and bench["ids"] == ids and len(ids) == bench["bindings"] and len(bench["rates"]) >= 3
        and all(type(rate) in (int, float) and math.isfinite(rate) and rate > 0 for rate in bench["rates"])
        and bench["median_per_second"] == median(bench["rates"])
        for bench, size in zip(benchmarks, (1, 3, 5), strict=True)),
        "Benchmarks must cover the same cohort and all API replicas")
    solo, trio, five = (bench["median_per_second"] for bench in benchmarks)
    ratio = trio / solo
    five_ratio = five / solo
    # Only aggregate numbers are exported. No worker credentials, user ids,
    # raw logs, URLs or responses leave the isolated runner.
    return {
        "duration_seconds": (end-start)/NS, "scale": stages,
        "fresh": load["fresh_registered"], "invited": load["invited_registered"],
        "max_commit_gap_bound_seconds": load["max_commit_gap_upper_bound_ns"]/NS,
        "allow_ms": rights["allow"]["latency_ms"], "deny_ms": rights["deny"]["latency_ms"],
        "rights_replicas": rights["deny"]["observed_replicas"],
        "recovery_seconds": recovery["recovery_seconds"], "max_pending": max(s["pending"] for s in samples),
        "max_oldest_seconds": oldest, "samples": len(samples), "max_busy": max(s["busy"] for s in stable),
        "completed_during_load": completed,
        "root_revision_increase": usable[-1]["root_revision"] - usable[0]["root_revision"],
        "drained": drained["inventory"], "cohort": benchmarks[0]["bindings"],
        "one_per_second": solo, "three_per_second": trio, "five_per_second": five, "speedup": ratio,
        "five_vs_one_speedup": five_ratio, "five_vs_three_speedup": five / trio,
    }


def stop_observer(site, observer):
    # DROP TRIGGER takes an exclusive lock. Retry idempotent cleanup after the clients have left.
    for attempt in range(3):
        try:
            observer.cleanup(site)
            return
        except Failed as exc:
            if "SQLSTATE 55P03" not in str(exc) or attempt == 2:
                raise


def stop_census(site):
    # Remove any registration observer objects before dropping the shared P8 schema.
    for observer in (tooling("commit-observer"), tooling("window")):
        stop_observer(site, observer)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    commands = args.add_subparsers(dest="action", required=True)
    scale = commands.add_parser("scale")
    scale.add_argument("from_count", type=int, choices=(1, 3, 5))
    scale.add_argument("to_count", type=int, choices=(1, 3, 5))
    scale.add_argument("--deleted-binding-state", type=Path)
    probe = commands.add_parser("confirm-pods")
    probe.add_argument("previous", type=int, choices=(1, 3, 5))
    probe.add_argument("count", type=int, choices=(1, 3, 5))
    probe.add_argument("pods", nargs="+")
    benchmark = commands.add_parser("benchmark")
    benchmark.add_argument("replicas", type=int, choices=(1, 3, 5))
    observe = commands.add_parser("observe")
    observe.add_argument("start", type=int)
    verify = commands.add_parser("verify")
    verify.add_argument("--collect-performance-diagnostics", action="store_true",
                        help="collect private window evidence before the public AA-11 growth verdict")
    for command in ("interrupt", "restore", "start-census", "stop-census", "start-commit-observer",
                    "stop-commit-observer", "registration-commits"):
        commands.add_parser(command)
    request = args.parse_args()
    site = Installation()
    throughput = os.environ.get("KANAME_BINDING_MEASUREMENT") == "throughput"
    prefix = "binding-early" if throughput else "binding"
    if request.action == "scale":
        old, new = request.from_count, request.to_count
        baseline = site.scale_baseline(old)
        if not throughput and (old, new) == (3, 1):
            drain = tooling("drain")
            expect(request.deleted_binding_state is not None, "Missing selector deletion handoff")
            deletion = drain.read_deletion_handoff(request.deleted_binding_state)
            before = drain.before_scale(site, deleted_binding=deletion["binding_id"],
                                        project_id=deletion["project_id"], reader_id=deletion["reader_id"])
            pods = site.scale(old, new)
            drain.capture(site, drain.clock_ns(), pods, before)
        elif throughput and (old, new) == (5, 1):
            # Give the temporary preference a chance to unwind on termination.
            previous = signal.signal(signal.SIGTERM, lambda signum, _: sys.exit(128 + signum))
            try:
                pods = site.return_to_measured_pod(baseline[1])
            finally:
                signal.signal(signal.SIGTERM, previous)
        else:
            pods = site.scale(old, new)
        verify_scale(old, new, baseline, (site.ready_revision, pods))
        print(f"API scale {old}->{new}: stable revision and ReplicaSet, retained={min(old, new)}", file=sys.stderr)
        write(site.work / f"{prefix}-ready-{old}-{new}.json", pods)
        write(site.work / f"{prefix}-installation-{old}-{new}.json", site.uid)
        print("\n".join(sorted(pods)))
    elif request.action == "confirm-pods":
        stage = f"{request.previous}-{request.count}"
        pods = read(site.work / f"{prefix}-ready-{stage}.json")
        probe = read(site.work / f"{prefix}-probe-{stage}.json")
        expect(read(site.work / f"{prefix}-installation-{stage}.json") == site.uid
               and request.pods == sorted(pods) and site.ready(request.count) == pods
               and type(probe.get("authorized_replicas")) is int and probe == {"authorized_replicas": request.count},
               "The authenticated API probes did not cover the same ready pod identities")
        write(site.work / f"{prefix}-served-{stage}.json", pods)
    elif request.action == "benchmark":
        expect(throughput, "Benchmark must use the initial, fixed population")
        site.benchmark(request.replicas)
    elif request.action == "start-census":
        tooling("window-check").check(site)
        tooling("window").install(site)
    elif request.action == "stop-census":
        stop_census(site)
    elif request.action == "start-commit-observer":
        tooling("commit-observer").install(site)
    elif request.action == "stop-commit-observer":
        stop_observer(site, tooling("commit-observer"))
    elif request.action == "observe":
        clock = tooling("commit-clock")
        try:
            with clock.monitor(site, request.start) as proof:
                site.observe(request.start)
        except clock.ClockError as exc:
            raise Failed(str(exc)) from None
        write(site.work / "binding-commit-clock.json", proof)
    elif request.action == "registration-commits":
        receipts = tooling("commit-observer").collect(site)
        write(site.work / "binding-registration-commits.json", receipts)
    elif request.action == "interrupt":
        print("\n".join(sorted(site.interrupt())))
    elif request.action == "restore":
        count = site.resource()["spec"]["replicas"]
        expect(count in SCALE, "Unexpected replica count during teardown")
        try:
            site.scale(count, 1)
        finally:
            if throughput:
                site.clear_preference()
    else:
        expect(site.ready(1), "Did not return to one replica")
        load = read(site.work / "binding-load.json")
        samples = read(site.work / "binding-queue.json")
        # The public reporter checks both growth boundaries after the window evidence is collected.
        evaluator = _window_measurements if request.collect_performance_diagnostics else evaluate
        result = evaluator(load, read(site.work / "binding-rights.json"), read(site.work / "binding-recovery.json"),
                           samples, [read(site.work / f"binding-rate-{n}.json") for n in (1, 3, 5)],
                           read(site.work / "binding-scale.json"), site.complete(load))
        window = tooling("window").collect(site, load, samples, read(site.work / "binding-recovery.json"),
                                           read(site.work / "binding-window-topology.json"))
        write(site.work / "binding-window.json", window)
        write(site.work / "binding-diagnostics.json", site.diagnostics(load, samples))
        write(site.work / "binding-results.json", result)
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        os.umask(0o077)
        main()
    except (Failed, OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        print("Binding distribution check failed:", exc if isinstance(exc, Failed) else type(exc).__name__,
              file=sys.stderr)
        sys.exit(1)
