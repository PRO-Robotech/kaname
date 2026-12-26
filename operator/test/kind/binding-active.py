#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the production queue in the isolated own Kind installation."""

import argparse
from collections import Counter
import json
import math
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import sys
import time

INSTALLATION = "kanameinstallation.install.kaname.cloud/kaname"
DEPLOYMENT = "deployment.apps/kaname-api"
REVISION = "install.kaname.cloud/revision"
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


class Failed(Exception):
    pass


def expect(condition, message):
    if not condition:
        raise Failed(message)


def write(path, result):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf8")
    temporary.replace(path)


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def wait_for(description, timeout, check, poll=1):
    deadline = time.monotonic() + timeout
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise Failed("Timeout waiting for " + description)
        time.sleep(poll)


def ready_condition(document, kind, generation=None):
    return any(c["type"] == kind and c["status"] == "True"
               and (generation is None or c.get("observedGeneration") == generation)
               for c in document["status"].get("conditions", []))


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

    def ready(self, count):
        installation = self.resource()
        generation = installation["metadata"]["generation"]
        status = installation["status"]
        expect(installation["metadata"]["uid"] == self.uid, "The test installation was replaced")
        if not (installation["spec"]["replicas"] == status["desiredReplicas"] == status["readyReplicas"] == count
                and status.get("observedGeneration") == generation
                and all(ready_condition(installation, condition, generation)
                        for condition in ("DatabaseReady", "MigrationsReady", "Ready"))):
            return None
        deployment = json.loads(self.k("get", DEPLOYMENT, "-o", "json"))
        expect(any(ref.get("controller") and ref["uid"] == self.uid for ref in deployment["metadata"]["ownerReferences"]),
               "The API deployment is not owned by the test installation")
        status = deployment["status"]
        if not (status.get("observedGeneration") == deployment["metadata"]["generation"]
                and all(status.get(replicas) == count
                        for replicas in ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas"))):
            return None
        revision = deployment["spec"]["template"]["metadata"]["annotations"][REVISION]
        items = json.loads(self.k("get", "pods", "-l", f"install.kaname.cloud/instance={self.uid},"
                                  "install.kaname.cloud/workload=api", "-o", "json"))["items"]
        if len(items) != count:
            return None
        pods = {}
        for pod in items:
            metadata = pod["metadata"]
            if (metadata.get("deletionTimestamp") or metadata.get("annotations", {}).get(REVISION) != revision
                    or not ready_condition(pod, "Ready") or not any(
                        c["name"] == "kaname" and c["ready"] for c in pod["status"].get("containerStatuses", []))):
                return None
            expect(POD.fullmatch(metadata["name"]), "Unexpected name for an API pod")
            pods[metadata["name"]] = metadata["uid"]
        endpoints = json.loads(self.k("get", "endpointslice.discovery.k8s.io", "-l",
                                     "kubernetes.io/service-name=kaname-api", "-o", "json"))["items"]
        serving = {e.get("targetRef", {}).get("uid") for item in endpoints for e in item["endpoints"]
                   if e["conditions"].get("ready") is True and not e["conditions"].get("terminating")}
        return pods if serving == set(pods.values()) else None

    def wait_ready(self, count):
        return wait_for(f"{count} ready API endpoints at the current generation", 300, lambda: self.ready(count), 2)

    def scale(self, previous, count):
        if previous != count:
            patch = json.dumps([
                {"op": "test", "path": "/metadata/uid", "value": self.uid},
                {"op": "test", "path": "/spec/replicas", "value": previous},
                {"op": "replace", "path": "/spec/replicas", "value": count},
            ])
            self.k("patch", INSTALLATION, "--type=json", "--patch", patch)
        return self.wait_ready(count)

    def sample(self, start):
        expect(type(start) is int and start > 0, "Invalid registration start time")
        return self.query(f"""
            SELECT json_build_object(
              'at',extract(epoch FROM statement_timestamp()),
              'root_revision',(kaname.authority_binding_epoch_read(ARRAY[]::text[])->>'')::bigint,
              'connections',(SELECT json_build_object(
                  'open',count(*),'active',count(*) FILTER(WHERE state='active'),
                  'waiting',count(*) FILTER(WHERE wait_event_type='Lock'),
                  'available_slots',current_setting('max_connections')::int
                      -current_setting('superuser_reserved_connections')::int-current_setting('reserved_connections')::int)
                FROM pg_stat_activity WHERE datname=current_database()
                  AND usename IN ('kaname_runtime','kaname_role_writer','kaname_migrator')),
              'active',(SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE'),
              'pending',count(*) FILTER (WHERE completed<requested),
              'oldest',coalesce(extract(epoch FROM statement_timestamp()-min(queued_at)
                      FILTER (WHERE completed<requested)),0),
              'busy',count(DISTINCT holder) FILTER (WHERE lease_until>statement_timestamp()),
              'completed',coalesce(sum(successes),0),
              'failures',coalesce(max(failures),0),
              'failed_pass',(SELECT count(*) FROM kaname.binding_reconcile_report WHERE finished_at>=to_timestamp({start})
                AND (failed<>0 OR deferred<>0 OR expected=0 OR examined<>expected OR converged<>expected OR witnessed<>expected)),
              'pass',(SELECT json_build_object('started',extract(epoch FROM started_at),
                  'finished',extract(epoch FROM finished_at),'expected',expected,'examined',examined,
                  'converged',converged,'witnessed',witnessed)
                FROM kaname.binding_reconcile_report WHERE started_at>=to_timestamp({start})
                ORDER BY finished_at DESC LIMIT 1)
            ) FROM kaname.binding_reconcile_work;
        """)

    def enqueue(self, values):
        # Only the runner requests new generations. All claims, processing,
        # publication and acknowledgements are performed by Kaname. Never
        # require simultaneous idleness of the entire cohort. A claim in
        # progress owns an older generation and cannot satisfy this request.
        return self.query(f"""
            WITH cohort(id) AS (VALUES {values}), jobs AS (
              INSERT INTO kaname.binding_reconcile_work AS w(binding_id,available_at)
              SELECT id,statement_timestamp()-interval '1 hour' FROM cohort
              ORDER BY id
              ON CONFLICT (binding_id) DO UPDATE SET requested=w.requested+1,
                queued_at=CASE WHEN w.completed=w.requested THEN statement_timestamp() ELSE w.queued_at END,
                available_at=least(w.available_at,excluded.available_at)
              RETURNING binding_id,requested,successes
            )
            SELECT json_object_agg(binding_id,json_build_array(requested,successes)) FROM jobs;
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
                  AND u.email NOT LIKE 'binding-inviter-%' ORDER BY a.id,b.id LIMIT 24
                ) owners;
            """)
            write(cohort, ids)
        ids = read(cohort)
        values = cohort_values(ids)
        rates, overlaps, workers = [], [], set()
        # One complete warm-up with the same workload at every topology.
        for iteration in range(4):
            jobs = self.enqueue(values)
            expect(set(jobs) == set(ids) and all(type(n) is int and n >= 0 for pair in jobs.values() for n in pair),
                   "Incomplete account cohort")
            jobs_sql = ",".join(f"('{i}',{generation},{successes})" for i, (generation, successes) in jobs.items())

            def observations():
                return self.query(f"""
                    SELECT (SELECT json_agg(json_build_object('worker',a.worker,
                           'claimed',extract(epoch FROM a.claimed_at),
                           'finished',extract(epoch FROM a.completed_at)))
                    FROM kaname.binding_reconcile_completion a JOIN (VALUES {jobs_sql}) g(id,generation,prior_successes)
                      ON g.id=a.binding_id AND g.generation BETWEEN a.first_generation AND a.generation
                    HAVING count(*)={len(ids)} AND bool_and(a.outcome='converged' AND a.completed_at>=a.claimed_at));
                """)

            rows = wait_for("successful completion of the same cohort", 300, observations, 0.35)
            elapsed = max(row["finished"] for row in rows) - min(row["claimed"] for row in rows)
            expect(0 < elapsed < 300 and all(0 < row["claimed"] < row["finished"] for row in rows),
                   "Invalid database timing for the benchmark")
            if iteration == 0:
                continue
            workers.update(row["worker"] for row in rows)
            overlaps.append(simultaneous_workers(rows))
            rates.append(len(ids) / elapsed)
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
        # Stop the occupied process before it can publish the selected claim.
        # The separate PostgreSQL test controls the exact COMMIT/ACK boundary.
        pods = self.wait_ready(3)
        values = cohort_values(read(self.work / "binding-cohort.json"))

        def interrupt_one():
            with subprocess.Popen(self.database_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True) as process:
                try:
                    process.stdin.write("""
                        BEGIN;
                        SET LOCAL idle_in_transaction_session_timeout='15s';
                        SET LOCAL statement_timeout='5s';
                        SELECT coalesce((SELECT json_build_object('pod',holder,'binding',binding_id,
                            'recoveries',recoveries,'generation',lease_generation)
                          FROM kaname.binding_reconcile_work
                          WHERE lease_until>clock_timestamp()+interval '6 seconds' AND completed<lease_generation
                            AND applied_generation IS DISTINCT FROM lease_generation
                          ORDER BY claimed_at DESC LIMIT 1 FOR UPDATE SKIP LOCKED),'null'::json);
                    """.strip() + "\n")
                    process.stdin.flush()
                    row = json.loads(process.stdout.readline())
                    if row is None:
                        return None
                    expect(row["pod"] in pods and BINDING.fullmatch(row["binding"])
                           and type(row["generation"]) is int and row["generation"] > 0, "Unexpected claim owner")
                    row["started"] = time.time()
                    self.k("delete", "pod/" + row["pod"], "--grace-period=1", "--wait=false")
                    time.sleep(3)
                    return row
                finally:
                    process.stdin.close()  # ROLLBACK on EOF
                    process.wait(timeout=20)
        requested = False

        def busy_claim():
            nonlocal requested
            row = interrupt_one()
            if row is None and not requested:
                self.enqueue(values)
                requested = True
            return row

        row = wait_for("a live binding claim", 120, busy_claim, 0.15)

        def recovered():
            observed = self.query(f"""
                SELECT json_build_object('count',recoveries,'generation',generation,'worker',worker,
                    'finished',extract(epoch FROM completed_at))
                FROM kaname.binding_reconcile_completion WHERE binding_id='{row["binding"]}'
                  AND generation={row["generation"]} AND outcome='converged';
            """)
            if (observed and observed["count"] > row["recoveries"] and observed["generation"] == row["generation"]
                    and observed["worker"] != row["pod"]
                    and POD.fullmatch(observed["worker"] or "")):
                return observed
            return None

        replay = wait_for("replay and ACK by a different pod", 300, recovered, 0.5)
        replacement = self.wait_ready(3)
        expect(row["pod"] not in replacement and len(set(pods.items()) & set(replacement.items())) == 2
               and replay["worker"] in replacement, "Expected only the busy pod to change")
        result = {"started": row["started"], "recovery_seconds": replay["finished"] - row["started"],
                  "finished": time.time(), "recovered": True, "claimed_generation": row["generation"],
                  "completed_generation": replay["generation"]}
        write(self.work / "binding-recovery.json", result)
        return replacement

    def observe(self, start):
        samples = []
        delay = start - time.time()
        expect(-10 < delay < 60, "Registration load start is outside the expected schedule")
        time.sleep(max(0, delay))
        deadline = time.monotonic() + DURATION + 15
        while time.monotonic() < deadline:
            sample = self.sample(start)
            if len(samples) % 20 == 0:
                print(json.dumps(sample, sort_keys=True), flush=True)
            samples.append(sample)
            if sample["at"] >= start + DURATION:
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
        # The watermark also includes completed-but-deferred events. An
        # inactive or deleted binding must receive a terminal receipt even
        # when the final active census can no longer enumerate that binding.
        # Periodic requeues advance counters without erasing those generations.
        snapshot = self.query("""
          SELECT json_object_agg(id,generation) FROM (
            SELECT b.id,coalesce(w.requested,1) generation FROM kaname.access_bindings b
              LEFT JOIN kaname.binding_reconcile_work w ON b.id=w.binding_id WHERE b.status='ACTIVE'
            UNION
            SELECT binding_id,requested FROM kaname.binding_reconcile_work WHERE completed<requested
            UNION
            SELECT e.binding_id,w.requested FROM kaname.binding_reconcile_event e
              LEFT JOIN kaname.binding_reconcile_work w ON w.binding_id=e.binding_id WHERE NOT e.reconciled
          ) AS requested;
        """)
        expect(snapshot and all(BINDING.fullmatch(k) and type(v) is int and v > 0 for k,v in snapshot.items()),
               "Invalid final binding inventory")
        values = ",".join(f"('{i}',{v})" for i, v in snapshot.items())

        def drained():
            ready = self.query(f"""
              WITH snapshot(id,generation) AS (VALUES {values})
              SELECT to_json(count(*)={len(snapshot)} AND bool_and(w.completed>=s.generation
                  AND w.failures=0 AND w.pass_result IS DISTINCT FROM 'failed'
                  AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_event e
                        WHERE e.binding_id=s.id AND e.generation<=s.generation AND NOT e.reconciled)
                  AND EXISTS(SELECT FROM kaname.binding_reconcile_completion a
                             WHERE a.binding_id=s.id AND a.outcome='converged'
                               AND (s.generation BETWEEN a.first_generation AND a.generation
                                    OR (a.generation>s.generation AND EXISTS (
                                        SELECT FROM kaname.binding_reconcile_completion d
                                        WHERE d.binding_id=s.id AND d.outcome='deferred'
                                        AND s.generation BETWEEN d.first_generation AND d.generation))))))
                FROM snapshot s JOIN kaname.binding_reconcile_work w ON w.binding_id=s.id;
            """)
            expect(type(ready) is bool, "Invalid final binding convergence result")
            return ready

        wait_for("all queued generations on the remaining replica", 1200, drained, 4)
        expect(self.ready(1), "The single API replica did not remain ready through convergence")
        result = self.confirm_registrations(load)
        result["inventory"] = len(snapshot)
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
    expect(ratio > 1 and five_ratio > 1,
           f"Adding workers did not improve measured throughput, three={ratio:.3f}, five={five_ratio:.3f}")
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


def main():
    args = argparse.ArgumentParser(description=__doc__)
    commands = args.add_subparsers(dest="action", required=True)
    scale = commands.add_parser("scale")
    scale.add_argument("from_count", type=int, choices=(1, 3, 5))
    scale.add_argument("to_count", type=int, choices=(1, 3, 5))
    benchmark = commands.add_parser("benchmark")
    benchmark.add_argument("replicas", type=int, choices=(1, 3, 5))
    observe = commands.add_parser("observe")
    observe.add_argument("start", type=int)
    for command in ("interrupt", "verify", "restore"):
        commands.add_parser(command)
    request = args.parse_args()
    site = Installation()
    if request.action == "scale":
        print("\n".join(sorted(site.scale(request.from_count, request.to_count))))
    elif request.action == "benchmark":
        site.benchmark(request.replicas)
    elif request.action == "observe":
        site.observe(request.start)
    elif request.action == "interrupt":
        print("\n".join(sorted(site.interrupt())))
    elif request.action == "restore":
        count = site.resource()["spec"]["replicas"]
        expect(count in SCALE, "Unexpected replica count during teardown")
        site.scale(count, 1)
    else:
        expect(site.ready(1), "Did not return to one replica")
        load = read(site.work / "binding-load.json")
        samples = read(site.work / "binding-queue.json")
        result = evaluate(load, read(site.work / "binding-rights.json"), read(site.work / "binding-recovery.json"),
                          samples,
                          [read(site.work / f"binding-rate-{n}.json") for n in (1, 3, 5)],
                          read(site.work / "binding-scale.json"), site.complete(load))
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
