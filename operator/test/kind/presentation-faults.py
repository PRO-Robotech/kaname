# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Bounded PostgreSQL fault fixtures for the disposable own Kind installation."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from importlib import import_module
from ipaddress import ip_address
from threading import Event
from types import SimpleNamespace
import time

session = import_module("session-active")
interrupt = session.load_sibling("binding-interrupt")
require = session.journey.require


def participants(site, peers):
    require(len(peers) == 3 and len(set(peers.values())) == 3, "Expected three distinct test replicas")
    serving = [session.registration.serving_identity(site, SimpleNamespace(name=name, uid=uid))
               for name, uid in peers.items()]
    require(len({addr for addr, _ in serving}) == len({c for _, c in serving}) == 3,
            "The Kind replicas need distinct serving identities")
    return tuple(str(ip_address(addr)) for addr, _ in serving)


class ReadFailure:
    """Only interrupt the reads of fixture pods waiting for this transaction.

    The same observer connection owns the barrier and checks the
    direct wait edge. Neither the database configuration nor grants change.
    Closing the connection rolls back the fixture, including on runner loss.
    """

    def __init__(self, site, action, addresses):
        self.site = site
        self.action = action
        self.addresses = addresses
        self.ready = Event()
        self.stop = Event()
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.worker = self.pool.submit(self.serve)

    def serve(self):
        cutoff = self.action == "authn-down"
        table = "kaname.minted_token_revocations" if cutoff else "kaname.relation_fact"
        # No input can select another database, role, table or operation.
        addresses = ",".join(f"'{ip_address(ip)}'::inet" for ip in self.addresses)
        fault = "pg_terminate_backend(a.pid,1000)" if cutoff else "pg_cancel_backend(a.pid)"
        waiters = rf"""
            SELECT pg_stat_clear_snapshot() AS cleared \gset
            SELECT coalesce(json_agg(json_build_array(host(a.client_addr), {fault})), '[]'::json)
            FROM pg_locks l JOIN pg_stat_activity a USING (pid)
            WHERE l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
              AND l.locktype='relation' AND l.relation='{table}'::regclass
              AND NOT l.granted AND l.mode='AccessShareLock'
              AND pg_blocking_pids(a.pid)=ARRAY[pg_backend_pid()]
              AND a.datname='kaname' AND a.usename='kaname_runtime'
              AND a.client_addr IN ({addresses}) AND a.state='active' AND a.backend_type='client backend';
        """
        deadline = time.monotonic() + 35
        counts = Counter()
        with interrupt.observation(self.site.database_command()) as db:
            locked = db.exchange(f"""
                BEGIN;
                SET LOCAL idle_in_transaction_session_timeout='4s';
                SET LOCAL statement_timeout='3s';
                SET LOCAL lock_timeout='2s';
                LOCK TABLE ONLY {table} IN ACCESS EXCLUSIVE MODE;
                SELECT to_json(current_database()='kaname' AND current_user='postgres' AND NOT pg_is_in_recovery());
            """, deadline)
            require(locked is True, "The test database barrier was not established")
            self.ready.set()
            while not self.stop.wait(0.02):
                for addr, sent in db.exchange(waiters, deadline):
                    require(sent is True and addr in self.addresses, "Test database lookup interruption was not confirmed")
                    counts[addr] += 1
            # Channel.exchange consumes one JSON value. Plain psql boolean output is t/f.
            require(db.exchange("ROLLBACK; SELECT to_json(true);", deadline) is True, "Failed to remove the read barrier")
        return tuple(counts[a] for a in self.addresses)

    def wait(self):
        if not self.ready.wait(8):
            if self.worker.done():
                self.worker.result()
            raise ValueError("The test database barrier was not ready")

    def release(self):
        self.stop.set()
        try:
            counts = self.worker.result(timeout=38)
        finally:
            self.pool.shutdown(wait=True)
        # Only the two warm pods perform the authorization phase. All three
        # must observe the unavailable revocation source, including the
        # new replica on its very first presentation.
        if self.action == "authz-down":
            require(min(counts[:2]) >= 1 and counts[2] == 0,
                    "Expected authorization reads on exactly the two warm replicas")
        else:
            require(min(counts) >= 3, "Incomplete cutoff reads on the three test replicas")
        return list(counts)


class Controller:
    def __init__(self, installation):
        self.site = installation
        self.failure = None
        self.observed = {}

    def __enter__(self):
        site = self.site
        revision = session.image_revision()
        initial = site.wait_ready(1)
        obj = site.resource()
        self.initial = obj["spec"]
        expected = "kaname:" + revision
        require(obj["metadata"]["uid"] == site.uid and len(initial) == 1
                and self.initial.get("image", expected) == expected,
                "Expected the selected product revision in the original installation")
        name, uid = next(iter(initial.items()))
        image = session.pod_image(site, SimpleNamespace(name=name, uid=uid, alias="initial"), revision)
        require(image == obj["status"]["image"], "The initial product image ID differs from the ready pod")
        require(self.initial["replicas"] == 1 and site.query("""
            SELECT to_json(current_database()='kaname' AND current_user='postgres' AND NOT pg_is_in_recovery()
                AND current_setting('server_version_num')::int/10000=16);
        """) is True, "Expected the disposable PostgreSQL 16 primary")
        try:
            self.peers = dict(sorted(site.scale(1, 3).items()))
        except BaseException:
            self.restore_size()
            raise
        return self

    def restore_size(self):
        obj = self.site.resource()
        spec = obj["spec"]
        require(obj["metadata"]["uid"] == self.site.uid and spec["replicas"] in (1, 3)
                and {**spec, "replicas": 1} == self.initial, "Test installation changed unexpectedly")
        self.site.scale(spec["replicas"], 1)
        require(self.site.resource()["spec"] == self.initial, "The initial installation was not restored")

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            self("restore")
        finally:
            self.restore_size()
        if exc_type is None:
            require(set(self.observed) == {"authn-down", "authz-down"}, "Incomplete database interruption checks")

    def __call__(self, action, pod=None):
        if action == "restore":
            if self.failure is not None:
                test, self.failure = self.failure, None
                self.observed[test.action] = test.release()
                require(self.site.wait_ready(3) == self.peers, "The read barrier changed a serving pod")
            return
        require(self.failure is None and self.site.ready(3) == self.peers, "Unexpected change in the three-pod fixture")
        if action == "replace":
            require(pod is not None and pod.alias == "C" and self.peers.get(pod.name) == pod.uid
                    and not self.observed, "Missing test source pod")
            session.delete_source(self.site, pod)
            peers = self.site.wait_ready(3)
            fresh, uid = session.select_replacement(self.peers, peers, pod)
            # Keep A, B and C2 in ceremony order, regardless of the replacement name.
            self.peers = {name: old for name, old in self.peers.items() if name != pod.name}
            self.peers[fresh] = uid
            return
        require(action in ("authz-down", "authn-down") and action not in self.observed,
                "Unknown or repeated test interruption")
        self.failure = ReadFailure(self.site, action, participants(self.site, self.peers))
        self.failure.wait()
