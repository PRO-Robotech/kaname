# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise the closed producer census with synthetic evidence and no service."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("producer", ROOT / ".github/scripts/run-rid-native.py")
PRODUCER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PRODUCER)


def write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


class PublishedFullPositiveProducerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        private = Path(temp.name)
        self.evidence = private / "evidence"
        identity = PRODUCER.PUBLISHED_FULL_POSITIVE_IDENTITY
        self.case = self.evidence / ("case-" + hashlib.sha256(identity.encode()).hexdigest())
        self.streams = self.case / f"newman-{PRODUCER.PUBLISHED_FULL_POSITIVE_PHASE}" / "newman"
        self.streams.mkdir(parents=True)
        write(self.case / "test-identity.json", {"testIdentity": identity})
        ca = self.case / "pki/ca.crt"
        ca.parent.mkdir()
        ca.write_bytes(b"synthetic CA")
        self.owner = "a" * 64
        write(self.case / "pg-ownership.json", {"containerId": self.owner, "mounts": [
            {"Type": "volume", "Name": "c" * 64, "Destination": "/var/lib/postgresql/data"},
        ]})
        write(self.case / "pg-cleanup.json", {"containerId": self.owner, "terminateSucceeded": True})
        write(self.case / "mailbox-cleanup.json", {"pid": 1, "forced": False, "exited": True})
        write(self.case / "mailbox-process.json", {"name": "mailbox", "pid": 1})
        self.test = {"passedTests": 2, "directPredicates": ["PublishedFULL"]}
        self.collection = json.loads(PRODUCER.PUBLISHED_FULL_POSITIVE_COLLECTION.read_bytes())
        self.run_id = "synthetic-published-full-id"
        self.package_sha = "b" * 64
        self.expected = {"nodeSHA256": "1" * 64, "runnerSHA256": "2" * 64, "toolTreeSHA256": "3" * 64,
                         "testExecutableSHA256": "4" * 64, "collectionSHA256": PRODUCER.PUBLISHED_FULL_POSITIVE_DIGEST}
        self.manifest = private / "expected-identities.json"
        write(self.manifest, self.expected)
        self.report = self.streams / "stdout"
        self.audit = self.streams / "parent-structured-audit.json"
        tree = self.expected["toolTreeSHA256"]
        case = PRODUCER.PUBLISHED_FULL_POSITIVE_CASE
        rows = []
        for name, index, method, status, checks, _ in PRODUCER.PUBLISHED_FULL_POSITIVE_LEAVES:
            rows.append({"item": {"name": f"{case} :: {name}"}, "sourceLeafIndex": index,
                         "actualExpectedOrigin": True, "response": {"code": status},
                         "request": {"method": method, "url": {"raw": "[runtime URL withheld]"}},
                         "assertions": [{"assertion": f"assertion-{i}", "skipped": False} for i in range(checks)]})
        counts = dict.fromkeys(("unanswered", "failed", "skipped", "failureCount", "wrongOrigin",
                                "unexpectedItems", "emptyAssertionRequests"), 0)
        counts.update(declaredRequests=3, uniqueRequests=3, requests=3, assertions=7, missing=[])
        self.doc = {
            **self.expected, "schemaVersion": 1, "ok": True, "collection": self.collection,
            "caseId": case, "selectedFolder": self.collection["item"][0]["name"],
            "producer": {"runId": self.run_id, "testExecutableSHA256": self.expected["testExecutableSHA256"]},
            "newmanVersion": "6.2.2", "newmanPackageSHA256": self.package_sha,
            "actualOrigin": "https://localhost:9098", "caSHA256": PRODUCER.sha(ca),
            "toolTree": {"algorithm": "rid-tool-tree-v1", "beforeSHA256": tree, "afterSHA256": tree,
                         "files": 1, "bytes": 1, "requireCacheAttested": True},
            "counts": counts, "run": {"executions": rows, "stats": {"requests": {"total": 3, "failed": 0},
                      "assertions": {"total": 7, "failed": 0, "skipped": 0}}},
        }
        checks = dict.fromkeys(("allFourStreams", "actualFD5Secrets", "nodeIdentity", "preStdinIdentity",
                                "postACKIdentity", "nodeAbsent", "groupAbsent", "toolTree", "allToolIdentityReads"), True)
        streams = dict.fromkeys(("Requested", "Metadata", "Read", "JWTChecks", "PEMChecks"), 4)
        streams.update(SecretChecks=1, Errors=[])
        self.parent = {"Checks": checks, "Streams": streams, "Errors": []}
        write(self.audit, self.parent)
        write(self.streams / "terminal.json", {"pid": 1, "exited": True, "exitCode": 0,
                                               "signaled": False, "signal": "signal -1"})

    def judge(self):
        write(self.report, self.doc)
        return PRODUCER.judge_published_full_positive(
            self.evidence, self.test, self.expected, self.package_sha, self.manifest, self.run_id)

    def test_exact_census_and_safe_projection(self):
        result = self.judge()
        self.assertEqual(len(result["phases"]), 1)
        phase = result["phases"][0]
        self.assertEqual((phase["requests"], phase["assertions"]), (3, 7))
        self.assertEqual([row["status"] for row in phase["outcomes"]], [200, 200, 200])
        self.assertEqual([row["sourceLeafIndex"] for row in phase["outcomes"]], [0, 1, 2])
        self.assertEqual(tuple(row["pathTemplate"] for row in phase["outcomes"]), PRODUCER.PUBLISHED_FULL_POSITIVE_ROUTES)
        self.assertNotIn(self.run_id, json.dumps(result))
        self.assertNotIn("runtime URL", json.dumps(result))

    def test_rejects_reordered_requests_and_nonpositive_status(self):
        rows = self.doc["run"]["executions"]
        rows.reverse()
        with self.assertRaises(PRODUCER.Rejected):
            self.judge()
        rows.reverse()
        rows[1]["response"]["code"] = 409
        with self.assertRaises(PRODUCER.Rejected):
            self.judge()

    def test_rejects_extra_subtest_and_invalid_parent_audit(self):
        self.test["passedTests"] = 3
        with self.assertRaises(PRODUCER.Rejected):
            self.judge()
        self.test["passedTests"] = 2
        self.parent["Checks"]["groupAbsent"] = False
        write(self.audit, self.parent)
        with self.assertRaises(PRODUCER.Rejected):
            self.judge()

    def test_postgres_cleanup_requires_exact_fixture_and_natural_stop(self):
        with mock.patch.object(PRODUCER, "docker", return_value=[]), \
             mock.patch.object(PRODUCER, "descendants", return_value={}), \
             mock.patch.object(PRODUCER.os, "waitpid", return_value=(0, 0)):
            def run_cleanup():
                return PRODUCER.cleanup(self.evidence, {}, {"containers": set(), "volumes": set()},
                                        PRODUCER.PUBLISHED_FULL_POSITIVE_TEST)
            self.assertTrue(run_cleanup()["ok"])
            write(self.case / "pg-cleanup.json", {"containerId": self.owner, "terminateSucceeded": False})
            self.assertFalse(run_cleanup()["ok"])
            write(self.case / "test-identity.json", {"testIdentity": "TestPublishedFullPositiveNewman/Other"})
            with self.assertRaises(PRODUCER.Rejected):
                run_cleanup()


if __name__ == "__main__":
    unittest.main()
