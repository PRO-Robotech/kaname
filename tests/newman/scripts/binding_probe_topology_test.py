# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Validate synthetic P12 topology and image evidence without a stand."""

from copy import deepcopy
from importlib import import_module
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    p12 = import_module("binding_p12")
    topology = import_module("binding_p12_topology")

IMAGES = {
    "product": {"config": "a" * 64, "runtime": ["a" * 64, "b" * 64]},
    "operator": {"config": "c" * 64, "runtime": ["c" * 64, "d" * 64]},
}
SCALE = p12.Plan.parse("Gen1/scale")
THREE = p12.Plan.parse("FULL/ArmNames/3/short/0.25/0")


def _checkpoint(phase, pods):
    return {"phase": phase, "replicas": len(pods), "revision": p12.fingerprint("synthetic-template"),
            "pods": [p12.fingerprint(uid) for uid in sorted(pods.values())]}


def _fixture(plan, version=2):
    pods = {"c": "uid-40"}
    checkpoints = [_checkpoint("initial", pods)]
    if plan.replicas >= 3:
        pods.update(b="uid-30", d="uid-10")
        checkpoints.append(_checkpoint("scale", pods))
    if plan.replicas == 5:
        pods.update(e="uid-20", f="uid-50")
        checkpoints.append(_checkpoint("scale", pods))

    measurements, expected = [], []
    if plan.windows:
        names = sorted(pods)
        first = [p12.fingerprint(pods[name]) for name in names]
        del pods[names[0]]
        pods["z"] = "uid-05"
        checkpoints.append(_checkpoint("replacement", pods))
        replacement = [p12.fingerprint(pods[name]) for name in sorted(pods)]
        expected = [first] + [[p12.fingerprint(pods["z"]), *first[1:]]] * (1 + len(plan.windows))
        phases = ["first", "replacement"] + ["window"] * len(plan.windows)
        for phase, routes in zip(phases, expected):
            step = {"phase": phase, "replicas": plan.replicas,
                    "resource_pods": (first if phase == "first" else replacement).copy(),
                    "routes": [{"post": i, "project_get": (i + 1) % plan.replicas, "stages": {}}
                               for i in range(plan.replicas)]}
            if version >= 2:
                step["route_pods"] = routes.copy()
            measurements.append(step)
    if plan.replicas > 1:
        # Scale-down can keep a pod other than the initial singleton.
        checkpoints.append(_checkpoint("scale", {"d": pods["d"]}))
    return {"schema_version": version, "restored": True, "topology": checkpoints,
            "measurements": measurements, "product_digest": "sha256:" + "b" * 64,
            "operator_digest": "sha256:" + "d" * 64,
            "imported_images": {role: "sha256:" + image["config"] for role, image in IMAGES.items()}}, expected


class TopologyTest(unittest.TestCase):
    def test_scale_and_all_measurement_shapes(self):
        for plan in (SCALE, p12.Plan.parse("Gen1/ArmAnchor/1/short/4/0"), THREE,
                     p12.Plan.parse("FULL/ArmAnchor/5/long/8/2")):
            for version in (1, 2, 3):
                with self.subTest(plan=plan, version=version):
                    report, expected = _fixture(plan, version)
                    original = deepcopy(report)
                    self.assertEqual(topology.verify_topology(report, plan=plan, images=IMAGES), expected)
                    self.assertEqual(report, original)

    def test_runtime_and_imported_image_ids_have_distinct_roles(self):
        report, _ = _fixture(SCALE)
        report["product_digest"] = "sha256:" + IMAGES["product"]["config"]
        self.assertEqual(topology.verify_topology(report, plan=SCALE, images=IMAGES), [])
        for key, value in (
            ("product_digest", report["operator_digest"]),
            ("operator_digest", "sha256:" + "f" * 64),
            ("operator_digest", IMAGES["operator"]["runtime"][0]),
            ("imported_images", dict(report["imported_images"], product="sha256:" + "b" * 64)),
            ("imported_images", dict(report["imported_images"], operator="sha256:" + "a" * 64)),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                topology.verify_topology(report | {key: value}, plan=SCALE, images=IMAGES)

    def test_scale_requires_expected_sequence_and_surviving_pods(self):
        for alter in (
            lambda report: report["topology"].pop(1),
            lambda report: report["topology"].reverse(),
            lambda report: report["topology"][0].update(replicas=True),
            lambda report: report["topology"][2].update(phase="replacement"),
            lambda report: report["topology"][2].update(revision="1" * 64),
            lambda report: report["topology"][1]["pods"].__setitem__(0, "2" * 64),
            lambda report: report["topology"][2]["pods"].reverse(),
            lambda report: report["topology"][2]["pods"].__setitem__(0, report["topology"][2]["pods"][1]),
            lambda report: report["topology"][-1].update(pods=["3" * 64]),
            lambda report: report.update(restored=False),
            lambda report: report.update(measurements=[{}]),
        ):
            report, _ = _fixture(SCALE)
            alter(report)
            with self.assertRaises(ValueError):
                topology.verify_topology(report, plan=SCALE, images=IMAGES)

    def test_measurements_require_one_replacement_with_consistent_routes(self):
        for alter in (
            lambda report: report["measurements"].pop(),
            lambda report: report["measurements"][0].update(phase="replacement"),
            lambda report: report["measurements"][0].update(replicas=1),
            lambda report: report["topology"][2]["pods"].__setitem__(1, "4" * 64),
            lambda report: report["measurements"][0]["route_pods"].reverse(),
            lambda report: report["measurements"][1]["route_pods"].reverse(),
            lambda report: report["measurements"][2]["route_pods"].reverse(),
            lambda report: report["measurements"][3]["resource_pods"].reverse(),
            lambda report: report["measurements"][2].pop("route_pods"),
            lambda report: report["measurements"][1].update(route_pods=None),
            lambda report: report.update(schema_version=True),
        ):
            for version in (2, 3):
                report, _ = _fixture(THREE, version)
                alter(report)
                with self.subTest(version=version), self.assertRaises(ValueError):
                    topology.verify_topology(report, plan=THREE, images=IMAGES)

    def test_legacy_report_cannot_guess_route_order_without_consistent_resources(self):
        for alter in (
            lambda report: report["measurements"][0].pop("resource_pods"),
            lambda report: report["measurements"][0]["resource_pods"].reverse(),
            lambda report: report["measurements"][2]["resource_pods"].reverse(),
            lambda report: report["measurements"][0].update(route_pods=["5" * 64] * 3),
        ):
            report, _ = _fixture(THREE, version=1)
            alter(report)
            with self.assertRaises(ValueError):
                topology.verify_topology(report, plan=THREE, images=IMAGES)


if __name__ == "__main__":
    unittest.main()
