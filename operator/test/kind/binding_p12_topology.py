# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify the published P12 pod identities and ordered measurement routes."""

from binding_p12_images import DIGEST, HEX64


def _require(condition, evidence):
    if not condition:
        raise ValueError("invalid P12 topology: " + evidence)


def _hex(value):
    return type(value) is str and HEX64.fullmatch(value) is not None


def _images(report, images):
    imported = {}
    for role in ("product", "operator"):
        image = images.get(role) if type(images) is dict else None
        _require(type(image) is dict and _hex(image.get("config")), "image config")
        imported[role] = "sha256:" + image["config"]
        digest = report.get(role + "_digest")
        match = DIGEST.fullmatch(digest) if type(digest) is str else None
        runtime = image.get("runtime")
        _require(type(runtime) is list and match is not None and match[1] in runtime, "pod image")
    _require(report.get("imported_images") == imported, "imported images")


def _pods(value, count):
    _require(type(value) is list and len(value) == count and all(_hex(pod) for pod in value)
             and len(set(value)) == count, "pod identities")
    return value


def _survivors(pods, other):
    return [pod for pod in pods if pod in other]


def _checkpoints(report, plan):
    expected = [("initial", 1)] + [("scale", count) for count in (3, 5) if plan.replicas >= count]
    if plan.series != "scale":
        expected.append(("replacement", plan.replicas))
    if plan.replicas > 1:
        expected.append(("scale", 1))
    checkpoints = report.get("topology")
    _require(type(checkpoints) is list and len(checkpoints) == len(expected)
             and report.get("restored") is True, "checkpoints")
    pod_lists = []
    revision = None
    for checkpoint, (phase, count) in zip(checkpoints, expected):
        _require(type(checkpoint) is dict and checkpoint.get("phase") == phase
                 and type(checkpoint.get("replicas")) is int and checkpoint["replicas"] == count,
                 "checkpoint phase or replica count")
        observed_revision = checkpoint.get("revision")
        _require(_hex(observed_revision) and (revision is None or observed_revision == revision), "revision")
        revision = observed_revision
        pods = _pods(checkpoint.get("pods"), count)
        if pod_lists:
            previous = pod_lists[-1]
            # The producer sorts raw UIDs before hashing them. Their surviving
            # subsequences must agree, even though the sort keys are private.
            surviving = _survivors(previous, pods)
            _require(surviving == _survivors(pods, previous), "checkpoint pod order")
            retained = count - 1 if phase == "replacement" else min(count, len(previous))
            _require(len(surviving) == retained, "checkpoint pod transition")
        pod_lists.append(pods)
    return pod_lists


def _measurement_routes(measurements, plan, version, before, after):
    phases = ["first", "replacement"] + ["window"] * len(plan.windows)
    _require(len(measurements) == len(phases), "measurements")
    resource_lists = []
    for step, phase in zip(measurements, phases):
        _require(type(step) is dict and step.get("phase") == phase
                 and type(step.get("replicas")) is int and step["replicas"] == plan.replicas,
                 "measurement phase or replica count")
        resource_lists.append(_pods(step.get("resource_pods"), plan.replicas))

    first, replacement, *windows = resource_lists
    _require(set(first) == set(before) and set(replacement) == set(after)
             and all(pods == replacement for pods in windows), "measurement resource pods")
    _require(_survivors(first, after) == first[1:]
             and _survivors(replacement, before) == first[1:], "replacement resource pods")
    new, = set(after) - set(before)
    # The producer uses pod-name order for resource attribution and initial
    # routes. After replacement it moves only the new pod to route zero.
    replacement_routes = [new, *first[1:]]
    expected = [first] + [replacement_routes] * (len(phases) - 1)
    for step, routes in zip(measurements, expected):
        if version >= 2 or "route_pods" in step:
            _require(step.get("route_pods") == routes, "measurement route order")
    return [routes.copy() for routes in expected]


def verify_topology(report, *, plan, images) -> list[list[str]]:
    """Return route fingerprints for first, replacement and the planned warm windows.

    Scale reports return an empty list. Version 1 overwrote the explicit route
    list with statistics, so its routes are recovered from the verified resource
    order and the unique replacement. Versions 2 and 3 must publish the explicit list.
    The caller provides the validated plan and independently verified image IDs.
    """
    version = report.get("schema_version") if type(report) is dict else None
    _require(type(version) is int and version in (1, 2, 3), "schema version")
    _require(type(plan.replicas) is int and plan.replicas in (1, 3, 5)
             and (plan.series != "scale" or plan.replicas == 5), "planned replica count")
    _images(report, images)
    pod_lists = _checkpoints(report, plan)
    measurements = report.get("measurements")
    _require(type(measurements) is list, "measurements")
    if plan.series == "scale":
        _require(not measurements, "scale measurements")
        return []
    replacement = -2 if plan.replicas > 1 else -1
    return _measurement_routes(measurements, plan, version, pod_lists[replacement - 1], pod_lists[replacement])
