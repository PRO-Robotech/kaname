#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Bracket a private AC-15 series with PSI from its three Kind nodes."""

import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import NamedTuple


SCRIPT = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location(
    "binding_performance_acceptance", SCRIPT.with_name("binding-performance-acceptance.py")
)
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)
require = acceptance.require

SCOPE = "kind_node_cgroup_cpu_pressure"
PENDING = "psi-pending.json"
OUTPUTS = ("psi-before", "psi-after", "psi-observation.json")
SERIES_PATTERNS = ("binding-early-*", "binding-cohort.json", "binding-trial-admissions-*.json",
                   "binding-trials-*.json", "binding-rate-*.json")
CLUSTER_LABEL = "io.x-k8s.kind.cluster"
ROLE_LABEL = "io.x-k8s.kind.role"
ROLES = {"control-plane": "control-plane", "worker": "worker", "worker2": "worker"}
CONTAINER_ID = re.compile(r"[a-f0-9]{64}")
STARTED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")
PSI_ROW = re.compile(r"(some|full) avg10=([0-9]{1,3}\.[0-9]{2}) avg60=([0-9]{1,3}\.[0-9]{2}) "
                     r"avg300=([0-9]{1,3}\.[0-9]{2}) total=([0-9]{1,20})")

# Request only fields needed to establish membership and the running incarnation.
INSPECT_FIELDS = (
    "{{.Id}}", "{{.Name}}", '{{index .Config.Labels "' + CLUSTER_LABEL + '"}}',
    '{{index .Config.Labels "' + ROLE_LABEL + '"}}', "{{.State.Status}}",
    "{{.HostConfig.CgroupnsMode}}", "{{.State.StartedAt}}",
)

# Kind v0.33 uses a private cgroup namespace. Systemd places PID 1 in
# init.scope. Read pressure for the parent cgroup, which covers the whole node.
PROBE = r"""
set -eu
root=/sys/fs/cgroup
test "$(stat -f -c %T "$root")" = cgroup2fs
case "$(cat /proc/1/cgroup)" in
  0::/) grep -Fxq 1 "$root/cgroup.procs" ;;
  0::/init.scope) grep -Fxq 1 "$root/init.scope/cgroup.procs" ;;
  *) exit 1 ;;
esac
inode=$(stat -c %i "$root")
printf '%s\n' "$inode"
cat "$root/cpu.pressure"
test "$inode" = "$(stat -c %i "$root")"
"""


class Sample(NamedTuple):
    container_id: str
    cgroup_inode: int
    started_us: int
    ended_us: int
    pressure: str


def run(*command):
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                            check=True, text=True, encoding="ascii", timeout=15)
    require(not result.stderr, "unexpected command diagnostics")
    return result.stdout


def current_installation(env):
    run_id, attempt = env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"]
    require(all(re.fullmatch(r"[1-9][0-9]*", value) for value in (run_id, attempt)),
            "invalid workflow run identity")
    cluster = env["KANAME_KIND_CLUSTER"]
    require(cluster == f"kaname-own-keys-{run_id}-{attempt}" and len(cluster) <= 40
            and env["KANAME_KIND_PROFILE"] == "own" and env["KANAME_BINDING_LOAD"] == "true"
            and env.get("KIND_EXPERIMENTAL_PROVIDER", "docker") == "docker"
            and env.get("KANAME_STAND_CLUSTER", cluster) == cluster, "unexpected Kind installation")

    work = Path(env["KANAME_KIND_WORKDIR"])
    config = work / "kubeconfig"
    require(work.is_absolute() and work.is_dir() and not work.is_symlink()
            and env["KUBECONFIG"] == str(config) and stat.S_ISREG(config.lstat().st_mode)
            and env.get("KANAME_STAND_WORKDIR", str(work)) == str(work),
            "unexpected Kind workspace")
    # platform.sh writes this claim when it creates the dedicated CI cluster.
    # The kubeconfig itself is unnecessary for a node cgroup observation.
    claim = work / "kubeconfig.cluster"
    require(stat.S_ISREG(claim.lstat().st_mode), "missing Kind claim")
    with claim.open(encoding="ascii") as stream:
        require(stream.read(len(cluster) + 2) == cluster + "\n", "Kind claim differs from the workflow")

    checkout = run("git", "-C", str(SCRIPT.parents[2]), "rev-parse", "HEAD").strip()
    acceptance.report.check_checkout(env["GITHUB_SHA"], checkout)
    return cluster, checkout


def current_nodes(cluster):
    ids = run("docker", "container", "ls", "--all", "--no-trunc", "--filter",
              f"label={CLUSTER_LABEL}={cluster}", "--format", "{{.ID}}").splitlines()
    require(len(ids) == len(set(ids)) == len(ROLES)
            and all(CONTAINER_ID.fullmatch(container) for container in ids),
            "unexpected Kind node count or identity")
    rows = run("docker", "container", "inspect", "--format", "|".join(INSPECT_FIELDS), *ids).splitlines()
    require(len(rows) == len(ROLES), "incomplete Kind node metadata")

    expected = {f"/{cluster}-{suffix}": role for suffix, role in ROLES.items()}
    nodes = {}
    for row in rows:
        container, name, label, role, status, namespace, started_at = row.split("|")
        require(container in ids and name in expected and name not in nodes
                and label == cluster and role == expected[name] and status == "running"
                and namespace == "private" and STARTED_AT.fullmatch(started_at),
                "unexpected Kind node membership or runtime")
        nodes[name] = (container, started_at)
    require({container for container, _ in nodes.values()} == set(ids), "duplicate Kind node identity")
    return tuple(nodes[name] for name in sorted(nodes))


def pressure_totals(text):
    rows = text.splitlines()
    require(len(rows) == 2, "incomplete node CPU pressure")
    totals = []
    for kind, row in zip(("some", "full"), rows, strict=True):
        reading = PSI_ROW.fullmatch(row)
        require(reading and reading[1] == kind and all(float(reading[index]) <= 100 for index in (2, 3, 4))
                and int(reading[5]) < 2**64, "invalid node CPU pressure")
        totals.append(int(reading[5]))
    require(totals[1] <= totals[0], "inconsistent node CPU pressure")
    return totals


def observe_nodes(cluster):
    nodes = current_nodes(cluster)
    samples = []
    for container, started_at in nodes:
        start = time.time_ns() // 1_000
        output = run("docker", "exec", container, "sh", "-c", PROBE)
        end = time.time_ns() // 1_000
        inode, some, full = output.splitlines()
        require(re.fullmatch(r"[1-9][0-9]{0,19}", inode) and 0 < start <= end, "invalid cgroup sample")
        pressure = f"{some}\n{full}\n"
        pressure_totals(pressure)
        fingerprint = acceptance.sha256(f"{container}:{started_at}")
        samples.append(Sample(fingerprint, int(inode), start, end, pressure))
    require(nodes == current_nodes(cluster) and len({sample.cgroup_inode for sample in samples}) == len(ROLES),
            "Kind nodes changed or share a cgroup")
    return samples


def write_private(path, text):
    # Reserve each destination exclusively, including when it is a symlink.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(text)
    except OSError:
        path.unlink()
        raise


def record_before(root, sha, samples):
    pending = {"head_sha": sha, "nodes": [sample._asdict() for sample in samples]}
    write_private(root / PENDING, acceptance.json_text(pending) + "\n")


def read_before(path, sha):
    require(stat.S_ISREG(path.lstat().st_mode), "missing first PSI observation")
    pending = acceptance.read_json(path)
    acceptance.cohort.exact(pending, ("head_sha", "nodes"))
    require(pending["head_sha"] == sha and type(pending["nodes"]) is list and len(pending["nodes"]) == len(ROLES),
            "first PSI observation belongs to a different run")
    samples = []
    for row in pending["nodes"]:
        acceptance.cohort.exact(row, Sample._fields)
        sample = Sample(**row)
        require(CONTAINER_ID.fullmatch(sample.container_id) and acceptance.cohort.natural(sample.cgroup_inode, 1)
                and acceptance.cohort.natural(sample.started_us, 1)
                and acceptance.cohort.natural(sample.ended_us, sample.started_us), "invalid first PSI source")
        pressure_totals(sample.pressure)
        samples.append(sample)
    return samples


def record_after(root, sha, before, after, series):
    nodes = []
    for start, end in zip(before, after, strict=True):
        require(start[:2] == end[:2], "Kind node or cgroup changed")
        require(start.ended_us < series.first["enqueued_us"] < series.last["background_end"]["at_us"] < end.started_us,
                "node CPU pressure does not bracket the series")
        # The actual counter reads occur somewhere inside the two commands.
        require(all(0 <= current - previous <= end.ended_us - start.started_us
                    for previous, current in zip(pressure_totals(start.pressure), pressure_totals(end.pressure),
                                                 strict=True)), "invalid CPU pressure counter advance")
        nodes.append({"container_id": end.container_id, "cgroup_inode": end.cgroup_inode,
                      "before_start_unix_us": start.started_us, "before_unix_us": start.ended_us,
                      "after_unix_us": end.started_us, "after_end_unix_us": end.ended_us})
    before_text, after_text = ("".join(sample.pressure for sample in edge) for edge in (before, after))
    observation = {"schema_version": 2, "head_sha": sha, "series_sha256": series.sha256, "scope": SCOPE,
                   "before_sha256": acceptance.sha256(before_text), "after_sha256": acceptance.sha256(after_text),
                   "nodes": nodes}
    written = []
    try:
        for name, content in zip(OUTPUTS, (before_text, after_text, acceptance.json_text(observation) + "\n"),
                                 strict=True):
            path = root / name
            write_private(path, content)
            written.append(path)
        (root / PENDING).unlink()
    except OSError:
        for path in written:
            path.unlink()
        raise


def observe(edge, root, env):
    directory = root.lstat()
    require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
            and not directory.st_mode & 0o077, "PSI output directory is not private")
    require(all(not os.path.lexists(root / name) for name in OUTPUTS), "PSI output already exists")
    private = root / "private"
    cluster, sha = current_installation(env)
    work = Path(env["KANAME_KIND_WORKDIR"])
    original = root == work / "binding-cpu" / "original"
    if edge == "before":
        require(not os.path.lexists(root / PENDING), "series already started")
        if original:
            require(not any(path for pattern in SERIES_PATTERNS for path in work.glob(pattern)),
                    "original series already started")
        else:
            require(not os.path.lexists(private)
                    or (private.is_dir() and not private.is_symlink() and not any(private.iterdir())),
                    "series already started")
        record_before(root, sha, observe_nodes(cluster))
    else:
        if original:
            require(not (work / "private").is_dir(), "expected original series in Kind workspace")
        else:
            require(private.is_dir() and not private.is_symlink(), "missing private series")
        before = read_before(root / PENDING, sha)
        after = observe_nodes(cluster)
        series = acceptance.read_series(work if original else root, sha)
        record_after(root, sha, before, after, series)


def main(args):
    if len(args) != 2 or args[0] not in {"before", "after"}:
        sys.exit("usage: binding-pressure-observer.py before|after ARM_DIR")
    try:
        observe(args[0], Path(args[1]), os.environ)
    except (*acceptance.INVALID_EVIDENCE, subprocess.SubprocessError):
        sys.exit("CPU pressure observation was rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
