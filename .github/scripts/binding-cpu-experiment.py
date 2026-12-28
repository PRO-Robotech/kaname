#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run the primary keys measurement once and, on a plateau, a planned CPU control."""

from contextlib import contextmanager
import importlib.util
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys


SCRIPT = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location("binding_pressure", SCRIPT.with_name("binding-pressure-observer.py"))
pressure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pressure)
acceptance = pressure.acceptance
require = pressure.require
PRODUCT = SCRIPT.parents[2] / "operator/test/kind/product.sh"
BASELINE = ("binding-population.json", "binding-invitations.json", "binding-original-28.json")
SERIES = ("binding-early-*", "binding-cohort.json", "binding-trial-admissions-*.json",
          "binding-trials-*.json", "binding-rate-*.json")


def cpu_ids(value):
    result = []
    for term in value.split(","):
        require(re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", term), "invalid CPU list")
        left, _, right = term.partition("-")
        low, high = int(left), int(right or left)
        require((not result or low > result[-1]) and low <= high, "overlapping or reversed CPU ranges")
        result.extend(range(low, high + 1))
    return tuple(result)


class Allocation:
    """Operate only on this attempt's original, otherwise unpinned Kind containers."""

    def __init__(self, cluster):
        self.cluster = cluster
        self.nodes = pressure.current_nodes(cluster)
        self.ids = tuple(container for container, _ in self.nodes)
        self.full = self.effective()
        require(len(self.full) >= 4, "need at least three guest CPUs and a control CPU")
        # Reserve one logical CPU outside the guest set for host work. Do
        # not pin the runner, change a quota or change CPU sets within a series.
        self.base = self.full[:min(4, len(self.full) - 1)]
        self.wide = self.full[:8]
        self.verify(None)

    def check_identity(self):
        require(self.nodes == pressure.current_nodes(self.cluster), "Kind node incarnation changed")

    def effective(self):
        values = {cpu_ids(pressure.run("docker", "exec", container, "cat",
                                       "/sys/fs/cgroup/cpuset.cpus.effective").strip()) for container in self.ids}
        require(len(values) == 1, "different CPU sets across Kind nodes")
        return values.pop()

    def verify(self, cpus):
        self.check_identity()
        rows = pressure.run("docker", "container", "inspect", "--format",
                            "{{.Id}}|{{.HostConfig.CpusetCpus}}", *self.ids).splitlines()
        require(len(rows) == len(self.ids), "incomplete CPU configurations")
        for container, row in zip(self.ids, rows, strict=True):
            identity, configured = row.split("|")
            require(identity == container and (cpu_ids(configured) == cpus if cpus else configured == ""),
                    "unexpected Kind CPU configuration")
        require(self.effective() == (cpus or self.full), "Kind CPU selection was not applied")

    def select(self, cpus):
        require(cpus in (self.full, self.base, self.wide), "unexpected CPU selection")
        self.check_identity()
        pressure.run("docker", "container", "update", "--cpuset-cpus", ",".join(map(str, cpus)), *self.ids)
        self.verify(cpus)


@contextmanager
def measured_cpus(allocation):
    try:
        allocation.select(allocation.base)
        yield
    finally:
        # An update can fail after changing a subset. Recheck the original
        # container identities and restore even on a partial first update.
        # An empty cpuset-cpus value means no change in Docker 28. Restore
        # the exact original effective set explicitly for these disposable nodes.
        allocation.select(allocation.full)


def measure():
    subprocess.run([str(PRODUCT), "binding-throughput"], stdin=subprocess.DEVNULL, check=True)


def move_series(source, target):
    files = sorted(path for pattern in SERIES for path in source.glob(pattern))
    for file in files:
        require(not file.is_symlink() and not os.path.lexists(target / file.name), "overlapping measurement files")
    for file in files:
        file.rename(target / file.name)


def run_controls(work, controls, allocation, env):
    # The product uses one kubeconfig and one baseline. Never copy these
    # credentials or overwrite the original series with a control result.
    original = controls / "original"
    original.mkdir(mode=0o700)
    move_series(work, original)
    try:
        for arm, cpus in zip(acceptance.ARM_NAMES, (allocation.base, allocation.wide, allocation.base), strict=True):
            root = controls / arm
            root.mkdir(mode=0o700)
            if arm != "before":
                allocation.select(cpus)
            allocation.verify(cpus)
            pressure.observe("before", root, env)
            private = root / "private"
            private.mkdir(mode=0o700)
            for name in BASELINE:
                shutil.copyfile(work / name, private / name)
            try:
                print(f"AC-15 {arm}: {len(cpus)} CPUs", flush=True)
                measure()
            finally:
                move_series(work, private)
            pressure.observe("after", root, env)
            allocation.verify(cpus)
    finally:
        move_series(original, work)
        original.rmdir()


def experiment(env):
    cluster, _ = pressure.current_installation(env)
    work = Path(env["KANAME_KIND_WORKDIR"])
    controls = work / "binding-cpu"
    controls.mkdir(mode=0o700)
    allocation = Allocation(cluster)
    with measured_cpus(allocation):
        print(f"AC-15 original: {len(allocation.base)} CPUs", flush=True)
        measure()
        allocation.verify(allocation.base)
        # Commit the choice of phase to disk before examining any repeat.
        plan = controls / "plan.json"
        planned = subprocess.run([sys.executable, "-B", str(SCRIPT.with_name("binding-performance-acceptance.py")),
                                  str(work), str(plan), "--plan-observed-cpu"], check=False)
        if planned.returncode == 3 and not os.path.lexists(plan):
            print("AC-15: no CPU control selected; the original acceptance criteria still apply", flush=True)
            return
        require(planned.returncode == 0 and plan.is_file(), "invalid original observations or CPU plan")
        run_controls(work, controls, allocation, env)


def stop(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, stop)
    try:
        experiment(os.environ)
    except (*acceptance.INVALID_EVIDENCE, subprocess.SubprocessError):
        sys.exit("AC-15 could not complete the isolated measurement and CPU control")
