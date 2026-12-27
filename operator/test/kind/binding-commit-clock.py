# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify the shared Linux realtime clock for the isolated AA-11 Kind window."""

from contextlib import contextmanager
import ctypes
import errno
import os
from pathlib import Path
import re
import sys
import time

SECOND = 1_000_000_000
WINDOW_NS = 900 * SECOND
PG_QUANTUM_NS = 1_000
CLOCK_MARGIN_NS = 1_000
UNCERTAINTY_NS = PG_QUANTUM_NS + CLOCK_MARGIN_NS
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
BOOT_ID_PATTERN = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
TFD_TIMER_ABSTIME = 1
TFD_TIMER_CANCEL_ON_SET = 2
TIMER_FLAGS = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET
TIMER_MARGIN_NS = 3600 * SECOND
SQL = """
SELECT CASE WHEN NOT pg_is_in_recovery()
       THEN floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint * 1000 END;
"""


class ClockError(ValueError):
    """A clock invariant failed, with a diagnostic safe for public logs."""


def timestamp(value):
    return type(value) is int and 0 < value < 2**63


def boot_identity(value):
    return isinstance(value, str) and BOOT_ID_PATTERN.fullmatch(value) is not None


def libc_timerfd(flags, expires_ns):
    # Ubuntu 24.04 ships Python 3.12 without the os.timerfd wrappers. The
    # supported 64-bit Linux targets use long for both timespec members.
    if ctypes.sizeof(ctypes.c_long) != 8:
        raise ClockError("Unsupported Linux timerfd ABI")

    class Timespec(ctypes.Structure):
        _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]

    class Itimerspec(ctypes.Structure):
        _fields_ = [("it_interval", Timespec), ("it_value", Timespec)]

    libc = ctypes.CDLL(None, use_errno=True)
    create = libc.timerfd_create
    create.argtypes = [ctypes.c_int, ctypes.c_int]
    create.restype = ctypes.c_int
    settime = libc.timerfd_settime
    settime.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(Itimerspec), ctypes.POINTER(Itimerspec)]
    settime.restype = ctypes.c_int
    seconds, nanoseconds = divmod(expires_ns, SECOND)
    schedule = Itimerspec(Timespec(0, 0), Timespec(seconds, nanoseconds))
    fd = create(time.CLOCK_REALTIME, flags)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "timerfd_create")
    if settime(fd, TIMER_FLAGS, ctypes.byref(schedule), None) < 0:
        error = ctypes.get_errno()
        os.close(fd)
        raise OSError(error, "timerfd_settime")
    return fd


def arm_timer(expires_ns):
    if sys.platform != "linux":
        raise ClockError("AA-11 requires Linux realtime clock step detection")
    flags = os.O_NONBLOCK | os.O_CLOEXEC
    create = getattr(os, "timerfd_create", None)
    settime = getattr(os, "timerfd_settime_ns", None)
    try:
        if create is None or settime is None:
            return libc_timerfd(flags, expires_ns)
        fd = create(time.CLOCK_REALTIME, flags=flags)
        try:
            settime(fd, flags=TIMER_FLAGS, initial=expires_ns)
        except BaseException:
            os.close(fd)
            raise
        return fd
    except (AttributeError, OSError, OverflowError, ValueError):
        raise ClockError("Cannot arm Linux realtime clock step detection") from None


def check_timer(fd):
    # The same, never rearmed timer retains cancellation even if realtime was
    # stepped away and returned between the two reads. Only EAGAIN is healthy.
    try:
        os.read(fd, 8)
    except OSError as error:
        if error.errno == errno.EAGAIN:
            return
        if error.errno == errno.ECANCELED:
            raise ClockError("Linux realtime clock stepped during AA-11 observation") from None
        raise ClockError("Cannot read Linux realtime clock step detector") from None
    raise ClockError("Linux realtime clock step detector expired or returned no evidence")


def sample(site, boot_id, start_ns=None):
    try:
        command = site.database_command()
        pod_index = command.index("-i") + 1
        primary = command[pod_index]
        if (not re.fullmatch(r"kaname-pg-[0-9]+", primary)
                or command[pod_index - 2:pod_index] != ["exec", "-i"]
                or command[pod_index + 1:pod_index + 4] != ["-c", "postgres", "--"]):
            raise ValueError("Unexpected database command")
        pod_boot_id = site.k("exec", primary, "-c", "postgres", "--request-timeout=5s", "--", "cat", str(BOOT_ID))
    except Exception:
        raise ClockError("Cannot identify the AA-11 PostgreSQL clock") from None
    if pod_boot_id != boot_id:
        raise ClockError("Kind runner and PostgreSQL do not share a Linux boot")
    monotonic_before = time.monotonic()
    before = time.time_ns()
    query_timeout = 5
    if start_ns is not None:
        if before >= start_ns:
            raise ClockError("AA-11 PostgreSQL clock sample started after the window opened")
        query_timeout = min(query_timeout, (start_ns - before) / SECOND)
    try:
        postgres = site.query(SQL, deadline=monotonic_before + query_timeout)
    except Exception:
        raise ClockError("Cannot sample the AA-11 PostgreSQL clock") from None
    return [before, postgres, time.time_ns()]


def validate_bracket(bracket):
    if type(bracket) is not list or len(bracket) != 3 or not all(map(timestamp, bracket)):
        raise ClockError("Invalid AA-11 PostgreSQL clock sample")
    before, postgres, after = bracket
    if (before > after or postgres % PG_QUANTUM_NS
            or not before - UNCERTAINTY_NS <= postgres <= after + CLOCK_MARGIN_NS):
        raise ClockError("AA-11 PostgreSQL clock is outside its runner bracket")


def validate(proof, start, end):
    """Validate the private proof for an exact 900-second window in Unix ns."""
    if not timestamp(start) or not timestamp(end) or end - start != WINDOW_NS:
        raise ClockError("Invalid AA-11 clock observation window")
    if (type(proof) is not dict or set(proof) != {"schema", "boot_id", "armed_at_ns", "checked_at_ns", "before", "after"}
            or type(proof["schema"]) is not int or proof["schema"] != 1 or not boot_identity(proof["boot_id"])):
        raise ClockError("Invalid AA-11 clock proof")
    armed, checked = proof["armed_at_ns"], proof["checked_at_ns"]
    before, after = proof["before"], proof["after"]
    validate_bracket(before)
    validate_bracket(after)
    if (not timestamp(armed) or not timestamp(checked)
            or not armed <= before[0] <= before[2] < start < end <= after[0] <= after[2] <= checked):
        raise ClockError("AA-11 clock proof does not cover the whole registration window")
    # CLOCK_REALTIME is shared by processes under one Linux boot, including
    # across time namespaces. PG floors to microseconds. Keep another
    # microsecond of margin regardless of the duration of the bracket RPCs.
    return UNCERTAINTY_NS


@contextmanager
def monitor(site, start):
    """Fill a private proof only after successful observation and clock checks."""
    if type(start) is not int or not 0 < start * SECOND < 2**63 - WINDOW_NS - TIMER_MARGIN_NS:
        raise ClockError("Invalid AA-11 clock observation start")
    start_ns = start * SECOND
    end_ns = start_ns + WINDOW_NS
    fd = arm_timer(end_ns + TIMER_MARGIN_NS)
    try:
        armed_at = time.time_ns()
        if armed_at >= start_ns:
            raise ClockError("AA-11 clock detector was armed after the window opened")
        try:
            boot_id = BOOT_ID.read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            raise ClockError("Cannot identify the AA-11 Kind runner clock") from None
        if not boot_identity(boot_id):
            raise ClockError("Invalid AA-11 Kind runner clock identity")
        before = sample(site, boot_id, start_ns)
        validate_bracket(before)
        if not armed_at <= before[0] <= before[2] < start_ns:
            raise ClockError("AA-11 PostgreSQL clock sample did not finish before the window opened")
        check_timer(fd)
        proof = {}
        yield proof
        after = sample(site, boot_id)
        checked_at = time.time_ns()
        check_timer(fd)
        evidence = dict(schema=1, boot_id=boot_id, armed_at_ns=armed_at, checked_at_ns=checked_at,
                        before=before, after=after)
        validate(evidence, start_ns, end_ns)
        proof.update(evidence)
    finally:
        os.close(fd)
