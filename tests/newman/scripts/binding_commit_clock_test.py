# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the AA-11 realtime proof without changing the runner clock."""

import errno
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
from unittest import TestCase, main, skipUnless
from unittest.mock import Mock, call, patch

SCRIPT = Path(__file__).resolve().parents[3] / "operator/test/kind/binding-commit-clock.py"
SPEC = importlib.util.spec_from_file_location("binding_commit_clock", SCRIPT)
clock = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(clock)

BOOT_ID = "01234567-89ab-4cde-8fab-0123456789ab"
START = 1_700_000_000 * clock.SECOND
END = START + 900 * clock.SECOND
BEFORE = [START - 2_000_999, START - 2_001_000, START - 1_000_000]
AFTER = [END + 999, END, END + 1_000_000]
FD = 42


def proof():
    return dict(schema=1, boot_id=BOOT_ID, armed_at_ns=START - clock.SECOND, checked_at_ns=END + clock.SECOND,
                before=BEFORE.copy(), after=AFTER.copy())


def pending():
    return BlockingIOError(errno.EAGAIN, "timer is armed")


class ClockProofTest(TestCase):
    def test_returns_conservative_microsecond_uncertainty_for_private_json(self):
        self.assertEqual(clock.validate(json.loads(json.dumps(proof())), START, END), 2_000)

    def test_rejects_missing_invalid_and_incomplete_proofs(self):
        for invalid in (
            {},
            dict(proof(), schema=True),
            dict(proof(), boot_id="invalid"),
            dict(proof(), extra=True),
            dict(proof(), armed_at_ns=BEFORE[0] + 1),
            dict(proof(), checked_at_ns=AFTER[2] - 1),
            dict(proof(), before=[*BEFORE[:2], START]),
            dict(proof(), after=[END - 1, *AFTER[1:]]),
            dict(proof(), before=[BEFORE[0], BEFORE[1] + 1, BEFORE[2]]),
            dict(proof(), before=[BEFORE[0], BEFORE[1] - 2_000, BEFORE[2]]),
            dict(proof(), after=[AFTER[0], AFTER[2] + 2_000, AFTER[2]]),
            dict(proof(), after=[AFTER[2], AFTER[1], AFTER[0]]),
            dict(proof(), after=[AFTER[0], None, AFTER[2]]),
        ):
            with self.assertRaises(clock.ClockError):
                clock.validate(invalid, START, END)
        with self.assertRaisesRegex(clock.ClockError, "observation window"):
            clock.validate(proof(), START, END - 1)


class ClockMonitorTest(TestCase):
    def setUp(self):
        self.site = Mock()
        self.site.database_command.return_value = ["kubectl", "exec", "-i", "kaname-pg-1", "-c", "postgres", "--"]
        self.site.k.return_value = BOOT_ID
        self.site.query.side_effect = [BEFORE[1], AFTER[1]]
        self.arm = self.enterContext(patch.object(clock, "arm_timer", return_value=FD))
        self.close = self.enterContext(patch.object(clock.os, "close"))
        self.read = self.enterContext(patch.object(clock.os, "read", side_effect=[pending(), pending()]))
        self.enterContext(patch.object(Path, "read_text", return_value=BOOT_ID + "\n"))
        self.realtime = self.enterContext(patch.object(clock.time, "time_ns", side_effect=[
            START - clock.SECOND, BEFORE[0], BEFORE[2], AFTER[0], AFTER[2], END + clock.SECOND,
        ]))

    def test_wraps_observation_in_one_armed_timer_and_two_postgres_brackets(self):
        with clock.monitor(self.site, START // clock.SECOND) as observed:
            self.assertEqual(observed, {})
            self.arm.assert_called_once_with(END + clock.TIMER_MARGIN_NS)
            self.read.assert_called_once_with(FD, 8)
            self.close.assert_not_called()
            self.assertEqual(self.site.query.call_count, 1)
        self.assertEqual(observed, proof())
        self.assertEqual(self.read.call_args_list, [call(FD, 8), call(FD, 8)])
        self.close.assert_called_once_with(FD)
        self.assertEqual([name for name, _, _ in self.site.method_calls],
                         ["database_command", "k", "query"] * 2)
        self.assertEqual(self.site.k.call_args_list, [
            call("exec", "kaname-pg-1", "-c", "postgres", "--request-timeout=5s", "--", "cat", str(clock.BOOT_ID)),
        ] * 2)
        for args, kwargs in self.site.query.call_args_list:
            self.assertIn("floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint * 1000", args[0])
            self.assertIn("NOT pg_is_in_recovery()", args[0])
            self.assertIn("deadline", kwargs)

    def test_final_read_rejects_a_step_even_with_unchanged_matching_brackets(self):
        self.read.side_effect = [pending(), OSError(errno.ECANCELED, "cancelled")]
        with self.assertRaisesRegex(clock.ClockError, "clock stepped"):
            with clock.monitor(self.site, START // clock.SECOND) as observed:
                pass
        self.assertEqual(observed, {})
        self.close.assert_called_once_with(FD)

    def test_timer_unavailable_skips_observation(self):
        self.arm.side_effect = clock.ClockError("Cannot arm Linux realtime clock step detection")
        with self.assertRaisesRegex(clock.ClockError, "Cannot arm"):
            with clock.monitor(self.site, START // clock.SECOND):
                self.fail("observation ran without a timer")
        self.site.database_command.assert_not_called()

    def test_database_boot_mismatch_prevents_observation(self):
        self.site.k.return_value = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        with self.assertRaisesRegex(clock.ClockError, "share a Linux boot"):
            with clock.monitor(self.site, START // clock.SECOND):
                self.fail("observation ran after boot mismatch")
        self.site.query.assert_not_called()
        self.close.assert_called_once_with(FD)

    def test_preflight_sample_cannot_run_in_the_window(self):
        self.realtime.side_effect = [START - clock.SECOND, START]
        with self.assertRaisesRegex(clock.ClockError, "window opened"):
            with clock.monitor(self.site, START // clock.SECOND):
                self.fail("observation ran without an opening bracket")
        self.site.query.assert_not_called()
        self.close.assert_called_once_with(FD)

    def test_postflight_must_follow_end_of_window(self):
        self.realtime.side_effect = [START - clock.SECOND, BEFORE[0], BEFORE[2], END - 1, AFTER[2], END + clock.SECOND]
        with self.assertRaisesRegex(clock.ClockError, "whole registration window"):
            with clock.monitor(self.site, START // clock.SECOND) as observed:
                pass
        self.assertEqual(observed, {})
        self.close.assert_called_once_with(FD)

    def test_early_observer_failure_releases_timer_without_a_proof(self):
        with self.assertRaisesRegex(RuntimeError, "observation failed"):
            with clock.monitor(self.site, START // clock.SECOND) as observed:
                raise RuntimeError("observation failed")
        self.assertEqual(observed, {})
        self.read.assert_called_once_with(FD, 8)
        self.close.assert_called_once_with(FD)


class ClockTimerTest(TestCase):
    def test_end_of_file_expiration_and_read_errors_are_not_evidence(self):
        for data in (b"", (1).to_bytes(8, "little")):
            with patch.object(clock.os, "read", return_value=data):
                with self.assertRaisesRegex(clock.ClockError, "expired or returned no evidence"):
                    clock.check_timer(FD)
        with patch.object(clock.os, "read", side_effect=OSError(errno.EBADF, "unreadable")):
            with self.assertRaisesRegex(clock.ClockError, "Cannot read"):
                clock.check_timer(FD)

    def test_missing_timerfd_is_an_explicit_error(self):
        with patch.object(clock.os, "timerfd_create", None, create=True), patch.object(
                clock, "libc_timerfd", side_effect=OSError(errno.ENOSYS, "timerfd unavailable")):
            with self.assertRaisesRegex(clock.ClockError, "Cannot arm Linux realtime clock step detection"):
                clock.arm_timer(END)

    def test_native_timer_is_absolute_realtime_one_shot_with_step_cancellation(self):
        with patch.object(clock.os, "timerfd_create", return_value=FD, create=True) as create, patch.object(
                clock.os, "timerfd_settime_ns", create=True) as settime:
            self.assertEqual(clock.arm_timer(END), FD)
        create.assert_called_once_with(time.CLOCK_REALTIME, flags=os.O_NONBLOCK | os.O_CLOEXEC)
        settime.assert_called_once_with(FD, flags=1 | 2, initial=END)

    @skipUnless(sys.platform == "linux", "Requires Linux timerfd")
    def test_timerfd_is_nonblocking_and_close_on_exec_on_linux(self):
        fd = clock.arm_timer(time.time_ns() + 60 * clock.SECOND)
        try:
            self.assertFalse(os.get_blocking(fd))
            self.assertFalse(os.get_inheritable(fd))
            clock.check_timer(fd)
            clock.check_timer(fd)
        finally:
            os.close(fd)

    @skipUnless(sys.platform == "linux", "Requires Ubuntu 24.04-compatible Linux libc")
    def test_python312_libc_fallback_arms_real_timerfd(self):
        with patch.object(clock.os, "timerfd_create", None, create=True):
            fd = clock.arm_timer(time.time_ns() + 60 * clock.SECOND)
        try:
            self.assertFalse(os.get_blocking(fd))
            self.assertFalse(os.get_inheritable(fd))
            clock.check_timer(fd)
        finally:
            os.close(fd)


if __name__ == "__main__":
    main()
