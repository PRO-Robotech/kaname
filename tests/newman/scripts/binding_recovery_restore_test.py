#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check the HTTP contract used to stage the S28 restore fixtures."""

from email.message import Message
from pathlib import Path
import runpy
import sys
import unittest

sys.dont_write_bytecode = True
ENTRY = Path(__file__).resolve().parents[3] / "operator" / "test" / "kind" / "pg-ha-load.py"
LOAD = runpy.run_path(str(ENTRY))

RUN = "0123456789ab"
REPLY = b'{"nextStep":"check mail"}'


def response(status, body, *cookies):
    message = Message()
    for cookie in cookies:
        message["Set-Cookie"] = cookie
    return status, message, body, 0, 1


class Lane:
    def __init__(self, *replies):
        self.replies = iter(replies)
        self.calls = []

    def ask(self, method, path, payload=None, form_cookie=None):
        self.calls.append((method, path, payload, form_cookie))
        return next(self.replies)


def form(token):
    return response(200, f'{{"csrfToken":"{token}"}}'.encode(), f"kaname_form={token}; Secure; Path=/")


class RecoveryRestoreTest(unittest.TestCase):
    def test_pair_uses_independent_forms_and_an_identical_public_response(self):
        lane = Lane(form("known"), response(200, REPLY), form("unknown"), response(200, REPLY))
        LOAD["recovery"](lane, RUN, pair=True)
        self.assertEqual(lane.calls, [
            ("GET", "/iam/v1/auth/csrf?form=recovery", None, None),
            ("POST", "/iam/v1/auth/recovery",
             {"email": f"aa-{RUN}-queue@kaname.example.test", "csrfToken": "known"}, "known"),
            ("GET", "/iam/v1/auth/csrf?form=recovery", None, None),
            ("POST", "/iam/v1/auth/recovery",
             {"email": f"aa-{RUN}-unknown@kaname.example.test", "csrfToken": "unknown"}, "unknown"),
        ])

    def test_rejects_a_different_next_step(self):
        lane = Lane(form("known"), response(200, REPLY), form("unknown"),
                    response(200, b'{"nextStep":"please retry"}'))
        with self.assertRaisesRegex(LOAD["ProbeError"], "replies differed"):
            LOAD["recovery"](lane, RUN, pair=True)

    def test_rejects_an_unexpected_status_shape_or_any_set_cookie_header(self):
        for reply in (response(429, REPLY), response(200, b'{"nextStep":" "}'),
                      response(200, b'{"nextStep":"check mail","other":1}'),
                      response(200, REPLY, "other=value; Secure; Path=/")):
            with self.subTest(status=reply[0]), self.assertRaisesRegex(LOAD["ProbeError"], "only nextStep"):
                LOAD["recovery"](Lane(form("token"), reply), RUN, pair=False)

    def test_cannot_post_without_a_valid_form_context(self):
        lane = Lane(response(200, b'{"csrfToken":"token"}'))
        with self.assertRaisesRegex(LOAD["ProbeError"], "CSRF"):
            LOAD["recovery"](lane, RUN, pair=False)
        self.assertEqual(lane.calls, [("GET", "/iam/v1/auth/csrf?form=recovery", None, None)])

    def test_fresh_control_posts_only_to_the_known_recipient(self):
        lane = Lane(form("fresh"), response(200, REPLY))
        LOAD["recovery"](lane, RUN, pair=False)
        self.assertEqual(len(lane.calls), 2)
        self.assertEqual(lane.calls[-1][2]["email"], f"aa-{RUN}-queue@kaname.example.test")

    def test_ready_control_uses_an_independent_recipient(self):
        lane = Lane(form("fresh"), response(200, REPLY))
        LOAD["recovery"](lane, RUN, pair=False, purpose="expiry")
        self.assertEqual(len(lane.calls), 2)
        self.assertEqual(lane.calls[-1][2]["email"], f"aa-{RUN}-expiry@kaname.example.test")


if __name__ == "__main__":
    unittest.main()
