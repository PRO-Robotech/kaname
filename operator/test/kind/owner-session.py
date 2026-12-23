# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify a registered user's session through the public Kind HTTPS edge."""

import argparse
import json
from pathlib import Path
import ssl
import sys
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests" / "authz-fixtures"))
from seed_login_lane import (  # noqa: E402
    Finding,
    LaneHttp,
    RC_FINDING,
    RC_UNMET,
    SESSION_COOKIE,
    Unmet,
    credentials,
    login,
)


class PublicLaneHttp(LaneHttp):
    def __init__(self, base_url: str, ca: Path):
        self.base = base_url.rstrip("/")
        self.ctx = ssl.create_default_context(cafile=str(ca))


def check_session(http: PublicLaneHttp, email: str, password: str) -> None:
    try:
        session = login(http, email, password)
    except Finding:
        raise Finding("Password login through the public edge failed") from None
    if session is None or not session["verified"]:
        raise Finding("Password login did not yield a verified user session")

    route = "/iam/v1/auth/sessions"
    code, _, body = http.ask("GET", route, cookies={SESSION_COOKIE: session["bearer"]})
    if code != 200:
        raise Finding(f"Session listing with the user's cookie returned HTTP {code}, expected 200")
    try:
        document = json.loads(body)
    except json.JSONDecodeError:
        raise Finding("Session listing returned malformed JSON") from None
    sessions = document.get("sessions") if isinstance(document, dict) else None
    if not isinstance(sessions, list):
        raise Finding("Session listing did not return a sessions array")
    current = [row for row in sessions if isinstance(row, dict) and row.get("current") is True]
    if len(current) != 1 or not isinstance(current[0].get("id"), str) or not current[0]["id"]:
        raise Finding("Session listing did not identify exactly one current session")

    code, _, _ = http.ask("GET", route)
    if code != 401:
        raise Finding(f"Session listing without a cookie returned HTTP {code}, expected 401")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--ca", required=True, type=Path)
    args = parser.parse_args()
    url = urlsplit(args.base_url)
    if url.scheme != "https" or not url.hostname or url.username is not None:
        parser.error("--base-url must be an HTTPS address without user information")

    try:
        check_session(PublicLaneHttp(args.base_url, args.ca), *credentials())
    except Finding as error:
        print(error, file=sys.stderr)
        return RC_FINDING
    except (Unmet, OSError):
        print("Public HTTPS login prerequisites were unavailable", file=sys.stderr)
        return RC_UNMET
    print("Public HTTPS session listing returned the current session and denied anonymous access")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
