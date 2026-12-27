# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Create an account and verify its invitation after restore on isolated Kind."""

from http.client import HTTPException
from importlib import import_module
import json
from pathlib import Path
import re
import ssl
import sys
import time
from urllib.parse import urlencode, urlsplit

registration = import_module("binding-registrations")
rights = import_module("binding-rights")
login_lane = import_module("seed_login_lane")
HOST = "kaname.example.test"


class PodFront(rights.PublicFront):
    def __init__(self, pki, rest, issuance):
        self.own = f"https://{HOST}:{rest}"
        self.issuance = f"https://{HOST}:{issuance}"
        self.tls = ssl.create_default_context(cafile=pki / "ca.crt")

    def http(self, url, *, method="GET", headers=None, form=None, body=None, timeout=10):
        # Forward directly to a pod while checking its public TLS name.
        address = urlsplit(url)
        headers = {"Accept": "application/json", **(headers or {})}
        data = None
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            data = urlencode(form).encode()
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        path = address.path + ("?" + address.query if address.query else "")
        connection = registration.EdgeConnection(address.hostname, address.port, "127.0.0.1", self.tls, timeout)
        try:
            connection.request(method, path, data, headers)
            with connection.getresponse() as response:
                return response.status, dict(response.headers.items()), response.read().decode()
        finally:
            connection.close()


def restored_invitation_matches(profile, member, owner, previous=None):
    # User.List(accountId) returns membershipProfile. It omits the platform
    # inviter. The account inviter belongs to the Membership in both states.
    state = "PENDING" if previous is None else "ACTIVE"
    if not (profile.get("id") and profile["id"] != owner and profile["id"] == member.get("userId")
            and profile.get("inviteStatus") == member.get("state") == state
            and profile.get("invitedBy", "") == "" and member.get("invitedBy") == owner
            and re.fullmatch(r"mbr-[0-9a-z]{17}", member.get("id", "")) and member.get("createdAt")):
        return False
    return previous is None or all(previous.get(key) == member.get(key)
                                   for key in ("id", "accountId", "userId", "invitedBy", "createdAt"))


def create(work, pki, run, phase, lane_port, issuance_port, rest_port):
    env = json.loads((work / "edge-environment.json").read_text(encoding="utf-8"))
    emails = [item["value"] for item in env["values"] if item["key"] == "loginLaneEmail"]
    if (len(emails) != 1 or not isinstance(emails[0], str)
            or not re.fullmatch(r"kind-[0-9a-f]{16}@kaname\.example\.test", emails[0])):
        raise rights.CheckFailed("Account creation requires the synthetic Kind login fixture")
    values = {item["key"]: item["value"] for item in env["values"]}
    lane = login_lane.LaneHttp(f"https://localhost:{lane_port}", pki)
    session = login_lane.login(lane, emails[0], values["loginLanePassword"])
    if not session or not session["verified"]:
        raise rights.CheckFailed("Account creation requires the verified fixture user")
    front = PodFront(pki, rest_port, issuance_port)
    client_id, redirect = f"kind-k07-{run}", f"https://{HOST}/k07/callback"
    code, verifier = rights.ceremony.authorize(front, client_id, redirect, session["bearer"])
    status, _, raw = front.http(front.issuance + "/iam/v1/token", method="POST", form={
        "grant_type": "authorization_code", "client_id": client_id, "code": code,
        "code_verifier": verifier, "redirect_uri": redirect,
    })
    bearer = json.loads(raw).get("access_token")
    if status != 200 or not isinstance(bearer, str) or not bearer:
        raise rights.CheckFailed("Account creation did not receive an OAuth bearer")
    name = f"aa-{run}-{phase}"
    accounts = "/iam/v1/accounts"
    deadline = time.monotonic() + 25
    _, result = rights.operation(front, "POST", accounts, bearer, {"name": name}, deadline)
    account, owner = result.get("id", ""), result.get("ownerUserId", "")
    if (result.get("name") != name or not isinstance(account, str) or not isinstance(owner, str)
            or not re.fullmatch(r"acc[a-z0-9]{17}", account) or not re.fullmatch(r"usr[a-z0-9]{17}", owner)):
        raise rights.CheckFailed("The operation did not return the created account and its owner")
    read = rights.get(front, f"{accounts}/{account}", bearer, rights.remaining(deadline, "owner Account.Get"))
    if (read.get("id"), read.get("name"), read.get("ownerUserId")) != (account, name, owner):
        raise rights.CheckFailed("The owner did not read the account returned by the operation")
    return account


def main():
    work, pki, run, phase, *ports = sys.argv[1:]
    try:
        return create(Path(work), Path(pki), run, phase, *map(int, ports))
    except rights.ceremony.FINDINGS + (rights.CheckFailed, login_lane.Unmet, HTTPException,
                                      AttributeError, KeyError, OSError, TypeError, ValueError):
        # Shared authentication helpers can include raw response text.
        raise SystemExit("Kind account creation did not complete through the product API") from None


if __name__ == "__main__":
    print(main())
