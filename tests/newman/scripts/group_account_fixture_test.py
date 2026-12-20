# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""kaname#1037: групповая фикстура доказывает ACTIVE-членство без выдачи ролей."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "authz-fixtures"))
import seed_own_stand as seed


class Front:
    def __init__(self, field=None, read_code=200):
        self.field = field
        self.read_code = read_code
        self.created = []

    def json_ask(self, url, **kw):
        row = {"id": "mbr-fixture", "accountId": "acc-a", "userId": "usr-group", "state": "ACTIVE"}
        if kw.get("method") == "POST":
            self.created.append(kw["body"])
            return 200, {"id": "iop-fixture"}
        if self.field:
            row[self.field] = "PENDING" if self.field == "state" else "wrong"
        if "/operations/" in url:
            return 200, {"id": "iop-fixture", "done": True,
                         "response": {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}}
        if "/memberships?" in url:
            return 200, {"memberships": [row]}
        return self.read_code, row


def test_active_same_account_twin_has_no_role_assignment():
    front = Front()
    seed.active_group_account_member(front, "https://fixture", "token", "acc-a", "group@fixture.invalid", "usr-group")
    assert front.created == [{"accountId": "acc-a", "email": "group@fixture.invalid"}]


@pytest.mark.parametrize("field", ["accountId", "userId", "state"])
def test_one_fact_wrong_membership_is_rejected(field):
    with pytest.raises(seed.Finding, match="ACTIVE"):
        seed.active_group_account_member(Front(field), "https://fixture", "token", "acc-a", "group@fixture.invalid", "usr-group")


def test_unreadable_membership_is_rejected():
    with pytest.raises(seed.Finding, match="чтение"):
        seed.active_group_account_member(Front(read_code=403), "https://fixture", "token", "acc-a", "group@fixture.invalid", "usr-group")


def test_resource_capture_uses_authorized_pages_even_with_an_empty_receipt():
    class Pages:
        def json_ask(self, url, **kw):
            assert kw.get("token") == "user-a"
            if kw.get("method") == "POST":
                return 200, {"id": "iop1"}
            if "/operations/" in url:
                return 200, {"id": "iop1", "done": True,
                             "response": {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}}
            assert "/projects?accountId=acc-a" in url
            if "pageToken=next%2B" not in url:
                return 200, {"projects": [{"accountId": "acc-b", "name": "same", "id": "other"}],
                             "nextPageToken": "next+"}
            return 200, {"projects": [{"accountId": "acc-a", "name": "same", "id": "chosen"}]}

    result = seed.create_named_fixture(Pages(), "https://fixture", "user-a", "/iam/v1/projects",
                                       {"accountId": "acc-a", "name": "same"}, "fixture")
    assert result["id"] == "chosen"


@pytest.mark.parametrize("failure", ["wrong-op", "no-grant", "duplicate", "wrong-parent", "loop", "bad-result"])
def test_failed_capture_does_not_publish_an_id(failure):
    class Pages:
        def json_ask(self, url, **kw):
            if kw.get("method") == "POST":
                return 200, {"id": "iop1"}
            if "/operations/" in url:
                response = {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}
                if failure == "bad-result":
                    response = {"@type": "type.googleapis.com/kaname.cloud.iam.v1.Group", "id": "unrelated"}
                return 200, {"id": "other" if failure == "wrong-op" else "iop1", "done": True,
                             "response": response}
            assert failure != "wrong-op"
            if failure == "no-grant":
                return 403, {}
            row = {"id": "grp1", "name": "same", "accountId": "acc-b" if failure == "wrong-parent" else "acc-a"}
            return 200, {"groups": [row, {**row, "id": "grp2"}] if failure == "duplicate" else [row],
                         "nextPageToken": "again" if failure == "loop" else ""}

    with pytest.raises(seed.Finding):
        seed.create_named_fixture(Pages(), "https://fixture", "user-a", "/iam/v1/groups",
                                  {"accountId": "acc-a", "name": "same"}, "fixture")
