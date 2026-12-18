"""openproject_group_sync.py: group decisions, against an in-memory OpenProject."""

import sys

import pytest

from conftest import ROOT

sys.path.insert(0, str(ROOT))
import openproject_group_sync as ogs  # noqa: E402
from fakes import FakeOP  # noqa: E402


# --- Mapper ---------------------------------------------------------------

def test_mapper_translates_names_and_defaults_managed_to_targets():
    m = ogs.Mapper({"role-a": "IT", "role-b": "Management"})
    assert m(["role-a", "other"]) == ["IT", "other"]
    assert m.managed == {"IT", "Management"}


def test_mapper_explicit_managed_list_overrides_targets():
    m = ogs.Mapper({"role-a": "IT"}, managed=["IT", "Sales"])
    assert m.managed == {"IT", "Sales"}


def test_mapper_without_any_group_is_an_error():
    with pytest.raises(ValueError):
        ogs.Mapper({}, [])


# --- sync_user ------------------------------------------------------------

def test_sync_user_joins_a_managed_group_it_belongs_in():
    op = FakeOP(users=["alice"], groups={"IT": (1, [])})
    changes = ogs.sync_user(op, "alice", ["IT"], {"IT"})
    assert changes == ["joined IT"]
    assert op.group_table["IT"][1] == ["/api/v3/users/1"]


def test_sync_user_leaves_a_managed_group_it_no_longer_belongs_in():
    op = FakeOP(users=["alice"], groups={"IT": (1, ["/api/v3/users/1"])})
    assert ogs.sync_user(op, "alice", [], {"IT"}) == ["left IT"]
    assert op.group_table["IT"][1] == []


def test_sync_user_does_not_touch_unmanaged_groups():
    op = FakeOP(users=["alice"], groups={"Other": (7, ["/api/v3/users/1"])})
    assert ogs.sync_user(op, "alice", [], {"IT"}) == []
    assert op.group_table["Other"][1] == ["/api/v3/users/1"]


def test_sync_user_creates_a_missing_managed_group_when_user_belongs():
    op = FakeOP(users=["alice"])
    assert ogs.sync_user(op, "alice", ["IT"], {"IT"}) == ["created IT and joined"]
    assert op.calls == [("create", "IT", ["/api/v3/users/1"])]


def test_sync_user_creates_nothing_for_a_missing_group_the_user_is_not_in():
    op = FakeOP(users=["alice"])
    assert ogs.sync_user(op, "alice", [], {"IT"}) == []
    assert op.calls == []


def test_sync_user_is_a_no_op_when_already_in_line():
    op = FakeOP(users=["alice"], groups={"IT": (1, ["/api/v3/users/1"])})
    assert ogs.sync_user(op, "alice", ["IT"], {"IT"}) == []
    assert op.calls == []


def test_sync_user_without_an_account_returns_none():
    assert ogs.sync_user(FakeOP(), "nobody", ["IT"], {"IT"}) is None


# --- sync_all -------------------------------------------------------------

def test_sync_all_sets_members_and_drops_those_not_listed():
    op = FakeOP(users=["alice", "bob"],
                groups={"IT": (1, ["/api/v3/users/2"])})  # bob is in, not listed
    changes, unknown = ogs.sync_all(op, {"alice": ["IT"]}, {"IT"})
    assert changes == ["IT: +1 -1"]
    assert op.group_table["IT"][1] == ["/api/v3/users/1"]
    assert unknown == []


def test_sync_all_reports_logins_without_an_account():
    op = FakeOP(users=["alice"])
    changes, unknown = ogs.sync_all(op, {"alice": ["IT"], "ghost": ["IT"]}, {"IT"})
    assert unknown == ["ghost"]
    assert changes == ["created IT with 1 members"]


def test_sync_all_leaves_unmanaged_groups_alone():
    op = FakeOP(users=["alice"], groups={"Other": (9, ["/api/v3/users/1"])})
    ogs.sync_all(op, {}, {"IT"})
    assert op.group_table["Other"][1] == ["/api/v3/users/1"]
