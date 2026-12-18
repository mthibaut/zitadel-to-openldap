"""ldap_sync.py: provisioning on events, closing accounts, the HTTP handler and
the catch-up on start. Zitadel, LDAP and OpenProject are mocked."""

import base64
import json
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from conftest import ROOT

sys.path.insert(0, str(ROOT))
import ldap_sync as ls  # noqa: E402
import openproject_group_sync as ogs  # noqa: E402


def drain():
    out = []
    while not ls.events.empty():
        out.append(ls.events.get_nowait())
    return out


@pytest.fixture(autouse=True)
def clean_queue():
    drain()
    yield
    drain()


def zitadel_user(verified=True, state="USER_STATE_ACTIVE", login="jane@example.com"):
    return {"user": {
        "state": state, "preferredLoginName": login,
        "human": {"email": {"email": login, "isVerified": verified},
                  "profile": {"givenName": "Jane", "familyName": "Doe", "displayName": "Jane Doe"}},
    }}


# --- provision: what an event does to LDAP and OpenProject ----------------

def test_provision_for_a_vanished_user_closes_their_entry(monkeypatch):
    monkeypatch.setattr(ls, "zitadel", lambda *a, **k: None)
    monkeypatch.setattr(ls, "uid_for", lambda zid: "jane@example.com")
    closed = []
    monkeypatch.setattr(ls, "close", lambda uid, why: closed.append((uid, why)) or "closed")
    assert ls.provision("z1", "user.removed") == "closed"
    assert closed == [("jane@example.com", "deleted in Zitadel")]


def test_provision_for_a_vanished_user_without_an_entry_does_nothing(monkeypatch):
    monkeypatch.setattr(ls, "zitadel", lambda *a, **k: None)
    monkeypatch.setattr(ls, "uid_for", lambda zid: None)
    assert ls.provision("z1", "user.removed") == "z1: deleted, nothing to close"


def test_provision_for_a_deactivated_user_closes_their_entry(monkeypatch):
    monkeypatch.setattr(ls, "zitadel", lambda *a, **k: zitadel_user(state="USER_STATE_INACTIVE"))
    closed = []
    monkeypatch.setattr(ls, "close", lambda uid, why: closed.append((uid, why)) or "closed")
    ls.provision("z1", "user.deactivated")
    assert closed == [("jane@example.com", "deactivated")]


def test_provision_skips_unverified_email(monkeypatch):
    monkeypatch.setattr(ls, "zitadel", lambda *a, **k: zitadel_user(verified=False))
    monkeypatch.setattr(ls, "project_grants", lambda **q: [("jane@example.com", "z1", ["staff"])])
    monkeypatch.setattr(ls, "upsert", lambda *a: pytest.fail("LDAP written for an unverified user"))
    assert ls.provision("z1", "user.human.added") is None


def test_provision_skips_a_user_without_a_role(monkeypatch):
    monkeypatch.setattr(ls, "zitadel", lambda *a, **k: zitadel_user())
    monkeypatch.setattr(ls, "project_grants", lambda **q: [])
    monkeypatch.setattr(ls, "upsert", lambda *a: pytest.fail("LDAP written without a role"))
    assert ls.provision("z1", "user.human.added") is None


def test_provision_writes_ldap_for_a_user_with_a_role(monkeypatch):
    monkeypatch.setattr(ls, "zitadel", lambda *a, **k: zitadel_user())
    monkeypatch.setattr(ls, "project_grants", lambda **q: [("jane@example.com", "z1", ["staff"])])
    written = []
    monkeypatch.setattr(ls, "upsert", lambda *a: written.append(a) or "added")
    monkeypatch.setattr(ls, "op", None)
    msg = ls.provision("z1", "user.human.added")
    assert msg == "jane@example.com: added, roles ['staff']"
    assert written == [("jane@example.com", "Jane", "Doe", "Jane Doe", "jane@example.com", "z1")]


def _op_setup(monkeypatch, mapping=None, managed=("IT",)):
    """Pretend OpenProject is configured; the lock and mapper are real."""
    monkeypatch.setattr(ls, "op", object())
    hook = SimpleNamespace(lock=threading.Lock(),
                           mapper=ogs.Mapper(mapping or {"staff": "IT"}, managed=list(managed)))
    monkeypatch.setattr(ls, "op_hook", hook)
    monkeypatch.setattr(ls, "upsert", lambda *a: "updated")
    monkeypatch.setattr(ls, "zitadel", lambda *a, **k: zitadel_user())
    monkeypatch.setattr(ls, "project_grants", lambda **q: [("jane@example.com", "z1", ["staff"])])
    return hook


def test_reactivated_user_is_unlocked_and_synced_in_openproject(monkeypatch):
    _op_setup(monkeypatch)
    monkeypatch.setattr(ls, "op_set_lock", lambda uid, locked: locked is False)
    monkeypatch.setattr(ls, "op_user", lambda uid: {"id": 1})
    monkeypatch.setattr(ogs, "sync_user", lambda op, uid, groups, managed: ["joined IT"])
    msg = ls.provision("z1", "user.reactivated")
    assert "unlocked in OpenProject" in msg and "joined IT" in msg


def test_new_user_with_an_access_role_gets_an_openproject_account(monkeypatch):
    _op_setup(monkeypatch)
    monkeypatch.setattr(ls, "OP_ACCESS_ROLES", {"staff"})
    accounts = iter([None, {"id": 2}])  # no account yet, then one exists
    monkeypatch.setattr(ls, "op_user", lambda uid: next(accounts))
    monkeypatch.setattr(ls, "op_create", lambda uid: {"id": 2})
    monkeypatch.setattr(ogs, "sync_user", lambda *a: [])
    assert "OpenProject account made" in ls.provision("z1", "user.human.added")


def test_openproject_refusing_to_make_the_account_is_an_error(monkeypatch):
    _op_setup(monkeypatch)
    monkeypatch.setattr(ls, "OP_ACCESS_ROLES", {"staff"})
    monkeypatch.setattr(ls, "op_user", lambda uid: None)
    monkeypatch.setattr(ls, "op_create", lambda uid: None)
    with pytest.raises(RuntimeError, match="did not make the account"):
        ls.provision("z1", "user.human.added")


def test_close_locks_and_removes_when_openproject_is_configured(monkeypatch):
    _op_setup(monkeypatch)
    monkeypatch.setattr(ls, "op_set_lock", lambda uid, locked: True)
    monkeypatch.setattr(ls, "remove_entry", lambda uid: True)
    assert ls.close("jane@example.com", "deleted") == \
        "jane@example.com (deleted): locked in OpenProject, LDAP entry removed"


def test_close_without_openproject_only_removes_the_entry(monkeypatch):
    monkeypatch.setattr(ls, "op", None)
    monkeypatch.setattr(ls, "remove_entry", lambda uid: False)
    assert ls.close("jane@example.com", "deleted") == "jane@example.com (deleted): nothing to do"


def test_sync_all_groups_without_openproject_does_nothing(monkeypatch):
    monkeypatch.setattr(ls, "op", None)
    assert ls.sync_all_groups() is None


def test_sync_all_groups_reports_changes(monkeypatch):
    hook = _op_setup(monkeypatch)
    monkeypatch.setattr(ls, "project_grants", lambda **q: [("jane@example.com", "z1", ["staff"])])
    monkeypatch.setattr(ogs, "sync_all", lambda op, memberships, managed: (["IT: +1 -0"], []))
    assert ls.sync_all_groups() == "groups resynced: IT: +1 -0"
    assert hook.lock.locked() is False


# --- events in and the catch-up on start ----------------------------------

def test_user_event_is_queued_for_its_aggregate():
    ls.handle_event(json.dumps({"event_type": "user.human.profile.changed", "aggregateID": "z9"}))
    assert drain() == [("user.human.profile.changed", "z9")]


def test_grant_event_is_queued_for_the_user_named_in_its_payload():
    payload = base64.b64encode(json.dumps({"userId": "z7"}).encode()).decode()
    ls.handle_event(json.dumps({"event_type": "user.grant.added", "event_payload": payload}))
    assert drain() == [("user.grant.added", "z7")]


def test_grant_event_with_a_plain_payload_is_also_read():
    ls.handle_event(json.dumps({"event_type": "user.grant.removed", "event_payload": {"userId": "z8"}}))
    assert drain() == [("user.grant.removed", "z8")]


def test_unrelated_event_is_ignored():
    ls.handle_event(json.dumps({"event_type": "org.added", "aggregateID": "o1"}))
    assert drain() == []


def test_catch_up_retries_until_zitadel_answers(monkeypatch):
    calls = {"n": 0}

    def grants(**q):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("token not written yet")
        return [("a", "z1", ["x"]), ("b", "z2", ["y"]), ("c", "z1", ["x"])]

    monkeypatch.setattr(ls, "project_grants", grants)
    monkeypatch.setattr(ls.time, "sleep", lambda s: None)
    ls.catch_up()
    assert sorted(drain()) == [("start", "z1"), ("start", "z2")]


# --- the HTTP handler -----------------------------------------------------

@pytest.fixture
def server(monkeypatch):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), ls.Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def post(srv, path, body, headers=None):
    req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}",
                                 data=body, headers=headers or {}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def accept_all_signatures(monkeypatch):
    # Real checking is tested in test_ldap_sync; here the header just has to say ok.
    monkeypatch.setattr(ls, "signature_ok",
                        lambda header, body, key_file=None: header == "good")


def test_bad_signature_is_refused_with_401(server, monkeypatch):
    accept_all_signatures(monkeypatch)
    status, _ = post(server, "/", b"{}", {"ZITADEL-Signature": "bad", "Content-Length": "2"})
    assert status == 401


def test_login_hook_returns_claims_for_a_good_request(server, monkeypatch):
    accept_all_signatures(monkeypatch)
    monkeypatch.setattr(ls, "handle", lambda payload: (200, "ok", [{"key": "groups", "value": ["staff"]}]))
    status, obj = post(server, "/", b"{}", {"ZITADEL-Signature": "good", "Content-Length": "2"})
    assert status == 200
    assert obj == {"append_claims": [{"key": "groups", "value": ["staff"]}]}


def test_login_hook_without_claims_still_answers_empty_object(server, monkeypatch):
    # Empty, so applications drop old groups.
    accept_all_signatures(monkeypatch)
    monkeypatch.setattr(ls, "handle", lambda payload: (200, "ok", []))
    status, obj = post(server, "/", b"{}", {"ZITADEL-Signature": "good", "Content-Length": "2"})
    assert (status, obj) == (200, {})


def test_refused_login_returns_its_status(server, monkeypatch):
    accept_all_signatures(monkeypatch)
    monkeypatch.setattr(ls, "handle", lambda payload: (403, "refused", []))
    status, obj = post(server, "/", b"{}", {"ZITADEL-Signature": "good", "Content-Length": "2"})
    assert status == 403 and obj == {"error": "refused"}


def test_event_is_refused_when_no_events_key_is_configured(server, monkeypatch):
    accept_all_signatures(monkeypatch)
    monkeypatch.setattr(ls, "EVENTS_KEY_FILE", "")
    status, _ = post(server, "/events", b"{}", {"ZITADEL-Signature": "good", "Content-Length": "2"})
    assert status == 401


def test_good_event_is_accepted_and_queued(server, monkeypatch):
    accept_all_signatures(monkeypatch)
    monkeypatch.setattr(ls, "EVENTS_KEY_FILE", "/some/key")
    body = json.dumps({"event_type": "user.deactivated", "aggregateID": "z3"}).encode()
    status, _ = post(server, "/events", body, {"ZITADEL-Signature": "good", "Content-Length": str(len(body))})
    assert status == 200
    assert drain() == [("user.deactivated", "z3")]


def test_garbled_event_is_acknowledged_but_not_queued(server, monkeypatch):
    accept_all_signatures(monkeypatch)
    monkeypatch.setattr(ls, "EVENTS_KEY_FILE", "/some/key")
    status, _ = post(server, "/events", b"not json", {"ZITADEL-Signature": "good", "Content-Length": "8"})
    assert status == 200
    assert drain() == []
