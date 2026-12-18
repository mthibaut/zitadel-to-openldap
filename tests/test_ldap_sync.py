"""zitadel_docker/files/ldap_sync.py: signatures, DN/LDIF encoding, login decisions."""

import base64
import hashlib
import hmac
import os
import sys
import time
from types import SimpleNamespace

import pytest

from conftest import ROOT

# ldap_sync reads its configuration from the environment when it is imported.
for _k, _v in {
    "SYNC_LDAP_URL": "ldap://127.0.0.1",
    "SYNC_BIND_DN": "cn=admin,dc=example,dc=com",
    "SYNC_BIND_PASSWORD_FILE": "/nonexistent",
    "SYNC_BASE": "ou=people,dc=example,dc=com",
    "SYNC_SIGNING_KEY_FILE": "/nonexistent",
}.items():
    os.environ.setdefault(_k, _v)
sys.path.insert(0, str(ROOT))
import ldap_sync as ls  # noqa: E402


def sign(key, body, t=None):
    t = str(int(time.time()) if t is None else t)
    return f"t={t},v1={hmac.new(key, t.encode() + b'.' + body, hashlib.sha256).hexdigest()}"


@pytest.fixture
def key_file(tmp_path):
    path = tmp_path / "key"
    path.write_text("s3cret\n")
    return str(path)


# --- signatures -----------------------------------------------------------

def test_valid_signature_is_accepted(key_file):
    body = b'{"x": 1}'
    assert ls.signature_ok(sign(b"s3cret", body), body, key_file)


def test_tampered_body_is_refused(key_file):
    assert not ls.signature_ok(sign(b"s3cret", b"{}"), b"{ }", key_file)


def test_wrong_key_is_refused(key_file):
    assert not ls.signature_ok(sign(b"other", b"{}"), b"{}", key_file)


def test_old_timestamp_is_refused_as_a_replay(key_file):
    old = int(time.time()) - ls.MAX_AGE - 60
    assert not ls.signature_ok(sign(b"s3cret", b"{}", old), b"{}", key_file)


def test_missing_or_malformed_header_is_refused(key_file):
    assert not ls.signature_ok(None, b"{}", key_file)
    assert not ls.signature_ok("v1=abc", b"{}", key_file)
    assert not ls.signature_ok("t=notanumber,v1=abc", b"{}", key_file)


def test_any_listed_v1_signature_may_match(key_file):
    body = b"{}"
    good = sign(b"s3cret", body).split(",v1=")[1]
    t = sign(b"s3cret", body).split(",")[0]
    assert ls.signature_ok(f"{t},v1=deadbeef,v1={good}", body, key_file)


def test_missing_key_file_is_refused(tmp_path):
    assert not ls.signature_ok(sign(b"s3cret", b"{}"), b"{}", str(tmp_path / "absent"))


# --- DN and LDIF encoding -------------------------------------------------

@pytest.mark.parametrize("raw, escaped", [
    ("plain", "plain"),
    ("a,b", r"a\,b"),
    ("a+b", r"a\+b"),
    ('say "hi"', r'say \"hi\"'),
    ("a\\b", r"a\\b"),
    ("<x>;", r"\<x\>\;"),
    (" lead", r"\ lead"),
    ("#tag", r"\#tag"),
    ("trail ", r"trail\ "),
])
def test_dn_escape(raw, escaped):
    assert ls.dn_escape(raw) == escaped


def test_ldif_plain_value_is_written_as_text():
    assert ls.ldif_value("cn", "Jane Doe") == "cn: Jane Doe"


def test_ldif_non_ascii_value_is_base64():
    line = ls.ldif_value("cn", "Zoë")
    assert line.startswith("cn:: ")
    assert base64.b64decode(line[5:]).decode() == "Zoë"


def test_ldif_value_starting_with_colon_is_base64():
    assert ls.ldif_value("cn", ":odd").startswith("cn:: ")


# --- groups ---------------------------------------------------------------

def test_groups_are_the_roles_of_active_grants_only():
    payload = {"user_grants": [
        {"roles": ["sysadmin", "staff"], "state": 1},
        {"roles": ["external"], "state": ls.GRANT_INACTIVE},
        {"roles": ["staff"], "state": 1},
    ]}
    assert ls.groups(payload) == ["staff", "sysadmin"]


def test_groups_empty_without_grants():
    assert ls.groups({}) == []


# --- handle(): the login decision ----------------------------------------

def human_payload(verified=True, roles=("staff",), login="jane@example.com"):
    return {
        "user": {"id": "u1", "preferred_login_name": login,
                 "human": {"email": login, "is_email_verified": verified,
                           "first_name": "Jane", "last_name": "Doe", "display_name": "Jane Doe"}},
        "userinfo": {"preferred_username": login},
        "user_grants": [{"roles": list(roles), "state": 1}] if roles else [],
    }


@pytest.fixture
def no_ldap(monkeypatch):
    calls = []
    monkeypatch.setattr(ls, "upsert", lambda *a: calls.append(a) or "added")
    return calls


def test_non_human_user_gets_no_claims(no_ldap):
    status, _, claims = ls.handle({"user": {"human": None}})
    assert (status, claims) == (200, [])
    assert no_ldap == []


def test_unverified_email_is_refused(no_ldap):
    status, msg, _ = ls.handle(human_payload(verified=False))
    assert status == 403 and "unverified" in msg
    assert no_ldap == []


def test_user_without_a_role_is_refused(no_ldap):
    status, msg, _ = ls.handle(human_payload(roles=()))
    assert status == 403 and "no role" in msg
    assert no_ldap == []


def test_role_exempt_user_gets_in_without_a_role(no_ldap, monkeypatch):
    monkeypatch.setattr(ls, "ROLE_EXEMPT", {"jane@example.com"})
    status, _, claims = ls.handle(human_payload(roles=()))
    assert status == 200 and claims == [{"key": "groups", "value": []}]
    assert len(no_ldap) == 1


def test_exempt_user_is_passed_through_untouched(no_ldap, monkeypatch):
    monkeypatch.setattr(ls, "EXEMPT", {"jane@example.com"})
    status, msg, claims = ls.handle(human_payload(roles=()))
    assert (status, claims) == (200, []) and "exempt" in msg
    assert no_ldap == []


def test_verified_user_with_a_role_gets_groups_claim(no_ldap):
    status, msg, claims = ls.handle(human_payload(roles=("staff", "sysadmin")))
    assert status == 200
    assert claims == [{"key": "groups", "value": ["staff", "sysadmin"]}]
    assert "added" in msg
    assert no_ldap[0][0] == "jane@example.com"


def test_missing_username_is_a_bad_request(no_ldap):
    payload = human_payload()
    payload["userinfo"] = {}
    payload["user"]["preferred_login_name"] = ""
    status, _, _ = ls.handle(payload)
    assert status == 400


# --- uid_for: finding the LDAP entry of a Zitadel user -------------------

def fake_ldap(stdout):
    return lambda *a, **k: SimpleNamespace(stdout=stdout, returncode=0, stderr="")


def test_uid_for_reads_plain_and_base64_uids(monkeypatch):
    monkeypatch.setattr(ls, "ldap", fake_ldap("dn: x\nuid: jane@example.com\n"))
    assert ls.uid_for("z1") == "jane@example.com"
    encoded = base64.b64encode("Zoë@example.com".encode()).decode()
    monkeypatch.setattr(ls, "ldap", fake_ldap(f"dn: x\nuid:: {encoded}\n"))
    assert ls.uid_for("z1") == "Zoë@example.com"


def test_uid_for_without_an_entry_is_none(monkeypatch):
    monkeypatch.setattr(ls, "ldap", fake_ldap(""))
    assert ls.uid_for("z1") is None
