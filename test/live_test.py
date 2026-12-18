#!/usr/bin/env python3
"""Live test of ldap-sync against a real OpenLDAP (see run-live.sh).

Plays Zitadel: sends preuserinfo requests and events, signed with the same
keys the service reads, and checks the directory with ldapsearch. Standard
library only, plus the ldapsearch binary.
"""

import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SECRETS = os.path.join(HERE, "secrets")
SYNC_URL = "http://127.0.0.1:18080"  # 8080 is often taken on a workstation
LDAP_URL = "ldap://127.0.0.1:1389"
BIND_DN = "cn=admin,dc=example,dc=org"
PEOPLE = "ou=people,dc=example,dc=org"
GRANT_ACTIVE = 1  # not 2 (inactive)


def secret(name):
    with open(os.path.join(SECRETS, name)) as f:
        return f.read().strip().encode()


def sign(key, body):
    t = str(int(time.time()))
    mac = hmac.new(key, t.encode() + b"." + body, hashlib.sha256).hexdigest()
    return f"t={t},v1={mac}"


def post(path, payload, signed_with=None):
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if signed_with is not None:
        headers["ZITADEL-Signature"] = sign(signed_with, body)
    req = urllib.request.Request(SYNC_URL + path, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"{}")
        except ValueError:
            return e.code, {"raw": raw[:200].decode(errors="replace")}


def login_payload(login, verified=True, roles=("employee",), given="Alice", family="Example"):
    return {
        "user": {
            "id": f"zid-{login}",
            "preferred_login_name": login,
            "human": {
                "first_name": given, "last_name": family, "display_name": f"{given} {family}",
                "email": f"{login}@example.com", "is_email_verified": verified,
            },
        },
        "userinfo": {"preferred_username": login},
        "user_grants": [{"roles": list(roles), "state": GRANT_ACTIVE}] if roles else [],
    }


def ldap_entry(login, attrs=("cn", "givenName", "mail")):
    """The LDAP entry for login as ldapsearch prints it, or '' if none."""
    out = subprocess.run(
        ["ldapsearch", "-LLL", "-x", "-H", LDAP_URL, "-D", BIND_DN,
         "-w", secret("ldap_password").decode(), "-b", PEOPLE,
         f"(uid={login})", *attrs],
        capture_output=True, text=True, timeout=20,
    )
    if out.returncode != 0:
        raise RuntimeError(f"ldapsearch failed: {out.stderr.strip()}")
    return out.stdout


RESULTS = []


def check(name, condition, detail=""):
    RESULTS.append((name, bool(condition)))
    print(("PASS " if condition else "FAIL ") + name + (f"  [{detail}]" if detail and not condition else ""))


def main():
    login_key = secret("signing_key")
    events_key = secret("events_signing_key")

    check("unsigned login request is refused with 401", post("/", login_payload("alice"))[0] == 401)

    status, body = post("/", login_payload("alice"), login_key)
    claims = (body.get("append_claims") or [{}])[0].get("value", [])
    check("verified user with a role is admitted (200)", status == 200, f"status {status} {body}")
    check("groups claim carries the role", claims == ["employee"], f"claims {claims}")
    entry = ldap_entry("alice")
    check("LDAP entry written for alice", "dn: uid=alice," in entry, entry)
    check("entry has the name from the login", "givenName: Alice" in entry, entry)

    status, body = post("/", login_payload("alice", given="Alicia"), login_key)
    entry = ldap_entry("alice")
    check("changed name is written on the next login", status == 200 and "givenName: Alicia" in entry, entry)

    status, body = post("/", login_payload("bob", verified=False), login_key)
    check("unverified email is refused (403)", status == 403, f"status {status}")
    check("no LDAP entry for the refused user", "dn:" not in ldap_entry("bob"))

    status, body = post("/", login_payload("carol", roles=()), login_key)
    check("user without a role is refused (403)", status == 403, f"status {status}")
    check("no LDAP entry for a user without a role", "dn:" not in ldap_entry("carol"))

    status, body = post("/", login_payload("admin", roles=()), login_key)
    check("SYNC_EXEMPT login skips the checks (200, no entry)", status == 200 and "dn:" not in ldap_entry("admin"),
          f"status {status}")

    status, _ = post("/events", {"event_type": "user.human.added", "aggregateID": "zid-alice"})
    check("unsigned event is refused with 401", status == 401, f"status {status}")

    status, _ = post("/events", {"event_type": "user.human.added", "aggregateID": "zid-alice"}, events_key)
    check("signed event is accepted (200)", status == 200, f"status {status}")

    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
