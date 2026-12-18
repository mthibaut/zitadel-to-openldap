#!/usr/bin/env python3
"""Live test of ldap-sync against real Zitadel and OpenLDAP (see run-live-zitadel.sh).

Configures Zitadel through its API the way the Ansible role does (project with
role assertion, ldap-sync machine user and token, events target, preuserinfo
target), starts ldap-sync, then drives real users and checks OpenLDAP after each
step. Zitadel sends the events itself, so this exercises its real signatures
and payloads. Standard library only, plus ldapsearch on the host.

Not covered: an interactive login, which would drive the preuserinfo hook.
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SECRETS = os.path.join(HERE, "secrets")
ADMIN = "http://127.0.0.1:18090"
HOST = "localhost"  # Zitadel selects the instance by Host header
LDAP_URL = "ldap://127.0.0.1:1389"
LDAP_ADMIN = "cn=admin,dc=example,dc=org"
PEOPLE = "ou=people,dc=example,dc=org"
SYNC_KEYS = os.path.join(SECRETS, "ldap-sync-key")
EVENT_TYPES = [
    "user.human.added", "user.human.profile.changed", "user.human.email.changed",
    "user.human.email.verified", "user.username.changed", "user.deactivated",
    "user.reactivated", "user.removed", "user.grant.added", "user.grant.changed",
    "user.grant.removed", "user.grant.cascade.removed", "user.grant.deactivated",
    "user.grant.reactivated",
]
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f"  [{detail}]"), flush=True)


def read_secret(name):
    with open(os.path.join(SECRETS, name)) as f:
        return f.read().strip()


def api(method, path, body=None, token=None):
    """Call Zitadel's API. Returns (status, parsed JSON or raw text)."""
    if token is None:
        token = read_secret("bootstrap/admin.pat")
    headers = {"Host": HOST, "Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(ADMIN + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        return e.code, raw


def must(method, path, body=None, token=None):
    status, data = api(method, path, body, token)
    if status >= 300:
        raise RuntimeError(f"{method} {path} -> {status}: {str(data)[:300]}")
    return data


def wait_until(fn, timeout, interval=2):
    end = time.time() + timeout
    while time.time() < end:
        try:
            value = fn()
            if value:
                return value
        except Exception:
            pass
        time.sleep(interval)
    return None


def ldap_entry(login):
    out = subprocess.run(
        ["ldapsearch", "-LLL", "-x", "-H", LDAP_URL, "-D", LDAP_ADMIN,
         "-w", read_secret("ldap_password"), "-b", PEOPLE, f"(uid={login})", "*", "employeeNumber"],
        capture_output=True, text=True, timeout=30,
    )
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip())
    return out.stdout


def entry_has(login, text):
    return text in ldap_entry(login)


def configure():
    """Set up Zitadel as the Ansible role does. Returns the project id."""
    project = must("POST", "/management/v1/projects", {"name": "applications", "projectRoleAssertion": True})
    pid = project["id"]
    must("POST", f"/management/v1/projects/{pid}/roles", {"roleKey": "employee", "displayName": "Employee"})

    machine = must("POST", "/management/v1/users/machine", {
        "userName": "ldap-sync", "name": "ldap-sync", "accessTokenType": "ACCESS_TOKEN_TYPE_BEARER"})
    uid = machine["userId"]
    must("POST", "/management/v1/orgs/me/members", {"userId": uid, "roles": ["ORG_OWNER_VIEWER"]})
    pat = must("POST", f"/management/v1/users/{uid}/pats", {"expirationDate": "2099-12-31T00:00:00Z"})

    os.makedirs(SYNC_KEYS, exist_ok=True)
    write_key("zitadel_token", pat["token"])
    write_key("project_id", pid)

    must("POST", "/v2/actions/targets", {
        "name": "ldap-sync-events", "endpoint": "http://ldap-sync:8080/events",
        "timeout": "10s", "restAsync": {}})
    must("POST", "/v2/actions/targets", {
        "name": "ldap-sync", "endpoint": "http://ldap-sync:8080/",
        "timeout": "10s", "restCall": {"interruptOnError": True}})
    targets = {t["name"]: t for t in must("POST", "/v2/actions/targets/search", {})["targets"]}
    write_key("events_signing_key", targets["ldap-sync-events"]["signingKey"])
    write_key("signing_key", targets["ldap-sync"]["signingKey"])

    for event in EVENT_TYPES:
        must("PUT", "/v2/actions/executions", {
            "condition": {"event": {"event": event}}, "targets": [targets["ldap-sync-events"]["id"]]})
    must("PUT", "/v2/actions/executions", {
        "condition": {"function": {"name": "preuserinfo"}}, "targets": [targets["ldap-sync"]["id"]]})
    return pid


def write_key(name, value):
    path = os.path.join(SYNC_KEYS, name)
    if os.path.exists(path):
        os.chmod(path, 0o600)
        os.unlink(path)
    with open(path, "w") as f:
        f.write(value)
    os.chmod(path, 0o400)


def start_sync():
    subprocess.run(["docker", "compose", "-f", os.path.join(HERE, "zitadel-compose.yml"),
                    "--profile", "sync", "up", "-d", "--build", "ldap-sync"], check=True)
    # ldap-sync answers GET / once it is up.
    def answers():
        try:
            urllib.request.urlopen("http://127.0.0.1:18080/", timeout=5)
        except urllib.error.HTTPError:
            pass  # any HTTP answer means the service is up
        return True
    return bool(wait_until(answers, 60))


def create_user(username, given, family):
    user = must("POST", "/v2/users/human", {
        "username": username,
        "profile": {"givenName": given, "familyName": family},
        "email": {"email": f"{username}@example.com", "isVerified": True},
    })
    return user["userId"]


def main(started, pid):
    check("ldap-sync starts and answers", started, "no answer on port 18080")

    # Zitadel reports user.human.added before the grant exists: no entry yet.
    uid = create_user("carol", "Carol", "Example")
    time.sleep(10)
    check("user without a role gets no LDAP entry", not entry_has("carol", "dn:"), ldap_entry("carol"))

    must("POST", f"/management/v1/users/{uid}/grants", {"projectId": pid, "roleKeys": ["employee"]})
    written = wait_until(lambda: entry_has("carol", f"employeeNumber: {uid}"), 60)
    check("granting the role writes the entry (Zitadel event)", written, ldap_entry("carol"))
    check("entry has the name from Zitadel", written and "givenName: Carol" in ldap_entry("carol"), ldap_entry("carol"))

    must("PUT", f"/v2/users/human/{uid}", {"profile": {"givenName": "Caroline", "familyName": "Example"}})
    changed = wait_until(lambda: "givenName: Caroline" in ldap_entry("carol"), 60)
    check("profile change is written (Zitadel event)", changed, ldap_entry("carol"))

    must("POST", f"/v2/users/{uid}/deactivate", {})
    gone = wait_until(lambda: not entry_has("carol", "dn:"), 60)
    check("deactivation removes the entry (Zitadel event)", gone, ldap_entry("carol"))

    must("POST", f"/v2/users/{uid}/reactivate", {})
    back = wait_until(lambda: entry_has("carol", f"employeeNumber: {uid}"), 60)
    check("reactivation writes the entry again (Zitadel event)", back, ldap_entry("carol"))

    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)} passed, {len(failed)} failed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["configure"]:
        print("project", configure())
        sys.exit(0)
    # Zitadel resolves a target's address when it is registered, so ldap-sync runs first.
    started = start_sync()
    pid = configure()
    sys.exit(main(started, pid))
