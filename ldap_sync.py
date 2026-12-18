#!/usr/bin/env python3
"""Write Zitadel users into OpenLDAP while they log in.

Zitadel calls this (Actions v2, function "preuserinfo") whenever it builds
a user's claims, i.e. on every login to every application, and refuses the
login when this answers with an error. For each human user it:

- refuses accounts whose email is unverified, and accounts without an
  active role: nobody gets in until given one. Login names in SYNC_EXEMPT
  (local admins) skip everything below; those in SYNC_ROLE_EXEMPT
  (instance administrators, who need the console) only the role check;
- creates or updates uid=<preferred_username>,<SYNC_BASE> with the user's
  name and email, so OpenProject's header SSO finds them;
- adds a "groups" claim with the keys of the user's active project roles
  (Zitadel only passes the roles of the application's own project);
- sets the user's memberships of the OpenProject groups named in
  OPENPROJECT_GROUPS to match (afterwards, in the background, so that
  OpenProject being down never blocks a login). Other groups are left alone.

Zitadel also sends it events about users (POST /events, asynchronously), so
that accounts are ready before someone's first login and are closed when
they leave:

- an account made or changed, or its roles changed: the LDAP entry, and,
  with a role OpenProject admits (OPENPROJECT_ACCESS_ROLES), the OpenProject
  account and its groups. OpenProject makes the account itself, from the
  LDAP entry, on a request that logs in as the user through its header SSO;
- an account deactivated or deleted: its OpenProject account is locked and
  its LDAP entry removed; reactivated: unlocked and written again.

Locks and accounts made by hand in OpenProject are otherwise left alone.

Configuration comes from the environment; the LDAP admin password,
Zitadel's signing keys and its API token are read from files on every
request, so new ones take effect without a restart.
"""

import base64
import hashlib
import hmac
import json
import os
import queue
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import openproject_group_sync as ogs  # standard library only; used only when OpenProject is on

LDAP_URL = os.environ["SYNC_LDAP_URL"]
BIND_DN = os.environ["SYNC_BIND_DN"]
BIND_PASSWORD_FILE = os.environ["SYNC_BIND_PASSWORD_FILE"]
BASE = os.environ["SYNC_BASE"]
EXEMPT = {u.strip().lower() for u in os.environ.get("SYNC_EXEMPT", "").split(",") if u.strip()}
ROLE_EXEMPT = {u.strip().lower() for u in os.environ.get("SYNC_ROLE_EXEMPT", "").split(",") if u.strip()}
SIGNING_KEY_FILE = os.environ["SYNC_SIGNING_KEY_FILE"]
# Events (POST /events) come from a target of their own, with its own key.
EVENTS_KEY_FILE = os.environ.get("SYNC_EVENTS_SIGNING_KEY_FILE", "")
# Zitadel's API, to look up the user an event is about (a read-only token).
ZITADEL_URL = os.environ.get("ZITADEL_URL", "")
ZITADEL_HOST = os.environ.get("ZITADEL_HOST", "")
ZITADEL_TOKEN_FILE = os.environ.get("ZITADEL_TOKEN_FILE", "")
ZITADEL_PROJECT_ID_FILE = os.environ.get("ZITADEL_PROJECT_ID_FILE", "")
# Zitadel's signatures carry a timestamp; older requests are replays.
MAX_AGE = 300
# domain.UserGrantStateInactive: a deactivated authorization.
GRANT_INACTIVE = 2
# The LDAP attribute that holds Zitadel's user id, to find an entry by it.
ZID_ATTR = os.environ.get("SYNC_ZITADEL_ID_ATTRIBUTE", "employeeNumber")
# Port the HTTP endpoint listens on (Zitadel's actions and events call it).
PORT = int(os.environ.get("SYNC_PORT", "8080"))
# Optional OpenProject integration (openproject_group_sync.py). An empty
# OPENPROJECT_URL or no groups disable it, and then it is not imported at all.
OP_URL = os.environ.get("OPENPROJECT_URL", "")
OP_GROUPS = json.loads(os.environ.get("OPENPROJECT_GROUPS") or "{}")
OP_HOST = os.environ.get("OPENPROJECT_HOST")
# Roles that get an OpenProject account made before the first login.
OP_ACCESS_ROLES = set(json.loads(os.environ.get("OPENPROJECT_ACCESS_ROLES") or "[]"))
# OpenProject's header SSO, to have it make an account: header and secret.
OP_SSO_HEADER = os.environ.get("OPENPROJECT_SSO_HEADER", "")
OP_SSO_SECRET_FILE = os.environ.get("OPENPROJECT_SSO_SECRET_FILE", "")
op = op_hook = None
if OP_URL and OP_GROUPS:
    with open(os.environ["OPENPROJECT_TOKEN_FILE"]) as f:
        op = ogs.OpenProject(OP_URL, f.read().strip(), OP_HOST)
    # Role key -> OpenProject group name.
    op_hook = ogs.Hook(op, ogs.Mapper(OP_GROUPS))


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def read(path):
    with open(path) as f:
        return f.read().strip()


def signature_ok(header, body, key_file=SIGNING_KEY_FILE):
    # "t=<unix time>,v1=<hex HMAC-SHA256 of '<t>.<body>'>" (may repeat v1).
    try:
        key = read(key_file).encode()
    except OSError:
        return False
    parts = [p.split("=", 1) for p in (header or "").split(",") if "=" in p]
    stamps = [v for k, v in parts if k == "t"]
    sigs = [v for k, v in parts if k == "v1"]
    if len(stamps) != 1 or not sigs:
        return False
    try:
        if abs(time.time() - int(stamps[0])) > MAX_AGE:
            return False
    except ValueError:
        return False
    expected = hmac.new(key, stamps[0].encode() + b"." + body, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, s) for s in sigs)


def dn_escape(value):
    out = "".join("\\" + c if c in ',+"\\<>;=' else c for c in value)
    if out.startswith((" ", "#")):
        out = "\\" + out
    if out.endswith(" "):
        out = out[:-1] + "\\ "
    return out


def ldif_value(attr, value):
    # Base64 for anything LDIF cannot carry as plain text.
    if value.isascii() and value.isprintable() and not value.startswith((" ", ":", "<")):
        return f"{attr}: {value}"
    return f"{attr}:: {base64.b64encode(value.encode()).decode()}"


def ldap(tool, *args, ldif=None):
    # The password is read here, without its trailing newline: ldapsearch's -y
    # would keep the newline and the bind would fail.
    return subprocess.run(
        [tool, "-x", "-H", LDAP_URL, "-D", BIND_DN, "-w", read(BIND_PASSWORD_FILE), *args],
        input=ldif, capture_output=True, text=True, timeout=10,
    )


def upsert(uid, given, family, display, mail, zid=""):
    dn = f"uid={dn_escape(uid)},{BASE}"
    attrs = {
        "cn": display or f"{given} {family}".strip() or uid,
        "sn": family or uid,
        "givenName": given,
        "mail": mail,
        # Zitadel's user id (attribute ZID_ATTR): finds the entry when only that is known.
        ZID_ATTR: zid,
    }
    found = ldap("ldapsearch", "-LLL", "-b", dn, "-s", "base", "(objectClass=*)", *attrs)
    if found.returncode == 32:  # no such object
        lines = [f"dn: {dn}", "objectClass: inetOrgPerson", ldif_value("uid", uid)]
        lines += [ldif_value(k, v) for k, v in attrs.items() if v]
        result = ldap("ldapadd", ldif="\n".join(lines) + "\n")
        action = "added"
    elif found.returncode == 0:
        lines = [f"dn: {dn}", "changetype: modify"]
        for k, v in attrs.items():
            lines += [f"replace: {k}"] + ([ldif_value(k, v)] if v else []) + ["-"]
        result = ldap("ldapmodify", ldif="\n".join(lines) + "\n")
        action = "updated"
    else:
        raise RuntimeError(f"ldapsearch {dn}: {found.stderr.strip()}")
    if result.returncode != 0:
        raise RuntimeError(f"{action} {dn}: {result.stderr.strip()}")
    return action


def remove_entry(uid):
    result = ldap("ldapdelete", f"uid={dn_escape(uid)},{BASE}")
    if result.returncode not in (0, 32):  # 32: no such object
        raise RuntimeError(f"ldapdelete {uid}: {result.stderr.strip()}")
    return result.returncode == 0


def uid_for(zid):
    """The login of the LDAP entry written for Zitadel user `zid`, if any."""
    found = ldap("ldapsearch", "-LLL", "-b", BASE, f"({ZID_ATTR}={zid})", "uid")
    for line in found.stdout.splitlines():
        if line.startswith("uid: "):
            return line[5:]
        if line.startswith("uid:: "):
            return base64.b64decode(line[6:]).decode()
    return None


def groups(payload):
    keys = set()
    for grant in payload.get("user_grants") or []:
        if grant.get("state") != GRANT_INACTIVE:
            keys.update(grant.get("roles") or [])
    return sorted(keys)


def handle(payload):
    """Return (status, message, claims). Field names as in Zitadel's query.User."""
    user = payload.get("user") or {}
    human = user.get("human")
    if not human:
        return 200, "not a human user", []
    # The name OpenProject sees: oauth2-proxy passes preferred_username on.
    uid = (payload.get("userinfo") or {}).get("preferred_username") or user.get("preferred_login_name")
    mail = human.get("email") or ""
    verified = bool(human.get("is_email_verified"))
    if not uid:
        return 400, "no username in payload", []
    if uid.lower() in EXEMPT:
        return 200, f"{uid}: exempt", []
    user_groups = groups(payload)
    if not verified:
        return 403, f"{uid}: refused (email {mail!r} unverified)", []
    if not user_groups and uid.lower() not in ROLE_EXEMPT:
        return 403, f"{uid}: refused (no role)", []
    action = upsert(
        uid,
        human.get("first_name") or "",
        human.get("last_name") or "",
        human.get("display_name") or "",
        mail,
        user.get("id") or "",
    )
    if op_hook:
        op_hook.submit(uid, user_groups)
    claims = [{"key": "groups", "value": user_groups}]
    return 200, f"{uid}: {action}, groups {user_groups}", claims


### Events

# Event types handled. The Zitadel target should send only these.
# Grant events are about an authorization, not a user: their payload names
# the user, except on removal.
USER_EVENTS = {
    "user.human.added", "user.human.profile.changed", "user.human.email.changed",
    "user.human.email.verified", "user.username.changed",
    "user.deactivated", "user.reactivated", "user.removed",
}
GRANT_EVENTS = {
    "user.grant.added", "user.grant.changed", "user.grant.removed",
    "user.grant.cascade.removed", "user.grant.deactivated", "user.grant.reactivated",
}


def zitadel(method, path, body=None):
    """Call Zitadel's API; None for 404."""
    headers = {"Authorization": f"Bearer {read(ZITADEL_TOKEN_FILE)}", "Content-Type": "application/json"}
    if ZITADEL_HOST:
        headers["Host"] = ZITADEL_HOST
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(ZITADEL_URL + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise RuntimeError(f"Zitadel {method} {path}: {e.code} {e.read()[:300]!r}") from None


def project_grants(**query):
    """Active authorizations in the applications project, as
    [(login, user id, [role, ...])]; filter with userId=..."""
    queries = [{"projectIdQuery": {"projectId": read(ZITADEL_PROJECT_ID_FILE)}}]
    if "userId" in query:
        queries.append({"userIdQuery": {"userId": query["userId"]}})
    found, offset = [], 0
    while True:
        page = zitadel("POST", "/management/v1/users/grants/_search",
                       {"query": {"offset": str(offset), "limit": 500}, "queries": queries}) or {}
        result = page.get("result") or []
        found += [(g.get("userName", ""), g["userId"], g.get("roleKeys") or [])
                  for g in result if g.get("state", "USER_GRANT_STATE_ACTIVE") == "USER_GRANT_STATE_ACTIVE"]
        offset += len(result)
        if not result or offset >= int((page.get("details") or {}).get("totalResult") or 0):
            return found


def op_user(login):
    """The OpenProject account with this login, whatever its status."""
    filters = json.dumps([{"login": {"operator": "=", "values": [login]}},
                          {"status": {"operator": "=", "values": ["active", "invited", "registered", "locked"]}}])
    found = op.request("GET", "/api/v3/users?" + urllib.parse.urlencode({"filters": filters}))
    elements = found["_embedded"]["elements"]
    return elements[0] if elements else None


def op_create(login):
    """Have OpenProject make the account from its LDAP entry, as on a first
    login: one request through its header SSO, as the user."""
    req = urllib.request.Request(OP_URL + "/my/account", headers={
        "Host": OP_HOST, "X-Forwarded-Proto": "https",
        OP_SSO_HEADER: f"{login}:{read(OP_SSO_SECRET_FILE)}",
    })

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    try:
        urllib.request.build_opener(NoRedirect).open(req, timeout=60).close()
    except urllib.error.HTTPError as e:
        if e.code not in (301, 302, 303):
            raise RuntimeError(f"OpenProject SSO request for {login}: {e.code}") from None
    return op_user(login)


def op_set_lock(login, locked):
    user = op_user(login)
    if user is None or (user["status"] == "locked") == locked:
        return False
    op.request("POST" if locked else "DELETE", f"/api/v3/users/{user['id']}/lock")
    return True


def provision(zid, event):
    """Bring LDAP and OpenProject in line with Zitadel user `zid`."""
    user = (zitadel("GET", f"/v2/users/{zid}") or {}).get("user")
    if user is None or event == "user.removed":
        uid = uid_for(zid)
        if uid:
            return close(uid, "deleted in Zitadel")
        return f"{zid}: deleted, nothing to close"
    human = user.get("human")
    uid = user.get("preferredLoginName") or user.get("username")
    if not human or not uid or uid.lower() in EXEMPT:
        return None
    if user.get("state") == "USER_STATE_INACTIVE":
        return close(uid, "deactivated")
    email = human.get("email") or {}
    roles = sorted({r for _, _, rs in project_grants(userId=zid) for r in rs})
    if not email.get("isVerified") or not (roles or uid.lower() in ROLE_EXEMPT):
        return None
    profile = human.get("profile") or {}
    done = [upsert(uid, profile.get("givenName") or "", profile.get("familyName") or "",
                   profile.get("displayName") or "", email.get("email") or "", zid)]
    if op is not None:
        with op_hook.lock:
            if event == "user.reactivated" and op_set_lock(uid, False):
                done.append("unlocked in OpenProject")
            if op_user(uid) is None and set(roles) & OP_ACCESS_ROLES:
                if op_create(uid) is None:
                    raise RuntimeError(f"{uid}: OpenProject did not make the account")
                done.append("OpenProject account made")
            changes = ogs.sync_user(op, uid, op_hook.mapper(roles), op_hook.mapper.managed)
        done += changes or []
    return f"{uid}: {', '.join(done)}, roles {roles}"


def close(uid, why):
    done = []
    if op is not None:
        with op_hook.lock:
            if op_set_lock(uid, True):
                done.append("locked in OpenProject")
    if remove_entry(uid):
        done.append("LDAP entry removed")
    return f"{uid} ({why}): {', '.join(done) or 'nothing to do'}"


def sync_all_groups():
    """After a removed authorization (whose user the event does not name):
    set every managed OpenProject group from Zitadel."""
    if op is None:
        return None
    memberships = {}
    for login, _, roles in project_grants():
        memberships.setdefault(login, []).extend(roles)
    with op_hook.lock:
        changes, _ = ogs.sync_all(op, {u: op_hook.mapper(r) for u, r in memberships.items()},
                                  op_hook.mapper.managed)
    return f"groups resynced: {', '.join(changes) or 'no changes'}"


events = queue.Queue()


def catch_up():
    """Zitadel does not resend events missed while this was down: on start,
    go through everyone with a role once. Retries until Zitadel answers
    (on a first deployment its token is written after this starts)."""
    while True:
        try:
            for zid in sorted({zid for _, zid, _ in project_grants()}):
                events.put(("start", zid))
            return
        except Exception as e:
            log(f"catching up: {e}; retrying in a minute")
            time.sleep(60)


def worker():
    catch_up()
    while True:
        event, zid = events.get()
        for attempt in range(3):
            try:
                msg = provision(zid, event) if zid else sync_all_groups()
                if msg:
                    log(f"event {event}: {msg}")
                break
            except Exception as e:  # Zitadel or OpenProject busy: try again shortly
                log(f"event {event} ({zid or 'all'}): {e}")
                time.sleep(30)


def handle_event(body):
    event = json.loads(body)
    kind = event.get("event_type", "")
    payload = event.get("event_payload") or {}
    if isinstance(payload, str):
        payload = json.loads(base64.b64decode(payload) or "{}")
    if kind in USER_EVENTS:
        events.put((kind, event.get("aggregateID")))
    elif kind in GRANT_EVENTS:
        events.put((kind, payload.get("userId")))


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/events":
            if not (EVENTS_KEY_FILE and signature_ok(self.headers.get("ZITADEL-Signature"), body, EVENTS_KEY_FILE)):
                log("event refused: bad or missing signature")
                return self.reply(401, {"error": "bad signature"})
            try:
                handle_event(body)
            except (ValueError, TypeError) as e:
                log(f"event not understood: {e}")
            return self.reply(200, {})
        if not signature_ok(self.headers.get("ZITADEL-Signature"), body):
            log("refused: bad or missing signature")
            return self.reply(401, {"error": "bad signature"})
        try:
            status, msg, claims = handle(json.loads(body))
        except Exception as e:  # report, and fail the login
            status, msg, claims = 500, f"error: {e}", []
        log(msg)
        if status != 200:
            return self.reply(status, {"error": msg})
        # Always sent, even when empty, so applications drop old groups.
        self.reply(200, {"append_claims": claims} if claims else {})

    def do_GET(self):
        self.reply(200, {"status": "ok"})

    def reply(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    if EVENTS_KEY_FILE:
        threading.Thread(target=worker, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
