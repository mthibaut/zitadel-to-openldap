#!/usr/bin/env python3
"""Keep OpenProject group memberships in step with your identity provider.

OpenProject's own group synchronisation (LDAP) is an Enterprise add-on.
This does the same through OpenProject's public API v3, from whatever
source knows users' groups: an OIDC "groups" claim in a login hook, a
periodic export, a script.

Only the groups you name as managed are touched; every other group, and
every membership in it, is left alone. Users are matched on their
OpenProject login. Standard library only.

    openproject-group-sync user alice@example.com IT --managed IT,Management
    openproject-group-sync bulk members.json --managed IT,Management
    openproject-group-sync serve --secret-file /run/secrets/hook

See README.md for the configuration.
"""

import argparse
import base64
import hmac
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

__version__ = "0.1.0"

# OpenProject creates an account on the user's first request, which can come
# after the login that triggered a sync; serve mode retries after these
# delays (seconds).
RETRIES = (15, 60, 300)


def log(msg):
    print(msg, file=sys.stderr, flush=True)


class OpenProjectError(RuntimeError):
    pass


class OpenProject:
    """Minimal API v3 client, authenticated with an admin's API token."""

    def __init__(self, url, token, host=None, timeout=20):
        self.url = url.rstrip("/")
        self.token = token
        # Public host name, when calling OpenProject on an internal address
        # (it refuses host names other than its own). Such calls are plain
        # HTTP, so also claim HTTPS, or OpenProject redirects to it.
        self.host = host
        self.timeout = timeout

    def request(self, method, path, body=None):
        auth = base64.b64encode(f"apikey:{self.token}".encode()).decode()
        headers = {"Authorization": f"Basic {auth}", "Content-Type": "application/json"}
        if self.host:
            headers["Host"] = self.host
            headers["X-Forwarded-Proto"] = "https"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise OpenProjectError(f"{method} {path}: {e.code} {e.read()[:300]!r}") from None

    def user_href(self, login):
        """The user's API link, or None when there is no such account."""
        filters = json.dumps([{"login": {"operator": "=", "values": [login]}}])
        found = self.request("GET", "/api/v3/users?" + urllib.parse.urlencode({"filters": filters}))
        elements = found["_embedded"]["elements"]
        return elements[0]["_links"]["self"]["href"] if elements else None

    def groups(self):
        """Groups by name: {name: (id, [member hrefs])}."""
        found = self.request("GET", "/api/v3/groups?pageSize=1000")["_embedded"]["elements"]
        return {
            g["name"]: (g["id"], [m["href"] for m in g["_links"].get("members", [])])
            for g in found
        }

    def create_group(self, name, members):
        self.request("POST", "/api/v3/groups", {"name": name, "_links": {"members": _links(members)}})

    def set_members(self, group_id, members):
        self.request("PATCH", f"/api/v3/groups/{group_id}", {"_links": {"members": _links(members)}})


def _links(hrefs):
    return [{"href": h} for h in hrefs]


def sync_user(op, login, groups, managed):
    """Make `login` a member of exactly those `managed` groups in `groups`.

    Missing managed groups are created when the user belongs in them.
    Returns the changes made, as strings, or None when OpenProject has no
    account with that login.
    """
    href = op.user_href(login)
    if href is None:
        return None
    wanted = set(groups) & set(managed)
    existing = op.groups()
    changes = []
    for name in sorted(set(managed)):
        if name not in existing:
            if name in wanted:
                op.create_group(name, [href])
                changes.append(f"created {name} and joined")
            continue
        group_id, members = existing[name]
        if (href in members) == (name in wanted):
            continue
        if name in wanted:
            op.set_members(group_id, members + [href])
            changes.append(f"joined {name}")
        else:
            op.set_members(group_id, [m for m in members if m != href])
            changes.append(f"left {name}")
    return changes


def sync_all(op, memberships, managed):
    """Set the members of every `managed` group from `memberships`
    ({login: [group, ...]}): users not listed there are removed.

    Returns (changes, logins without an OpenProject account).
    """
    hrefs, unknown = {}, []
    for login in sorted(memberships):
        href = op.user_href(login)
        if href is None:
            unknown.append(login)
        else:
            hrefs[login] = href
    existing = op.groups()
    changes = []
    for name in sorted(set(managed)):
        wanted = [hrefs[u] for u in sorted(hrefs) if name in memberships[u]]
        if name not in existing:
            if wanted:
                op.create_group(name, wanted)
                changes.append(f"created {name} with {len(wanted)} members")
            continue
        group_id, members = existing[name]
        if set(members) != set(wanted):
            op.set_members(group_id, wanted)
            changes.append(f"{name}: +{len(set(wanted) - set(members))} -{len(set(members) - set(wanted))}")
    return changes, unknown


class Mapper:
    """Translate incoming group names (e.g. role keys) to OpenProject group
    names, and decide which groups are managed."""

    def __init__(self, mapping=None, managed=None):
        self.mapping = mapping or {}
        # Without an explicit list, the mapping's targets are the managed groups.
        self.managed = set(managed) if managed else set(self.mapping.values())
        if not self.managed:
            raise ValueError("no managed groups: give a mapping or a list of groups")

    def __call__(self, groups):
        return [self.mapping.get(g, g) for g in groups]


class Hook:
    """Applies login-time syncs in the background, one at a time, retrying
    while OpenProject has not created the account yet."""

    def __init__(self, op, mapper, retries=RETRIES):
        self.op = op
        self.mapper = mapper
        self.retries = retries
        self.lock = threading.Lock()  # group updates replace whole member lists

    def submit(self, login, groups):
        threading.Thread(target=self.run, args=(login, self.mapper(groups)), daemon=True).start()

    def run(self, login, groups):
        for delay in (0, *self.retries):
            time.sleep(delay)
            try:
                with self.lock:
                    changes = sync_user(self.op, login, groups, self.mapper.managed)
            except Exception as e:  # OpenProject down or refusing; the next login retries
                log(f"{login}: {e}")
                return
            if changes is not None:
                if changes:
                    log(f"{login}: {', '.join(changes)}")
                return
        log(f"{login}: no OpenProject account, groups not set")


def serve(hook, listen, secret):
    """POST {"login": ..., "groups": [...]} with "Authorization: Bearer <secret>"."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            given = self.headers.get("Authorization", "")
            if not hmac.compare_digest(given.encode(), f"Bearer {secret}".encode()):
                return self.reply(401, {"error": "unauthorized"})
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                login, groups = body["login"], body.get("groups") or []
                if not isinstance(login, str) or not isinstance(groups, list) \
                        or not all(isinstance(g, str) for g in groups):
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                return self.reply(400, {"error": 'expected {"login": "...", "groups": ["..."]}'})
            hook.submit(login, groups)
            self.reply(202, {})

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

    host, _, port = listen.rpartition(":")
    server = ThreadingHTTPServer((host or "0.0.0.0", int(port)), Handler)
    log(f"listening on {listen}, managing {sorted(hook.mapper.managed)}")
    server.serve_forever()


def _read(path):
    with open(path) as f:
        return f.read().strip()


def main(argv=None):
    env = os.environ.get
    p = argparse.ArgumentParser(prog="openproject-group-sync", description=__doc__.split("\n\n")[0])
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--url", default=env("OPENPROJECT_URL"), help="OpenProject's base URL [OPENPROJECT_URL]")
    p.add_argument("--host", default=env("OPENPROJECT_HOST"),
                   help="its public host name, when --url is an internal address [OPENPROJECT_HOST]")
    p.add_argument("--token-file", default=env("OPENPROJECT_TOKEN_FILE"),
                   help="file holding an admin's API token [OPENPROJECT_TOKEN_FILE; or OPENPROJECT_TOKEN]")
    p.add_argument("--managed", default=env("GROUP_SYNC_MANAGED"),
                   help="comma-separated OpenProject groups to manage [GROUP_SYNC_MANAGED]")
    p.add_argument("--map", default=env("GROUP_SYNC_MAP"),
                   help='JSON {"incoming name": "OpenProject group"}; its targets are managed '
                        "unless --managed is given [GROUP_SYNC_MAP]")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("user", help="sync one user")
    s.add_argument("login")
    s.add_argument("groups", nargs="*", help="the user's groups (names before --map)")
    s = sub.add_parser("bulk", help="set the managed groups' members from a JSON file")
    s.add_argument("file", help='{"login": ["group", ...], ...}; "-" reads stdin')
    s.add_argument("--dry-run", action="store_true", help="only list the logins without an account")
    s = sub.add_parser("serve", help="accept syncs over HTTP, e.g. from a login hook")
    s.add_argument("--listen", default=env("GROUP_SYNC_LISTEN", "0.0.0.0:8080"),
                   help="host:port [GROUP_SYNC_LISTEN]")
    s.add_argument("--secret-file", default=env("GROUP_SYNC_SECRET_FILE"),
                   help="file holding the bearer token callers send [GROUP_SYNC_SECRET_FILE]")
    a = p.parse_args(argv)

    if not a.url:
        p.error("--url or OPENPROJECT_URL is required")
    token = _read(a.token_file) if a.token_file else env("OPENPROJECT_TOKEN")
    if not token:
        p.error("--token-file, OPENPROJECT_TOKEN_FILE or OPENPROJECT_TOKEN is required")
    try:
        mapper = Mapper(json.loads(a.map) if a.map else {},
                        [g.strip() for g in (a.managed or "").split(",") if g.strip()])
    except ValueError as e:
        p.error(str(e))
    op = OpenProject(a.url, token, a.host)

    if a.command == "user":
        changes = sync_user(op, a.login, mapper(a.groups), mapper.managed)
        if changes is None:
            log(f"{a.login}: no OpenProject account")
            return 3
        print("\n".join(changes) or "no changes")
    elif a.command == "bulk":
        with (sys.stdin if a.file == "-" else open(a.file)) as f:
            memberships = {login: mapper(groups) for login, groups in json.load(f).items()}
        if a.dry_run:
            unknown = [u for u in sorted(memberships) if op.user_href(u) is None]
            print("\n".join(f"no account: {u}" for u in unknown) or "all logins have an account")
            return 0
        changes, unknown = sync_all(op, memberships, mapper.managed)
        for u in unknown:
            log(f"no account: {u}")
        print("\n".join(changes) or "no changes")
    else:
        if not a.secret_file:
            p.error("serve needs --secret-file or GROUP_SYNC_SECRET_FILE")
        serve(Hook(op, mapper), a.listen, _read(a.secret_file))
    return 0


if __name__ == "__main__":
    sys.exit(main())
