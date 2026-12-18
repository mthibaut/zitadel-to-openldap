"""openproject_group_sync.py: the background hook, the HTTP endpoint and the CLI.
OpenProject is a FakeOP; the HTTP server and the CLI run for real."""

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from conftest import ROOT
from fakes import FakeOP

sys.path.insert(0, str(ROOT))
import openproject_group_sync as ogs  # noqa: E402


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(ogs.time, "sleep", lambda s: None)


# --- Hook: the background sync after a login ------------------------------

def hook_with(op, retries=(0, 1)):
    return ogs.Hook(op, ogs.Mapper({"staff": "IT"}, managed=["IT"]), retries=retries)


def test_hook_logs_changes_when_the_sync_happens(monkeypatch, capsys):
    monkeypatch.setattr(ogs, "sync_user", lambda *a: ["joined IT"])
    hook_with(None).run("jane@x", ["IT"])
    assert "jane@x: joined IT" in capsys.readouterr().err


def test_hook_retries_until_the_account_exists(monkeypatch, capsys):
    answers = iter([None, None, ["joined IT"]])
    calls = []

    def sync(*a):
        calls.append(1)
        return next(answers)

    monkeypatch.setattr(ogs, "sync_user", sync)
    hook_with(None, retries=(0, 1, 2)).run("jane@x", ["IT"])
    assert len(calls) == 3
    assert "joined IT" in capsys.readouterr().err


def test_hook_gives_up_after_its_retries(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(ogs, "sync_user", lambda *a: calls.append(1) or None)
    hook_with(None, retries=(0, 1)).run("ghost@x", ["IT"])
    assert len(calls) == 3  # first try plus two retries
    assert "no OpenProject account, groups not set" in capsys.readouterr().err


def test_hook_stops_at_the_first_error_and_logs_it(monkeypatch, capsys):
    calls = []

    def sync(*a):
        calls.append(1)
        raise ogs.OpenProjectError("POST /api/v3/groups: 500")

    monkeypatch.setattr(ogs, "sync_user", sync)
    hook_with(None).run("jane@x", ["IT"])
    assert len(calls) == 1
    assert "500" in capsys.readouterr().err


def test_hook_submit_maps_groups_and_runs_in_a_thread(monkeypatch):
    done = threading.Event()
    seen = {}

    def sync(op, login, groups, managed):
        seen.update(login=login, groups=groups, managed=managed)
        done.set()
        return []

    monkeypatch.setattr(ogs, "sync_user", sync)
    hook_with(FakeOP()).submit("jane@x", ["staff", "other"])
    assert done.wait(5)
    assert seen == {"login": "jane@x", "groups": ["IT", "other"], "managed": {"IT"}}


# --- serve: the HTTP endpoint -------------------------------------------

class RecordingHook:
    def __init__(self):
        self.submitted = []
        self.mapper = ogs.Mapper({}, managed=["IT"])  # serve() logs it

    def submit(self, login, groups):
        self.submitted.append((login, groups))


@pytest.fixture
def endpoint(monkeypatch):
    """Run serve() without blocking, then serve its handler on a free port."""
    captured = {}

    class Capture:
        def __init__(self, addr, handler):
            captured["handler"] = handler

        def serve_forever(self):
            pass

    monkeypatch.setattr(ogs, "ThreadingHTTPServer", Capture)
    hook = RecordingHook()
    ogs.serve(hook, "127.0.0.1:0", "topsecret")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), captured["handler"])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, hook
    srv.shutdown()
    srv.server_close()


def call(srv, body=None, auth="Bearer topsecret", raw=None):
    data = raw if raw is not None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if auth is not None:
        headers["Authorization"] = auth
    req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/", data=data,
                                 headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_endpoint_refuses_a_wrong_or_missing_secret(endpoint):
    srv, hook = endpoint
    assert call(srv, {"login": "a", "groups": []}, auth="Bearer nope") == 401
    assert call(srv, {"login": "a", "groups": []}, auth=None) == 401
    assert hook.submitted == []


def test_endpoint_accepts_a_valid_sync_request(endpoint):
    srv, hook = endpoint
    assert call(srv, {"login": "jane@x", "groups": ["IT"]}) == 202
    assert hook.submitted == [("jane@x", ["IT"])]


@pytest.mark.parametrize("body", [
    {"groups": ["IT"]},                 # no login
    {"login": 5, "groups": []},         # login not a string
    {"login": "a", "groups": "IT"},     # groups not a list
    {"login": "a", "groups": [1]},      # group not a string
])
def test_endpoint_rejects_malformed_requests(endpoint, body):
    srv, hook = endpoint
    assert call(srv, body) == 400
    assert hook.submitted == []


def test_endpoint_rejects_non_json(endpoint):
    srv, _ = endpoint
    assert call(srv, raw=b"{not json") == 400


# --- CLI ------------------------------------------------------------------

@pytest.fixture
def cli(monkeypatch, tmp_path):
    """main() against a FakeOP, with no environment and a token file."""
    for var in ("OPENPROJECT_URL", "OPENPROJECT_TOKEN", "OPENPROJECT_TOKEN_FILE",
                "GROUP_SYNC_MANAGED", "GROUP_SYNC_MAP", "GROUP_SYNC_SECRET_FILE"):
        monkeypatch.delenv(var, raising=False)
    token = tmp_path / "token"
    token.write_text("abc\n")
    op = FakeOP(users=["jane@x"], groups={"IT": (1, [])})
    monkeypatch.setattr(ogs, "OpenProject", lambda url, tok, host=None: op)
    return op, str(token)


def run(argv):
    return ogs.main(argv)


def test_cli_user_prints_the_changes(cli, capsys):
    op, token = cli
    code = run(["--url", "http://op", "--token-file", token, "--managed", "IT",
                "user", "jane@x", "IT"])
    assert code == 0
    assert "joined IT" in capsys.readouterr().out


def test_cli_user_without_an_account_exits_3(cli, capsys):
    op, token = cli
    code = run(["--url", "http://op", "--token-file", token, "--managed", "IT",
                "user", "ghost@x", "IT"])
    assert code == 3
    assert "no OpenProject account" in capsys.readouterr().err


def test_cli_bulk_dry_run_lists_logins_without_accounts(cli, capsys, tmp_path):
    op, token = cli
    members = tmp_path / "m.json"
    members.write_text(json.dumps({"jane@x": ["IT"], "ghost@x": ["IT"]}))
    code = run(["--url", "http://op", "--token-file", token, "--managed", "IT",
                "bulk", str(members), "--dry-run"])
    assert code == 0
    assert "no account: ghost@x" in capsys.readouterr().out
    assert op.calls == []  # a dry run changes nothing


def test_cli_bulk_applies_memberships(cli, capsys, tmp_path):
    op, token = cli
    members = tmp_path / "m.json"
    members.write_text(json.dumps({"jane@x": ["IT"]}))
    run(["--url", "http://op", "--token-file", token, "--managed", "IT", "bulk", str(members)])
    assert "IT: +1 -0" in capsys.readouterr().out
    assert op.group_table["IT"][1] == ["/api/v3/users/1"]


def test_cli_map_sets_managed_groups_from_its_targets(cli, capsys):
    op, token = cli
    code = run(["--url", "http://op", "--token-file", token,
                "--map", '{"staff": "IT"}', "user", "jane@x", "staff"])
    assert code == 0 and "joined IT" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [
    ["--token-file", "{token}", "--managed", "IT", "user", "jane@x", "IT"],   # no --url
    ["--url", "http://op", "--managed", "IT", "user", "jane@x", "IT"],       # no token
    ["--url", "http://op", "--token-file", "{token}", "user", "jane@x"],     # no managed groups
    ["--url", "http://op", "--token-file", "{token}", "--managed", "IT", "serve"],  # no secret
])
def test_cli_refuses_incomplete_settings(cli, argv, capsys):
    _, token = cli
    with pytest.raises(SystemExit) as e:
        run([a.replace("{token}", token) for a in argv])
    assert e.value.code == 2
