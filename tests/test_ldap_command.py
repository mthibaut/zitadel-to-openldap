"""The LDAP command line: the password is passed with -w, stripped of its newline."""

import os
import subprocess
import sys
import tempfile

import pytest

from conftest import ROOT

for _k, _v in {
    "SYNC_LDAP_URL": "ldap://127.0.0.1", "SYNC_BIND_DN": "cn=admin,dc=example,dc=com",
    "SYNC_BIND_PASSWORD_FILE": "/nonexistent", "SYNC_BASE": "ou=people,dc=example,dc=com",
    "SYNC_SIGNING_KEY_FILE": "/nonexistent",
}.items():
    os.environ.setdefault(_k, _v)
sys.path.insert(0, str(ROOT))
import ldap_sync as ls  # noqa: E402


def test_bind_password_is_read_stripped_and_passed_with_w(monkeypatch):
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        f.write("s3cret\n")
        path = f.name
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(ls, "BIND_PASSWORD_FILE", path)
    monkeypatch.setattr(subprocess, "run", fake_run)
    try:
        ls.ldap("ldapsearch", "-LLL", "-b", "dc=example,dc=org")
    finally:
        os.unlink(path)
    argv = seen["argv"]
    assert "-y" not in argv
    assert argv[argv.index("-w") + 1] == "s3cret"
