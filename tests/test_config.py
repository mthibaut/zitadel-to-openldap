"""Settings read from the environment: defaults and overrides."""

import os
import subprocess
import sys

from conftest import ROOT

BASE_ENV = {
    "SYNC_LDAP_URL": "ldap://localhost", "SYNC_BIND_DN": "cn=admin", "SYNC_BIND_PASSWORD_FILE": "/dev/null",
    "SYNC_BASE": "ou=people,dc=example,dc=org", "SYNC_SIGNING_KEY_FILE": "/dev/null",
}


def _settings(extra):
    env = {**os.environ, **BASE_ENV, **extra}
    code = "import ldap_sync as s; print(s.ZID_ATTR, s.PORT, s.OP_URL == '' )"
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env,
                         capture_output=True, text=True, check=True)
    return out.stdout.split()


def test_defaults_are_employee_number_port_8080_and_no_openproject():
    assert _settings({}) == ["employeeNumber", "8080", "True"]


def test_zitadel_id_attribute_and_port_can_be_set():
    assert _settings({"SYNC_ZITADEL_ID_ATTRIBUTE": "uniqueIdentifier", "SYNC_PORT": "9000"}) == [
        "uniqueIdentifier", "9000", "True"]
