#!/usr/bin/env bash
# Build and run the live test: OpenLDAP and ldap-sync in Docker, then live_test.py.
# Needs Docker with the compose plugin, openssl, python3 and ldapsearch on the host.
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p secrets
gen() { [ -f "secrets/$1" ] || (umask 077 && openssl rand -hex "$2" > "secrets/$1"); }
gen ldap_password 16
gen signing_key 32
gen events_signing_key 32

cleanup() { docker compose down -v >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker compose up -d --build

# Wait for slapd, then create the base entries (as the admin).
for _ in $(seq 1 30); do
  docker compose exec -T openldap ldapsearch -x -H ldap://localhost -b "" -s base dn >/dev/null 2>&1 && break
  sleep 2
done
docker compose exec -T openldap sh -c \
  'ldapadd -x -H ldap://localhost -D cn=admin,dc=example,dc=org -w "$(cat /run/secrets/ldap_password)"' < base.ldif

# Wait for the sync service.
for _ in $(seq 1 30); do
  curl -fs http://127.0.0.1:18080/ >/dev/null 2>&1 && break
  sleep 1
done

python3 live_test.py
