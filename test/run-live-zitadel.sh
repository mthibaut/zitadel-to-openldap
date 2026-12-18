#!/usr/bin/env bash
# Live test with real Zitadel: starts Zitadel, Postgres, OpenLDAP in Docker, configures
# Zitadel, starts ldap-sync, and runs live_zitadel_test.py. Needs Docker with Compose,
# openssl, python3 and ldapsearch on the host. Uses host ports 1389 and 18090 (and
# 18080 for ldap-sync, published by the sync profile).
set -euo pipefail
cd "$(dirname "$0")"
COMPOSE=(docker compose -f zitadel-compose.yml)

# Zitadel's data is new on every run, so its token and the sync keys must be too.
rm -rf secrets/bootstrap secrets/ldap-sync-key
mkdir -p secrets/bootstrap secrets/ldap-sync-key
new() { [ -f "secrets/$1" ] || (umask 077 && printf '%s' "$2" > "secrets/$1"); }
new ldap_password "$(openssl rand -hex 16)"
new postgres_password "$(openssl rand -hex 16)"
new masterkey "$(openssl rand -hex 16)"          # Zitadel: exactly 32 characters
new admin_password "Tst-$(openssl rand -hex 12)"  # Zitadel's default password rules
if [ ! -f secrets/zitadel.env ]; then
  (umask 077 && cat > secrets/zitadel.env <<ENV
ZITADEL_DATABASE_POSTGRES_DSN=postgresql://zitadel:$(cat secrets/postgres_password)@db:5432/zitadel?sslmode=disable
ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORD=$(cat secrets/admin_password)
ENV
  )
fi

cleanup() { "${COMPOSE[@]}" --profile sync down -v >/dev/null 2>&1 || true; }
trap cleanup EXIT

"${COMPOSE[@]}" up -d --build db zitadel openldap

# Zitadel writes its admin token on first start; wait for it.
# First start runs database migrations, so allow several minutes. Ready means the
# management API answers, not only /debug/ready: its gateway comes up a little later.
ready=""
for _ in $(seq 1 150); do
  if [ -s secrets/bootstrap/admin.pat ] && [ "$(curl -s -o /dev/null -w '%{http_code}' -X POST \
      -H 'Host: localhost' -H "Authorization: Bearer $(cat secrets/bootstrap/admin.pat)" \
      -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:18090/management/v1/projects/_search)" = 200 ]; then
    ready=1; break
  fi
  sleep 2
done
[ -n "$ready" ] || { echo "Zitadel API was not ready after 5 minutes"; exit 1; }

for _ in $(seq 1 30); do
  "${COMPOSE[@]}" exec -T openldap ldapsearch -x -H ldap://localhost -b "" -s base dn >/dev/null 2>&1 && break
  sleep 2
done
"${COMPOSE[@]}" exec -T openldap sh -c \
  'ldapadd -x -H ldap://localhost -D cn=admin,dc=example,dc=org -w "$(cat /run/secrets/ldap_password)"' < base.ldif

python3 live_zitadel_test.py
