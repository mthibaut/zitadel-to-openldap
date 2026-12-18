# zitadel-to-openldap

Writes users from [Zitadel](https://zitadel.com) into an OpenLDAP directory, so that
applications which only speak LDAP (for example OpenProject's header-based SSO) can
find them. It also refuses logins that Zitadel should not allow, and keeps the
directory in step with Zitadel's user events.

It is two small Python programs, standard library only:

- `ldap_sync.py`: the HTTP service Zitadel calls. It answers Zitadel's
  `preuserinfo` action (on each login, to every application) and receives user
  events on `/events`.
- `openproject_group_sync.py`: optional. Sets OpenProject group memberships from
  roles through OpenProject's API v3. `ldap_sync.py` uses it only when
  `OPENPROJECT_URL` and `OPENPROJECT_GROUPS` are set.

> Status: written for one deployment (Zitadel v4, OpenLDAP, OpenProject) and not
> yet run against a live stack. The tests are unit tests with fakes.

## How it works

On each login, Zitadel calls `preuserinfo` with the user's data. `ldap_sync.py`:

- refuses the login if the email is unverified, or if the user has no active role
  (unless the login is listed in `SYNC_ROLE_EXEMPT`, or in `SYNC_EXEMPT` to skip
  all checks);
- creates or updates `uid=<preferred username>,<SYNC_BASE>` with the name and
  email, and an attribute holding Zitadel's user id;
- returns a `groups` claim with the user's active role keys.

Zitadel also sends user events to `/events`, which the program handles in the
background:

- a user created or changed, or whose roles changed: the LDAP entry is written
  (and, if configured, the OpenProject account and groups are set);
- a user deactivated or deleted: the LDAP entry is removed (and, if configured,
  the OpenProject account is locked);
- a user reactivated: unlocked and written again.

On start, it goes through everyone with a role once, because Zitadel does not
resend events that arrived while the program was down.

## Zitadel setup

Create two action targets in Zitadel's API (the Ansible role in the original
deployment does this; the names are only examples):

1. **Login target**: `endpoint: http://<host>:8080/`, `timeout: 10s`,
   `restCall: {interruptOnError: true}`. Attach it to the `preuserinfo` function.
   Zitadel refuses a login when this target errors.
2. **Events target**: `endpoint: http://<host>:8080/events`, `timeout: 10s`,
   `restAsync: {}`. Attach it to these events: `user.human.added`,
   `user.human.profile.changed`, `user.human.email.changed`,
   `user.human.email.verified`, `user.username.changed`, `user.deactivated`,
   `user.reactivated`, `user.removed`, `user.grant.added`, `user.grant.changed`,
   `user.grant.removed`, `user.grant.cascade.removed`, `user.grant.deactivated`,
   `user.grant.reactivated`.

Then save each target's signing key into a file, and point the matching
`*_SIGNING_KEY_FILE` setting at it. Create a read-only API user with a token file
(`ZITADEL_TOKEN_FILE`), and the ID of the project whose roles are used
(`ZITADEL_PROJECT_ID_FILE`).

If Zitadel runs on a host that blocks private addresses (its default denylist
covers Docker networks), allow the subnet that `ldap-sync` runs on, through
`ZITADEL_HTTPCLIENT_DENYLIST`.

## Settings

All settings come from the environment. Files are read on each request, so keys and
tokens can be rotated without a restart.

| Variable | Required | Meaning |
|---|---|---|
| `SYNC_LDAP_URL` | yes | LDAP server, e.g. `ldap://openldap:389` |
| `SYNC_BIND_DN` | yes | DN used to write entries |
| `SYNC_BIND_PASSWORD_FILE` | yes | file holding that DN's password (a trailing newline is ignored) |
| `SYNC_BASE` | yes | DN under which users are written, e.g. `ou=people,dc=example,dc=org` |
| `SYNC_SIGNING_KEY_FILE` | yes | key of the login target |
| `SYNC_EVENTS_SIGNING_KEY_FILE` | for events | key of the events target; without it `/events` is refused |
| `SYNC_EXEMPT` | no | comma-separated login names that skip all checks (e.g. a local admin) |
| `SYNC_ROLE_EXEMPT` | no | login names that may log in without a role (e.g. instance administrators) |
| `SYNC_ZITADEL_ID_ATTRIBUTE` | no | LDAP attribute for Zitadel's user id (default `employeeNumber`; must be allowed on `inetOrgPerson`) |
| `SYNC_PORT` | no | listen port (default `8080`) |
| `ZITADEL_URL` | for events | Zitadel's API, e.g. `http://zitadel:8080` |
| `ZITADEL_HOST` | no | `Host` header to send to Zitadel (selects the instance) |
| `ZITADEL_TOKEN_FILE` | for events | read-only API token file |
| `ZITADEL_PROJECT_ID_FILE` | for events | file holding the project id |
| `OPENPROJECT_URL` | no | enables the OpenProject integration when set with groups |
| `OPENPROJECT_GROUPS` | no | JSON object: role key → OpenProject group name |
| `OPENPROJECT_TOKEN_FILE` | with OpenProject | API token of an OpenProject admin |
| `OPENPROJECT_HOST` | with OpenProject | public host name of OpenProject |
| `OPENPROJECT_ACCESS_ROLES` | no | JSON list of roles that get an OpenProject account before first login |
| `OPENPROJECT_SSO_HEADER` | with access roles | header name that OpenProject's header SSO reads |
| `OPENPROJECT_SSO_SECRET_FILE` | with access roles | secret appended to that header |

## The directory

OpenLDAP must allow `inetOrgPerson` entries with `uid`, `cn`, `sn`, `givenName`,
`mail` and the attribute chosen by `SYNC_ZITADEL_ID_ATTRIBUTE`. The bind DN needs
permission to add, modify and delete entries under `SYNC_BASE`.

## Running it

```bash
docker build -t zitadel-to-openldap .
docker run -d --name ldap-sync -p 8080:8080 \
  -e SYNC_LDAP_URL=ldap://openldap:389 -e SYNC_BIND_DN=cn=sync,dc=example,dc=org \
  -e SYNC_BIND_PASSWORD_FILE=/run/secrets/ldap_password \
  -e SYNC_BASE=ou=people,dc=example,dc=org \
  -e SYNC_SIGNING_KEY_FILE=/run/secrets/signing_key \
  -e SYNC_EVENTS_SIGNING_KEY_FILE=/run/secrets/events_signing_key \
  -e ZITADEL_URL=http://zitadel:8080 -e ZITADEL_TOKEN_FILE=/run/secrets/zitadel_token \
  -e ZITADEL_PROJECT_ID_FILE=/run/secrets/project_id \
  -v ./secrets:/run/secrets:ro zitadel-to-openldap
```

Mount the secrets read-only, and keep them out of the image. The image needs
`ldap-utils`, which the Dockerfile installs.

## Live test

`test/run-live.sh` starts a test OpenLDAP and this service in Docker, sends them
signed login and event requests the way Zitadel does, checks the directory, and
tears everything down. It needs Docker with Compose, `openssl`, `python3` and
`ldapsearch` on the host. It uses host ports 1389 and 18080.

### Live test against Zitadel

`test/run-live-zitadel.sh` runs real Zitadel v4.20.0 (the version the Ansible role
pins), Postgres and OpenLDAP in Docker, starts this service, configures Zitadel
through its API the way the role does, and then drives users through the
lifecycle (`test/live_zitadel_test.py`): a role grant, a name change, deactivation
and reactivation. Zitadel sends its own signed events, and each step is checked
in OpenLDAP. It needs Docker with Compose, `openssl`, `python3` and `ldapsearch`.
It uses host ports 1389, 18080 and 18090.

Not covered: an interactive login, which would drive the `preuserinfo` hook.

Compatibility: this code calls Zitadel's v2 Actions API and its event payloads.
Those can change between minor releases, so the tested version is major.minor
(4.20 today). Run the live test before moving the pinned version.

## Tests

```bash
python -m pytest tests
```

The tests cover the signature check, LDAP encoding and login decisions, the event
handling, the HTTP endpoint, the OpenProject sync and its CLI. They use fakes for
LDAP, Zitadel and OpenProject, so they do not check a real directory.

## Limits

- Zitadel's `preuserinfo` must succeed for a login to work, so if this service is
  down, logins fail. That is deliberate: a login without a check is not allowed.
- Only the users in the project whose roles are used are provisioned.
- Locks and accounts created by hand in OpenProject are left alone.

## Licence

Not yet chosen. Do not publish or reuse until a licence file is added.
