# ldap-sync: Zitadel's action target that writes users into OpenLDAP.
# Standard library Python only; ldap-utils provides ldapsearch, ldapadd and
# ldapmodify, which the program calls.
# The base tag is pinned, as in the Ansible role that deploys this image.
# Bump it deliberately to take security updates.
FROM debian:trixie-20261020-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 ldap-utils \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY ldap_sync.py openproject_group_sync.py ./
CMD ["python3", "-u", "/app/ldap_sync.py"]
