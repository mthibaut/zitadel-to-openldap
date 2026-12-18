# Test-only OpenLDAP, built from Debian's slapd (the same approach as the
# Ansible role). Not for production: the admin password comes from a secret
# file and the config is a plain slapd.conf.
FROM debian:trixie-20261020-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils \
 && rm -rf /var/lib/apt/lists/* /etc/ldap/slapd.d /var/lib/ldap/*
COPY slapd.conf.in /etc/ldap/slapd.conf.in
COPY entrypoint.sh /entrypoint.sh
RUN mkdir -p /var/lib/ldap && chmod 755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
