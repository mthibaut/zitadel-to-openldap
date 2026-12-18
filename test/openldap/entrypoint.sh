#!/bin/sh
# Fill the admin password from the secret file into the config, then run slapd in
# the foreground.
set -e
mkdir -p /run/slapd
sed "s|@ROOTPW@|$(cat /run/secrets/ldap_password)|" /etc/ldap/slapd.conf.in > /etc/ldap/slapd.conf
exec slapd -h "ldap:///" -f /etc/ldap/slapd.conf -d 256
