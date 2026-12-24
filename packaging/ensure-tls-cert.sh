#!/bin/sh
# Run as root before the service starts. Generates a self-signed certificate
# for this host, as Chef Infra Server does, unless one is already there or the
# configuration names another (or none).
set -eu

dir=/etc/cinc-server-ng/tls
crt=$dir/server.crt
key=$dir/server.key

[ "${CINC_SERVER_NG_TLS_CERT:-}" = "$crt" ] || exit 0
[ "${CINC_SERVER_NG_TLS_KEY:-}" = "$key" ] || exit 0
if [ -e "$crt" ] || [ -e "$key" ]; then exit 0; fi

short=$(uname -n)
fqdn=$(hostname -f 2>/dev/null || echo "$short")

umask 077
tmp=$(mktemp -d "$dir/.new.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
# "knife ssl fetch" names the file it saves after the common name, so it must
# differ between servers. It is limited to 64 characters; the alternative names,
# which clients check, are not.
cn=$(printf %.64s "$fqdn")
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
  -subj "/O=cinc-server-ng/CN=$cn" \
  -addext "subjectAltName=DNS:$fqdn,DNS:$short,DNS:localhost,IP:127.0.0.1" \
  -keyout "$tmp/key" -out "$tmp/crt" 2>"$tmp/log" || { cat "$tmp/log" >&2; exit 1; }
chgrp cinc-server-ng "$tmp/key"
chmod 0640 "$tmp/key"
chmod 0644 "$tmp/crt"
mv "$tmp/key" "$key"
mv "$tmp/crt" "$crt"
echo "generated a self-signed certificate for $fqdn: $crt"
