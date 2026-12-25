#!/bin/sh
# Run as root before the service starts. On the first start of a new
# installation, generates the key pair the web console signs with and has the
# server trust it. Without one the server trusts the superuser's keys for that,
# and a server that has been used without one is left that way: its console may
# be signing with the superuser's key.
set -eu

dir=/etc/cinc-server-ng/webui
first=$dir/.first-install # left by the package's first installation

[ -e "$first" ] || exit 0
if [ -e "${CINC_SERVER_NG_DB:-/var/lib/cinc-server-ng/cinc.db}" ] || [ -e /etc/cinc-server-ng/keys/pivotal.pem ]; then
  rm -f "$first"
  exit 0
fi
# The administrator has chosen a key already.
case "${CINC_SERVER_NG_OPTS:-}" in *-webui-key*) exit 0 ;; esac

umask 077
tmp=$(mktemp -d "$dir/.new.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
# In the traditional format, which "openssl genrsa" writes only before 3.0.
{
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/key" &&
    openssl pkey -in "$tmp/key" -traditional -out "$tmp/webui_priv.pem" &&
    openssl pkey -in "$tmp/key" -pubout -out "$tmp/webui_pub.pem"
} 2>"$tmp/log" || { cat "$tmp/log" >&2; exit 1; }
echo "CINC_SERVER_NG_WEBUI_OPTS=\"--webui-key $dir/webui_pub.pem\"" >"$tmp/webui.env"
chmod 0644 "$tmp/webui_pub.pem" "$tmp/webui.env"
mv "$tmp/webui_priv.pem" "$tmp/webui_pub.pem" "$dir/"
mv "$tmp/webui.env" "$dir/"
rm -f "$first"
echo "generated a key pair for the web console: $dir"
