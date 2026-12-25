#!/usr/bin/env bash
# The checks packaging/test.sh runs inside its container.
set -euo pipefail

pkg=$1
svc=cinc-server-ng
conf=/etc/cinc-server-ng/cinc-server-ng.env
state=/var/lib/cinc-server-ng
tls=/etc/cinc-server-ng/tls
keys=/etc/cinc-server-ng/keys
webui=/etc/cinc-server-ng/webui
url=https://localhost

step() { echo "--- $*"; }
fail() {
  echo "FAIL: $*" >&2
  systemctl status "$svc" --no-pager >&2 || true
  journalctl -u "$svc" --no-pager -n 50 >&2 || true
  exit 1
}
eq() { [ "$2" = "$3" ] || fail "$1: got '$2', want '$3'"; }

# is-enabled and is-active print the state but exit non-zero for most of them.
enabled() { systemctl is-enabled "$svc" 2>/dev/null || true; }
active() { systemctl is-active "$svc" 2>/dev/null || true; }

install_pkg() {
  case "$pkg" in
    *.deb) DEBIAN_FRONTEND=noninteractive apt-get install -yq --reinstall "$pkg" ;;
    *.rpm) rpm -U --replacepkgs "$pkg" ;;
  esac
}
remove_pkg() {
  case "$pkg" in
    *.deb) apt-get remove -yq "$svc" ;;
    *.rpm) rpm -e "$svc" ;;
  esac
}
wait_up() {
  for _ in $(seq 30); do
    if [ "$(curl -ks -o /dev/null -w '%{http_code}' "$1/_status")" = 200 ]; then return; fi
    sleep 1
  done
  fail "no answer from $1/_status"
}

# request METHOD PATH [BODY]: a request signed as $actor with $actor_key, as a
# client signs it (Mixlib::Authentication 1.3). Prints the body, then the status
# code.
actor=pivotal
actor_key=$keys/pivotal.pem
request() {
  local method=$1 path=$2 body=${3:-} ts hash n=0 line
  local -a headers=(${request_source:+-H "X-Ops-Request-Source: $request_source"})
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  hash=$(printf %s "$body" | openssl dgst -sha256 -binary | base64 -w0)
  while read -r line; do
    n=$((n + 1))
    headers+=(-H "X-Ops-Authorization-$n: $line")
  done < <(printf 'Method:%s\nPath:%s\nX-Ops-Content-Hash:%s\nX-Ops-Sign:version=1.3\nX-Ops-Timestamp:%s\nX-Ops-UserId:%s\nX-Ops-Server-API-Version:1' \
    "$method" "${path%%\?*}" "$hash" "$ts" "$actor" |
    openssl dgst -sha256 -sign "$actor_key" | base64 -w60)
  curl -ks -X "$method" "$url$path" -w '\n%{http_code}\n' \
    -H 'X-Ops-Sign: algorithm=sha256;version=1.3;' -H "X-Ops-Userid: $actor" \
    -H "X-Ops-Timestamp: $ts" -H "X-Ops-Content-Hash: $hash" \
    -H 'X-Ops-Server-API-Version: 1' -H 'Accept: application/json' \
    -H 'Content-Type: application/json' "${headers[@]}" ${body:+--data-binary "$body"}
}
status() { request "$@" | tail -n1; }
# web_status KEY: the answer to a request the web console makes for the user
# webuser, signed with KEY.
web_status() { actor=webuser actor_key=$1 request_source=web status GET /users/webuser; }
no_webui_key() {
  [ -z "$(ls -A $webui 2>/dev/null)" ] || fail "$1: a webui key was generated: $(ls -lA $webui)"
}
node_kept() {
  grep -q '"pkgtest"' <<<"$(request GET /organizations/acme/nodes/web01)" || fail "$1: node web01 is gone"
}

for _ in $(seq 30); do
  case "$(systemctl is-system-running 2>/dev/null || true)" in running | degraded) break ;; esac
  sleep 1
done

step "install"
out=$(install_pkg 2>&1) || fail "install: $out"
grep -q 'docs/INSTALL.md' <<<"$out" || fail "no next steps after install: $out"
grep -q 'cinc-server-ng setup --org' <<<"$out" || fail "the next steps do not name setup: $out"
cinc-server-ng version
eq "enabled after install" "$(enabled)" disabled
eq "active after install" "$(active)" inactive
eq "config mode and owner" "$(stat -c '%a %U' "$conf")" "600 root"

step "start"
systemctl enable --now "$svc"
wait_up "$url"
eq "process user" "$(ps -o user:32= -p "$(systemctl show -p MainPID "$svc" | cut -d= -f2)" | tr -d ' ')" "$svc"
eq "state directory" "$(stat -c '%a %U' "$state")" "700 $svc"
eq "keys directory" "$(stat -c '%a %U' "$keys")" "700 $svc"
eq "admin key" "$(stat -c '%a %U' "$keys/pivotal.pem")" "600 $svc"
eq "TLS directory" "$(stat -c '%a %U %G' $tls)" "750 root $svc"
eq "TLS key" "$(stat -c '%a %U %G' $tls/server.key)" "640 root $svc"
curl -s --cacert $tls/server.crt -o /dev/null "https://$(uname -n)/_status" || fail "the certificate does not verify for this host's name"
text=$(openssl x509 -noout -text -in $tls/server.crt)
grep -q 'CA:FALSE' <<<"$text" || fail "the certificate is not marked CA:FALSE: $text"
if grep -q 'CA:TRUE' <<<"$text"; then fail "the certificate is marked as a CA: $text"; fi
cinc-server-ng healthcheck --addr 127.0.0.1:443 --tls || fail "healthcheck"
eq "database" "$(stat -c '%a %U' "$state/cinc.db")" "600 $svc"
eq "webui private key" "$(stat -c '%a %U' $webui/webui_priv.pem)" "600 root"
grep -q 'BEGIN RSA PRIVATE KEY' $webui/webui_priv.pem || fail "the webui private key is not in the traditional format"

step "signed requests"
eq "unsigned request" "$(curl -ks -o /dev/null -w '%{http_code}' "$url/organizations/acme/nodes")" 401
node='{"name":"web01","chef_environment":"_default","json_class":"Chef::Node","chef_type":"node","automatic":{},"normal":{"from":"pkgtest"},"default":{},"override":{},"run_list":[]}'
eq "organizations at first start" "$(request GET /organizations | head -n1)" "{}"
eq "create organization" "$(status POST /organizations '{"name":"acme","full_name":"Acme"}')" 201
eq "create node" "$(status POST /organizations/acme/nodes "$node")" 201
node_kept "after create"
grep -q '"total":1' <<<"$(request GET '/organizations/acme/search/node?q=name:web01')" || fail "search did not find web01"

step "web console key"
eq "create user" "$(status POST /users '{"name":"webuser","display_name":"w","email":"w@example.com","password":"correct horse","create_key":true}')" 201
eq "console with the generated key" "$(web_status $webui/webui_priv.pem)" 200
eq "console with the superuser's key" "$(web_status "$keys/pivotal.pem")" 401

step "setup"
home=$(mktemp -d /home/setup.XXXX)
setup() { (cd "$home" && SUDO_USER=ops SUDO_UID=1234 SUDO_GID=1234 "$svc" setup --org first --user alice --email alice@example.com "$@"); }
out=$(printf 'correct horse\n' | setup --password-file - 2>&1) || fail "setup: $out"
grep -qF "$(openssl x509 -noout -fingerprint -sha256 -in $tls/server.crt | cut -d= -f2)" <<<"$out" || fail "setup did not print the fingerprint: $out"
grep -qF "scp ops@$(uname -n):$home/alice.pem" <<<"$out" || fail "setup did not print the scp command: $out"
eq "alice's key" "$(stat -c '%a %u %g' "$home/alice.pem")" "600 1234 1234"
eq "validator key" "$(stat -c '%a %u %g' "$home/first-validator.pem")" "600 1234 1234"
sums=$(sha256sum "$home"/*)
out=$(setup </dev/null 2>&1) || fail "second setup: $out"
eq "keys after a second setup" "$(sha256sum "$home"/*)" "$sums"
actor=alice actor_key=$home/alice.pem
eq "alice creates a client" "$(status POST /organizations/first/clients '{"name":"c1","create_key":true}')" 201
eq "alice in an organization that is not hers" "$(status GET /organizations/acme/nodes)" 403
actor=pivotal actor_key=$keys/pivotal.pem

step "restart"
systemctl restart "$svc"
wait_up "$url"
node_kept "after restart"

step "reinstall over a running service and an edited config"
echo "# edited" >>"$conf"
pid=$(systemctl show -p MainPID "$svc")
cert=$(sha256sum $tls/server.crt)
webui_sum=$(sha256sum $webui/*)
out=$(install_pkg 2>&1) || fail "reinstall: $out"
if grep -q 'To get started' <<<"$out"; then fail "first-install message shown again"; fi
wait_up "$url"
eq "certificate after reinstall" "$(sha256sum $tls/server.crt)" "$cert"
eq "webui key after reinstall" "$(sha256sum $webui/*)" "$webui_sum"
eq "console after reinstall" "$(web_status $webui/webui_priv.pem)" 200
eq "active after reinstall" "$(active)" active
eq "enabled after reinstall" "$(enabled)" enabled
[ "$(systemctl show -p MainPID "$svc")" != "$pid" ] || fail "reinstall did not restart the service"
grep -q '^# edited' "$conf" || fail "reinstall replaced the edited config"
node_kept "after reinstall"

step "a webui key of the user's own"
cp "$conf" /root/conf.bak
openssl genrsa -out /root/own.pem 2048 2>/dev/null
openssl rsa -in /root/own.pem -pubout -out /etc/cinc-server-ng/webui_pub.pem 2>/dev/null
chmod 0644 /etc/cinc-server-ng/webui_pub.pem
echo 'CINC_SERVER_NG_OPTS="--webui-key /etc/cinc-server-ng/webui_pub.pem"' >>"$conf"
systemctl restart "$svc"
wait_up "$url"
eq "console with the user's key" "$(web_status /root/own.pem)" 200
eq "console with the generated key, overridden" "$(web_status $webui/webui_priv.pem)" 401

# What a version without webui keys left: a database and nothing in $webui. Its
# console signs with the superuser's key or with one named in the settings.
step "upgrade from a version that generated no webui key"
# systemd refuses a sixth start within ten seconds, which these steps reach on
# a fast machine.
systemctl reset-failed "$svc"
systemctl stop "$svc"
rm -rf $webui
out=$(install_pkg 2>&1) || fail "upgrade: $out"
systemctl start "$svc"
wait_up "$url"
no_webui_key "upgrade with the user's key"
eq "console with the user's key after an upgrade" "$(web_status /root/own.pem)" 200
cp /root/conf.bak "$conf"
systemctl restart "$svc"
wait_up "$url"
no_webui_key "upgrade"
eq "console with the superuser's key after an upgrade" "$(web_status "$keys/pivotal.pem")" 200

step "replace the certificate and reload"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=replaced -keyout $tls/server.key -out $tls/server.crt 2>/dev/null
pid=$(systemctl show -p MainPID "$svc")
systemctl reload "$svc"
sleep 1
grep -q 'CN *= *replaced' <<<"$(openssl s_client -connect localhost:443 </dev/null 2>/dev/null | openssl x509 -noout -subject)" ||
  fail "reload did not serve the new certificate"
eq "process after reload" "$(systemctl show -p MainPID "$svc")" "$pid"

step "plain HTTP on loopback, for a proxy"
cat >>"$conf" <<CONF
CINC_SERVER_NG_OPTS="--addr 127.0.0.1:8889"
CINC_SERVER_NG_TLS_CERT=
CINC_SERVER_NG_TLS_KEY=
CONF
systemctl restart "$svc"
url=http://127.0.0.1:8889
wait_up "$url"
node_kept "behind a proxy"

step "remove"
remove_pkg
eq "active after removal" "$(active)" inactive
[ ! -e /usr/bin/cinc-server-ng ] || fail "binary left behind"
[ -f "$state/cinc.db" ] || fail "removal deleted the database"
[ -f "$keys/pivotal.pem" ] || fail "removal deleted the admin key"

# To rpm this is a first installation. The database is the old one.
step "install again over the data that was left"
out=$(install_pkg 2>&1) || fail "install again: $out"
systemctl start "$svc"
for _ in $(seq 10); do sleep 1; eq "active after installing again" "$(active)" active; done
no_webui_key "installing again"
