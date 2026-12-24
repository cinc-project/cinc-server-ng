#!/usr/bin/env bash
# The checks packaging/test.sh runs inside its container.
set -euo pipefail

pkg=$1
svc=cinc-server-ng
conf=/etc/cinc-server-ng/cinc-server-ng.env
state=/var/lib/cinc-server-ng
tls=/etc/cinc-server-ng/tls
keys=/etc/cinc-server-ng/keys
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

# request METHOD PATH [BODY]: a request signed as pivotal, as a client signs
# it (Mixlib::Authentication 1.3). Prints the body, then the status code.
request() {
  local method=$1 path=$2 body=${3:-} ts hash n=0 line
  local -a headers=()
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  hash=$(printf %s "$body" | openssl dgst -sha256 -binary | base64 -w0)
  while read -r line; do
    n=$((n + 1))
    headers+=(-H "X-Ops-Authorization-$n: $line")
  done < <(printf 'Method:%s\nPath:%s\nX-Ops-Content-Hash:%s\nX-Ops-Sign:version=1.3\nX-Ops-Timestamp:%s\nX-Ops-UserId:pivotal\nX-Ops-Server-API-Version:1' \
    "$method" "${path%%\?*}" "$hash" "$ts" |
    openssl dgst -sha256 -sign "$keys/pivotal.pem" | base64 -w60)
  curl -ks -X "$method" "$url$path" -w '\n%{http_code}\n' \
    -H 'X-Ops-Sign: algorithm=sha256;version=1.3;' -H 'X-Ops-Userid: pivotal' \
    -H "X-Ops-Timestamp: $ts" -H "X-Ops-Content-Hash: $hash" \
    -H 'X-Ops-Server-API-Version: 1' -H 'Accept: application/json' \
    -H 'Content-Type: application/json' "${headers[@]}" ${body:+--data-binary "$body"}
}
status() { request "$@" | tail -n1; }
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

step "signed requests"
eq "unsigned request" "$(curl -ks -o /dev/null -w '%{http_code}' "$url/organizations/acme/nodes")" 401
node='{"name":"web01","chef_environment":"_default","json_class":"Chef::Node","chef_type":"node","automatic":{},"normal":{"from":"pkgtest"},"default":{},"override":{},"run_list":[]}'
eq "organizations at first start" "$(request GET /organizations | head -n1)" "{}"
eq "create organization" "$(status POST /organizations '{"name":"acme","full_name":"Acme"}')" 201
eq "create node" "$(status POST /organizations/acme/nodes "$node")" 201
node_kept "after create"
grep -q '"total":1' <<<"$(request GET '/organizations/acme/search/node?q=name:web01')" || fail "search did not find web01"

step "restart"
systemctl restart "$svc"
wait_up "$url"
node_kept "after restart"

step "reinstall over a running service and an edited config"
echo "# edited" >>"$conf"
pid=$(systemctl show -p MainPID "$svc")
cert=$(sha256sum $tls/server.crt)
out=$(install_pkg 2>&1) || fail "reinstall: $out"
if grep -q 'To get started' <<<"$out"; then fail "first-install message shown again"; fi
wait_up "$url"
eq "certificate after reinstall" "$(sha256sum $tls/server.crt)" "$cert"
eq "active after reinstall" "$(active)" active
eq "enabled after reinstall" "$(enabled)" enabled
[ "$(systemctl show -p MainPID "$svc")" != "$pid" ] || fail "reinstall did not restart the service"
grep -q '^# edited' "$conf" || fail "reinstall replaced the edited config"
node_kept "after reinstall"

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
