#!/usr/bin/env bash
# Installs a .deb or .rpm in a container running systemd and checks that it
# works as a server from a default start: HTTPS, signed requests, restarts,
# reinstallation, a replaced certificate and removal.
#
#   packaging/test.sh <package> <image>
#   packaging/test.sh dist/cinc-server-ng_v1.2.3_linux_amd64.deb debian:13
#
# The package's architecture must be one Docker can run. Needs a privileged
# container, for systemd.
set -euo pipefail

pkg=${1:?usage: test.sh <package> <image>}
image=${2:?usage: test.sh <package> <image>}
here=$(cd "$(dirname "$0")" && pwd)
file=$(basename "$pkg")

case "$file" in
  *.deb) setup='apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq systemd systemd-sysv curl openssl procps' ;;
  *.rpm) setup='if command -v dnf; then dnf install -yq --allowerasing systemd curl openssl procps-ng; else zypper -nq install systemd curl openssl procps; fi' ;;
  *) echo "not a .deb or .rpm: $pkg" >&2; exit 2 ;;
esac

tag="cinc-server-ng-pkgtest:$(echo "$image" | tr -c 'a-zA-Z0-9\n' '-')"
docker build -q -t "$tag" - <<DOCKERFILE
FROM $image
RUN $setup
CMD ["/sbin/init"]
DOCKERFILE

cid=$(docker run -d --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp "$tag" /sbin/init)
trap 'docker rm -f "$cid" >/dev/null' EXIT

docker cp -q "$pkg" "$cid:/root/$file"
docker cp -q "$here/test-in-container.sh" "$cid:/root/test.sh"
docker exec "$cid" bash /root/test.sh "/root/$file"
echo "PASS: $file on $image"
