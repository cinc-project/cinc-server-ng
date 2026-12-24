#!/bin/sh
set -e

# Stop the service on removal but not on an upgrade. dpkg passes "remove" or
# "upgrade"; rpm passes how many versions will remain, so 0 is a removal.
case "$1" in
  remove | 0)
    if [ -d /run/systemd/system ]; then
      systemctl disable --now cinc-server-ng.service || true
    fi
    ;;
esac
