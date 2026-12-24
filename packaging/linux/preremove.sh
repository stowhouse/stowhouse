#!/bin/sh
# deb prerm ("remove", or "upgrade" and others) and rpm %preun (0 when the
# last version is erased). Stops the service on removal only.
set -e

case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac

if command -v systemctl >/dev/null; then
	if [ -d /run/systemd/system ]; then
		systemctl stop stowhouse.service || true
	fi
	systemctl disable stowhouse.service >/dev/null 2>&1 || true
fi
