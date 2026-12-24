#!/bin/sh
# deb postrm and rpm %postun. The blobs in /var/lib/stowhouse, the database
# and the stowhouse user (which owns the blobs) are kept, on a purge too.
set -e

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi
case "$1" in
remove | 0)
	if [ -d /var/lib/stowhouse ]; then
		echo "stowhouse: data in /var/lib/stowhouse was kept. Delete it yourself if you no longer need it."
	fi
	;;
esac
