#!/bin/sh
# Runs before the files are unpacked (deb preinst, rpm %pre), so that the
# configuration files can belong to the group.
set -e

if ! getent group stowhouse >/dev/null; then
	groupadd --system stowhouse
fi
if ! getent passwd stowhouse >/dev/null; then
	useradd --system --gid stowhouse --no-create-home --home-dir /var/lib/stowhouse \
		--shell /usr/sbin/nologin --comment "stowhouse server" stowhouse
fi
