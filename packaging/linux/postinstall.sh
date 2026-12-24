#!/bin/sh
# deb postinst ("configure" and the old version, empty on a first install)
# and rpm %post (the number of installed versions, 1 on a first install).
#
# A first install neither enables nor starts the service: it has no database
# yet. An upgrade restarts it only if it is running and the new binary accepts
# the configuration; otherwise the old process keeps serving.
set -e

config=/etc/stowhouse/stowhouse.yaml

upgrade=
case "$1" in
configure) [ -z "$2" ] || upgrade=1 ;;
1) ;;
[2-9]*) upgrade=1 ;;
*) exit 0 ;;
esac

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi

if [ -z "$upgrade" ]; then
	cat <<'EOF'
stowhouse is installed but not started. Set STOWHOUSE_POSTGRES_DSN in
/etc/stowhouse/stowhouse.env, review /etc/stowhouse/stowhouse.yaml, then run:
  systemctl enable --now stowhouse
EOF
	exit 0
fi

if [ -d /run/systemd/system ] && systemctl is-active --quiet stowhouse.service; then
	if runuser -u stowhouse -- /usr/bin/stowhouse check-config -config "$config" >/dev/null; then
		systemctl restart stowhouse.service ||
			echo "stowhouse: the restart failed; see journalctl -u stowhouse" >&2
	else
		echo "stowhouse: $config is not valid for this version, so the running service was not restarted. Fix it, then run: systemctl restart stowhouse" >&2
	fi
fi
