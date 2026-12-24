#!/usr/bin/env bash
# verify.sh: launch, check and tear down a disposable stowhouse for verification.
#
#   verify.sh up            build stowhouse from this checkout, start
#                           `stowhouse serve` on a Postgres, wait until ready,
#                           print the run's env file
#   verify.sh doctor [ID]   read-only: is this run's instance worth driving?
#   verify.sh env [ID]      print the run's env file (source it: eval "$(verify.sh env)")
#   verify.sh down [ID]     stop the run's processes and delete its state;
#                           evidence under dist/verify/<ID>/ is kept
#
# Postgres: with STOWHOUSE_VERIFY_DSN set (a database the caller started, such
# as a postgres:18 container), each run uses its own schema verify_<ID> there.
# Without it, the run downloads a pinned Postgres 18 and runs it privately;
# that needs SysV shared memory, which the Claude Code sandbox refuses.
#
# ID defaults to the newest run. Every run has its own schema or Postgres, data
# dir and ports, so several runs can live side by side. Processes are owned by a
# detached supervisor that stops them when `down` writes its stop file, when a
# child dies, or after STOWHOUSE_VERIFY_TTL seconds (default 7200), so a run
# the agent forgets still ends.
set -euo pipefail

PG_PKG_VERSION=18.6.0-beta.19
REPO=$(cd "$(dirname "$0")/../../../.." && pwd)
ROOT=${STOWHOUSE_VERIFY_ROOT:-${TMPDIR:-/tmp}/stowhouse-verify}
ROOT=${ROOT%/}
TTL=${STOWHOUSE_VERIFY_TTL:-7200}

die() { echo "verify: $*" >&2; exit 1; }

pg_pkg() {
	case "$(uname -s)-$(uname -m)" in
	Darwin-arm64) echo "darwin-arm64 sha512-FHuiAR1sQUw8J6M+UVFlzd1D8oP4rlL+16Zgd1STqCCzWmO6dFjXBCEQ2I1JaGVQKOE85NlCjNNKuy8RiIrsqw==" ;;
	Linux-x86_64) echo "linux-x64 sha512-U7sqNsI2M5OPAClnptT05bGSnos4IESgUesNytwvgXQ9L4GKY1mnJciXab6CE1pWm3Kes4/UrsZVJJZKBMFZbw==" ;;
	*) die "no pinned Postgres package for $(uname -s)-$(uname -m)" ;;
	esac
}

# ensure_pg prints the bin directory of the pinned Postgres, downloading it
# once into $ROOT/pg/<version> and checking it against the pinned integrity.
ensure_pg() {
	local plat integrity dir tgz got
	set -- $(pg_pkg)
	plat=$1 integrity=$2
	dir=$ROOT/pg/$PG_PKG_VERSION-$plat
	if [ ! -x "$dir/package/native/bin/postgres" ]; then
		mkdir -p "$dir"
		(cd "$dir" && npm pack --silent "@embedded-postgres/$plat@$PG_PKG_VERSION" >/dev/null)
		tgz=$(ls "$dir"/*.tgz)
		got="sha512-$(openssl dgst -sha512 -binary "$tgz" | openssl base64 -A)"
		[ "$got" = "$integrity" ] || die "Postgres package integrity mismatch: got $got"
		tar -xzf "$tgz" -C "$dir"
		chmod +x "$dir"/package/native/bin/*
	fi
	echo "$dir/package/native/bin"
}

free_port() {
	node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})'
}

run_dir() {
	local id=${1:-}
	if [ -z "$id" ]; then
		[ -f "$ROOT/latest" ] || die "no run found under $ROOT (run: verify.sh up)"
		id=$(cat "$ROOT/latest")
	fi
	[ -d "$ROOT/runs/$id" ] || die "no run $id under $ROOT/runs"
	echo "$ROOT/runs/$id"
}

status() { cat "$1/status" 2>/dev/null || echo missing; }

cmd_up() {
	command -v go >/dev/null || die "go not on PATH"
	command -v npm >/dev/null || die "npm not on PATH (needed to fetch Postgres)"
	local id run pgbin pgport port tok out digest schema
	id=$(date +%Y%m%d-%H%M%S)-$$
	run=$ROOT/runs/$id
	mkdir -p "$run"/blobs "$run"/sock "$REPO/dist/verify/$id"
	chmod 700 "$run"
	echo starting >"$run/status"
	echo "$id" >"$ROOT/latest"
	trap 'echo failed >"$run/status"' ERR EXIT
	schema=public
	if [ -n "${STOWHOUSE_VERIFY_DSN:-}" ]; then
		pgbin=external
		schema=verify_${id//-/_}
	else
		pgbin=$(ensure_pg)
	fi

	echo "verify: building stowhouse from $REPO" >&2
	(cd "$REPO" && CGO_ENABLED=0 go build -trimpath \
		-ldflags "-X main.version=verify-$id -X main.commit=$(git rev-parse --short=12 HEAD)" \
		-o "$run/stowhouse" ./cmd/stowhouse)

	if [ "$pgbin" != external ]; then
		"$pgbin/initdb" -D "$run/pgdata" -U stowhouse --auth=trust -E UTF8 --no-instructions >"$run/initdb.log" 2>&1 ||
			{ cat "$run/initdb.log" >&2; die "initdb failed"; }
	fi

	pgport=$(free_port)
	port=$(free_port)
	: >"$run/env"
	chmod 600 "$run/env"
	{
		echo "export STOWHOUSE_VERIFY_ID=$id"
		echo "export STOWHOUSE_VERIFY_RUN=$run"
		echo "export STOWHOUSE_URL=http://127.0.0.1:$port"
		echo "export STOWHOUSE_EVIDENCE=$REPO/dist/verify/$id"
		echo "export STOWHOUSE_AUDIT=$run/audit.log"
		echo "export STOWHOUSE_LOG=$run/stowhouse.log"
		echo "export STOWHOUSE_BIN=$run/stowhouse"
		echo "export STOWHOUSE_PG_PORT=$pgport"
		echo "export STOWHOUSE_PG_SCHEMA=$schema"
	} >>"$run/env"
	# Throwaway tokens for this run only. publisher may read, write and delete
	# everywhere; reader may only read.
	for who in publisher reader; do
		out=$("$run/stowhouse" token new)
		tok=$(sed -n 1p <<<"$out") digest=$(sed -n 2p <<<"$out")
		echo "export STOWHOUSE_TOKEN_$(echo "$who" | tr a-z A-Z)=$tok" >>"$run/env"
		eval "digest_$who=$digest"
	done

	cat >"$run/stowhouse.yaml" <<YAML
version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:$port", shutdown_drain_delay: 0s, access_log: true}
storage:
  blob: {type: fs, fs: {path: "$run/blobs"}}
  metadata:
    type: postgres
    postgres: {dsn_env: STOWHOUSE_POSTGRES_DSN, schema: $schema}
repositories:
  - {name: npm-internal, format: npm, type: hosted}
  - {name: npm-gated, format: npm, type: hosted, policy: [min-age]}
  - {name: pypi-internal, format: pypi, type: hosted}
  - {name: files, format: generic, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: images, format: oci, type: hosted, oci: {immutable_tags: ["v*"]}}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-closed}
osv: {enabled: false}
audit: {output: "$run/audit.log"}
auth:
  tokens:
    - {name: publisher, sha256: "$digest_publisher", repositories: ["*"], scopes: [read, write, delete]}
    - {name: reader, sha256: "$digest_reader", repositories: ["*"], scopes: [read]}
YAML
	"$run/stowhouse" check-config -config "$run/stowhouse.yaml" >"$run/check-config.log" 2>&1 ||
		{ cat "$run/check-config.log" >&2; die "check-config failed"; }

	(trap "" HUP; exec "$0" _supervise "$run" "$pgbin") >"$run/supervisor.log" 2>&1 </dev/null &
	disown || true

	local i
	for i in $(seq 1 120); do
		case $(status "$run") in
		ready) trap - ERR EXIT; cat "$run/env"; echo "verify: run $id ready at http://127.0.0.1:$port" >&2; return 0 ;;
		failed | stopped) trap - ERR EXIT; tail -n 40 "$run/supervisor.log" "$run/postgres.log" "$run/stowhouse.log" >&2 2>/dev/null; die "run $id failed to start" ;;
		esac
		sleep 1
	done
	touch "$run/stop"
	die "run $id not ready after 120s; see $run/supervisor.log"
}

# _supervise owns Postgres and stowhouse for one run. Only it signals them.
cmd_supervise() {
	local run=$1 pgbin=$2 pg_pid=0 sh_pid=0 started i dsn
	# shellcheck disable=SC1091
	. "$run/env"
	stop_all() {
		[ "$sh_pid" -gt 0 ] && kill -TERM "$sh_pid" 2>/dev/null && wait "$sh_pid" 2>/dev/null
		[ "$pg_pid" -gt 0 ] && kill -INT "$pg_pid" 2>/dev/null && wait "$pg_pid" 2>/dev/null
		echo "$1" >"$run/status"
	}
	trap 'stop_all stopped; exit 0' TERM INT

	if [ "$pgbin" = external ]; then
		dsn=$STOWHOUSE_VERIFY_DSN
	else
	dsn="postgres://stowhouse@127.0.0.1:$STOWHOUSE_PG_PORT/postgres?sslmode=disable"
	"$pgbin/postgres" -D "$run/pgdata" -h 127.0.0.1 -p "$STOWHOUSE_PG_PORT" -k "$run/sock" \
		-c dynamic_shared_memory_type=mmap -c fsync=off -c synchronous_commit=off \
		>"$run/postgres.log" 2>&1 &
	pg_pid=$!
	for i in $(seq 1 60); do
		grep -q 'database system is ready to accept connections' "$run/postgres.log" && break
		kill -0 "$pg_pid" 2>/dev/null || { echo "postgres exited"; stop_all failed; exit 1; }
		sleep 1
	done
	grep -q 'database system is ready to accept connections' "$run/postgres.log" || { echo "postgres not ready"; stop_all failed; exit 1; }
	fi

	STOWHOUSE_POSTGRES_DSN=$dsn \
		"$run/stowhouse" serve -config "$run/stowhouse.yaml" >"$run/stowhouse.log" 2>&1 &
	sh_pid=$!
	for i in $(seq 1 60); do
		[ "$(curl -s -o /dev/null -w '%{http_code}' "$STOWHOUSE_URL/readyz")" = 200 ] && break
		kill -0 "$sh_pid" 2>/dev/null || { echo "stowhouse exited"; stop_all failed; exit 1; }
		sleep 1
	done
	[ "$(curl -s -o /dev/null -w '%{http_code}' "$STOWHOUSE_URL/readyz")" = 200 ] || { echo "stowhouse not ready"; stop_all failed; exit 1; }
	echo ready >"$run/status"

	started=$(date +%s)
	while :; do
		[ -f "$run/stop" ] && { echo "stop requested"; break; }
		[ $(($(date +%s) - started)) -ge "$TTL" ] && { echo "ttl reached"; break; }
		[ "$pg_pid" -eq 0 ] || kill -0 "$pg_pid" 2>/dev/null || { echo "postgres died"; stop_all failed; exit 1; }
		kill -0 "$sh_pid" 2>/dev/null || { echo "stowhouse died"; stop_all failed; exit 1; }
		date +%s >"$run/heartbeat"
		sleep 1
	done
	stop_all stopped
}

cmd_doctor() {
	local run fail=0 v hb
	run=$(run_dir "${1:-}")
	# shellcheck disable=SC1091
	. "$run/env"
	check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
	echo "run      $STOWHOUSE_VERIFY_ID ($run)"
	echo "url      $STOWHOUSE_URL"
	echo "evidence $STOWHOUSE_EVIDENCE"
	check "supervisor status is ready (got: $(status "$run"))" '[ "$(status "$run")" = ready ]'
	hb=$(cat "$run/heartbeat" 2>/dev/null || echo 0)
	check "supervisor heartbeat within 5s" '[ $(($(date +%s) - hb)) -le 5 ]'
	v=$(curl -s --max-time 5 "$STOWHOUSE_URL/version" || true)
	check "/version is this run's build ($v)" '[[ "$v" == *"verify-$STOWHOUSE_VERIFY_ID"* ]]'
	check "build commit is checkout HEAD $(cd "$REPO" && git rev-parse --short=12 HEAD)" '[[ "$v" == *"$(cd "$REPO" && git rev-parse --short=12 HEAD)"* ]]'
	check "/readyz 200" '[ "$(curl -s -o /dev/null --max-time 5 -w "%{http_code}" "$STOWHOUSE_URL/readyz")" = 200 ]'
	check "this run's reader token is accepted (port is ours)" \
		'[ "$(curl -s -o /dev/null --max-time 5 -w "%{http_code}" -H "Authorization: Bearer $STOWHOUSE_TOKEN_READER" "$STOWHOUSE_URL/repository/files/__doctor__")" = 404 ]'
	check "anonymous read is refused (401)" \
		'[ "$(curl -s -o /dev/null --max-time 5 -w "%{http_code}" "$STOWHOUSE_URL/repository/files/__doctor__")" = 401 ]'
	return $fail
}

cmd_down() {
	local run i
	run=$(run_dir "${1:-}")
	touch "$run/stop"
	for i in $(seq 1 30); do
		case $(status "$run") in stopped | failed | missing) break ;; esac
		sleep 1
	done
	case $(status "$run") in
	stopped | failed | missing) ;;
	*) die "run $(basename "$run") did not stop within 30s; state kept at $run" ;;
	esac
	# Keep the server's own logs with the evidence, then remove the run.
	# shellcheck disable=SC1091
	. "$run/env"
	mkdir -p "$STOWHOUSE_EVIDENCE/_run"
	cp "$run"/*.log "$run/stowhouse.yaml" "$STOWHOUSE_EVIDENCE/_run/" 2>/dev/null || true
	rm -rf "$run"
	[ "$(cat "$ROOT/latest" 2>/dev/null)" = "$STOWHOUSE_VERIFY_ID" ] && rm -f "$ROOT/latest"
	echo "verify: run $STOWHOUSE_VERIFY_ID removed; evidence kept at $STOWHOUSE_EVIDENCE"
	if [ "$STOWHOUSE_PG_SCHEMA" != public ]; then
		echo "verify: schema $STOWHOUSE_PG_SCHEMA is left in the external database; remove the database container when done"
	fi
}

case ${1:-} in
up) cmd_up ;;
_supervise) shift; cmd_supervise "$@" ;;
doctor) shift; cmd_doctor "${1:-}" ;;
env) shift; cat "$(run_dir "${1:-}")/env" ;;
down) shift; cmd_down "${1:-}" ;;
*) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
