---
name: verify-stowhouse
description: Launch a disposable stowhouse built from this checkout (own Postgres 18, own data dir, own ports) and prove registry behavior through its real HTTP surface with real clients (curl, npm, uv, crane). Use to confirm a change to hosted repositories, auth, policy or the OCI registry works in the running server, not only in unit tests.
---

# Verify stowhouse

stowhouse is one Go binary serving package registries over HTTP. Its primary
surface is the registry protocol that package managers speak:
`/repository/<name>/...` for npm, PyPI, generic, Maven, apt and rpm, and
`/v2/<image>` for OCI. Secondary surfaces, not covered here yet: the web UI and
admin API (`/ui/`, `/api/v1/`, both need `ui.enabled` and an OIDC provider), the
proxy repositories (they need upstream network or the e2e fake upstreams), and
the offline CLI commands (`gc`, `export`, `import`, `retention`).

Everything here runs from the repository root. `V=.claude/skills/verify-stowhouse/scripts/verify.sh`.

## Launch

stowhouse stores all metadata in PostgreSQL and has no other metadata store. Choose one of two sources:

- **External Postgres (required in the Claude Code sandbox).** Inside the sandbox, Postgres cannot start: `initdb` fails with
  `shmget ... Operation not permitted`, because the sandbox refuses SysV shared memory. Ask the user to start one
  outside the sandbox, once per session:
  `docker run -d --name stowhouse-verify -p 127.0.0.1:55432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust postgres:18`.
  Check it with `nc -z 127.0.0.1 55432`. Then run:

  ```sh
  STOWHOUSE_VERIFY_DSN='postgres://postgres@127.0.0.1:55432/postgres?sslmode=disable' \
    .claude/skills/verify-stowhouse/scripts/verify.sh up
  ```

  Each run uses its own schema, `verify_<id>`, in that database.
- **Embedded Postgres (unsandboxed shells and CI).** Without `STOWHOUSE_VERIFY_DSN`, `up` downloads the pinned
  Postgres 18 (`@embedded-postgres/<platform>` from npm) once into `$TMPDIR/stowhouse-verify/pg/`, checks it against the
  sha512 in the script, and runs `initdb` and `postgres` privately on a free loopback port.

Then `up` does the following:

1. Builds `stowhouse` from this checkout, stamped `verify-<run id>` and the HEAD commit, into a new run dir, `$TMPDIR/stowhouse-verify/runs/<id>/`.
2. Makes two throwaway tokens, `publisher` (read, write and delete on every repository) and `reader` (read only).
3. Writes `stowhouse.yaml` and checks it with `stowhouse check-config`.
4. Starts a detached supervisor. The supervisor runs `stowhouse serve`, and the private `postgres` if there is one, on free loopback ports.

`up` returns when `/readyz` answers 200. It then prints the env file, and also prints `verify: run <id> ready at <url>`
on stderr. The first run takes about a minute because of the Postgres download and the Go build. Later runs take a few seconds.

Load the run into each shell that drives it:

```sh
eval "$(.claude/skills/verify-stowhouse/scripts/verify.sh env)"   # newest run; pass an id for another
```

That sets `STOWHOUSE_URL`, `STOWHOUSE_TOKEN_PUBLISHER`, `STOWHOUSE_TOKEN_READER`,
`STOWHOUSE_EVIDENCE` (`dist/verify/<id>/`, gitignored), `STOWHOUSE_AUDIT` (audit log, one JSON line per serve, refusal,
hosted publish, overwrite and delete), `STOWHOUSE_LOG` (server stderr: JSON
logs plus one `"msg":"http request"` line per request), `STOWHOUSE_BIN` and
`STOWHOUSE_VERIFY_ID`. Shell state does not persist between tool calls, so put the `eval` at the start of every call.

The repositories of the run (all hosted, no upstream network needed):

| name | format | notes |
|---|---|---|
| `npm-internal` | npm | no policy |
| `npm-gated` | npm | `min-age` 7d: anything just published is refused on read |
| `pypi-internal` | pypi | no policy |
| `files` | generic | `allow_redeploy` |
| `images` | oci | tags matching `v*` are immutable |

OSV is disabled (`osv: {enabled: false}`), so readiness does not wait for an OSV
sync and nothing reaches the network once the run is up.

Runs are isolated, so two agents can each `up` their own run. Never drive a run
you did not start: use the id that your own `up` printed.

## Doctor

```sh
.claude/skills/verify-stowhouse/scripts/verify.sh doctor [id]
```

This is read-only. It checks that the supervisor reports `ready` with a heartbeat from the last 5s, and that
`/version` reports `verify-<id>` at the checkout's HEAD commit. A stale build means
you changed code after `up`: run `down`, then `up` again. It also checks that `/readyz` answers 200, that this run's reader token
is accepted (proof that the port is ours and not some other stowhouse), and that anonymous reads get 401. Run it
first whenever a drive step surprises you. It exits non-zero on any `FAIL`.

## Drive

Use the clients a user would use, pointed at `$STOWHOUSE_URL`. Recipes are in
[features/](features/README.md). The conventions:

- Authenticate the way each client does. curl uses `-H "Authorization: Bearer $TOKEN"`. npm uses `//127.0.0.1:<port>/repository/<repo>/:_authToken=$TOKEN` in a private `--userconfig`. uv and pip put the token in the URL as the password: `http://token:$TOKEN@...`. crane uses `crane auth login 127.0.0.1:<port> -u token -p $TOKEN` with a private `DOCKER_CONFIG`.
- Give every client a private `HOME` and cache under `$STOWHOUSE_EVIDENCE/<feature>/work/`, so the user's `~/.npmrc`, `~/.docker` and caches are never read or written.
- Use unique package names per run (suffix `$STOWHOUSE_VERIFY_ID` digits) when a recipe may be repeated against one run.
- `crane` and `oras` come from `make tools-oci` (installed into `./bin`); npm and uv come from PATH.

## Evidence

Write everything for a feature under `$STOWHOUSE_EVIDENCE/<feature-id>/`:

- Record every client command with its stdout, stderr and exit code (`cmd > out.txt 2>&1; echo "exit=$?" >> out.txt`).
- Capture the action and the state that results from it: the publish, then a read-back through a second client or a second token.
- Capture the side effects: copy the audit lines for your coordinates (`grep '<coords>' "$STOWHOUSE_AUDIT" > audit.jsonl`) and the access-log lines (`grep '"msg":"http request"' "$STOWHOUSE_LOG" | grep '<path>'`).
- For a refusal, the proof is the client's error plus the audit line with `decision`, `rule` and `reason`.

Proof standards:

- Drive the real protocol path, never internal Go functions, `testutil`, or the test-only in-process server.
- A 2xx on the write is not proof. Read the data back.
- No mocks: everything a run touches is local.
- When a client has a dry-run (`npm publish --dry-run`), it does not talk to the registry. Never treat a dry-run as proof.

`down` copies the run's own logs and config into `$STOWHOUSE_EVIDENCE/_run/`.

## Cleanup

```sh
.claude/skills/verify-stowhouse/scripts/verify.sh down [id]
```

`down` writes a stop file. The supervisor, which is the only process that started `postgres`
and `stowhouse`, sends them SIGTERM and SIGINT and waits for them to exit. `down` then deletes the run dir. It
never kills by process name or port. Evidence in `dist/verify/<id>/` stays. Run
`down` after every attempt, failed ones too. If you forget, the supervisor stops
on its own after `STOWHOUSE_VERIFY_TTL` seconds (default 7200). It also stops when either
child dies, and then `status` reads `failed`.

The cached Postgres download in `$TMPDIR/stowhouse-verify/pg/` is shared between runs and is
not removed by `down`. With an external Postgres, `down` leaves the run's `verify_<id>` schema behind and says so.
Remove the database when the session is done: the user runs `docker rm -f stowhouse-verify`.

## Gotchas

- In a sandboxed agent, a later command cannot see or signal processes that an earlier command started. That is why
  only the supervisor signals its children, and why `doctor` checks over HTTP and the heartbeat file instead of with `ps` or `lsof`.
- `nohup` fails in the sandbox ("can't detach from console"). The supervisor is a
  background subshell that ignores SIGHUP instead. Do not change it back.
- If `up` fails with `connection refused` to the DSN, it is a real refusal, not the sandbox: the
  sandbox reports `Operation not permitted`. Nothing is listening on that port, so ask the user to check
  `docker ps`. Do not launch Postgres another way.
- `/readyz` is 200 only after the metadata store and the blob store answer. A run with
  OSV enabled would also wait for the first OSV sync, a large download, so leave OSV off.
- Editing `stowhouse.yaml` in a run dir has no effect until `stowhouse` restarts. Change the config in
  `verify.sh` and start a new run with `up` instead.
