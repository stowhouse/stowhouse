# stowhouse verification map

This directory is the maintained source for verifying the user-facing behavior
of stowhouse through its registry protocols. Read the index, then use the
matching feature file as the recipe. Launch, doctor, evidence and cleanup are in
[../SKILL.md](../SKILL.md).

## Baseline preconditions

- You started a run with `verify.sh up`. Load it at the top of every shell call with
  `eval "$(.claude/skills/verify-stowhouse/scripts/verify.sh env)"`.
- `verify.sh doctor` passes.
- Repositories `npm-internal`, `npm-gated` (min-age 7d), `pypi-internal`, `files`
  and `images` exist and are empty, as `verify.sh` configures them.
- Tokens: `publisher` (read, write and delete on every repository) and `reader` (read only).
- Never drive a run that was not started by this verification run.

## Driving conventions

- Run from the repository root. Give every client a private `HOME`, cache and
  config under `$STOWHOUSE_EVIDENCE/<feature>/work/`.
- Treat every command as literal: keep the quoted names, flags and paths.
- Use the package and file names in each recipe. When you repeat a recipe in
  the same run, add a suffix to them.
- Address the server as `127.0.0.1:<port>` (from `$STOWHOUSE_URL`), never
  `localhost`. npm matches `_authToken` lines by host.

## Proof and skip reporting

- Capture the user action and the state that results from it, not only the final reply.
- Client proof is the command, stdout, stderr and exit code, saved under
  `$STOWHOUSE_EVIDENCE/<feature>/`.
- Mutation proof includes a read-back with a second token or a second client.
- Side-effect proof is the matching audit lines (`$STOWHOUSE_AUDIT`) and access-log
  lines (`$STOWHOUSE_LOG`).
- When a precondition is missing (no `crane` in `./bin`, no Python for uv),
  report the command you tried and the missing precondition. Do not report the
  feature as verified through a different client.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph that describes the
user-visible behavior. It then has exactly four H2 sections, in this order:

1. `Sub-features`
2. `How to get to it (user POV)`
3. `Driving it with <harness>`. It starts with `Preconditions:`, then has labeled bullets that pair an action with an exact command and an observable result.
4. `Gotchas`

Keep implementation details out. Name only user paths, handles, required state and proof.

## Features

- [Generic files](./generic-files.md): upload, download, overwrite and delete
  with curl, and the token scopes that guard each. Drive this one first: it needs only curl. Proven end to end on 2026-12-04.
- [Hosted npm](./npm-hosted.md): npm publish and install, and the refusals of a republish
  and of a read-only token.
- [Hosted PyPI](./pypi-hosted.md): uv publish, the simple index, uv pip install.
- [Hosted OCI images](./oci-hosted.md): crane push and pull, digest read-back and
  immutable tags.
- [Policy refusal (min-age)](./policy-min-age.md): a fresh version disappears
  from the metadata and its file is 403, with the reason in the audit log.
