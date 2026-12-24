# Hosted npm

A hosted npm repository stores what `npm publish` sends and serves it to
`npm install`. A version is published once, and a token without write cannot publish.

## Sub-features

- `npm-publish` publishes a scoped package with a read+write token.
- `npm-install` installs it from a clean project with a read-only token.
- `npm-republish` is refused: a version cannot be published twice.
- `npm-authz` refuses a publish with the read-only token.

## How to get to it (user POV)

- `npm publish --registry $STOWHOUSE_URL/repository/npm-internal/` from a package directory.
- `npm install` in a project whose `.npmrc` points at the same registry.

## Driving it with npm

Preconditions:

- Baseline run loaded and `verify.sh doctor` passing.
- `npm` on PATH.
- `E=$STOWHOUSE_EVIDENCE/npm-hosted; R=$STOWHOUSE_URL/repository/npm-internal; mkdir -p "$E/work"`.
- A private config per token. Write `"${R#http:}/:_authToken=$STOWHOUSE_TOKEN_PUBLISHER"` to `$E/work/pub.npmrc` and the reader's token line to `$E/work/rd.npmrc`.
- Run npm as `HOME=$E/work npm <args> --registry "$R/" --userconfig <npmrc> --cache "$E/work/cache" --no-audit --no-fund --no-update-notifier`. Below, `npmpub` and `npmrd` stand for that command with each config.

- **Publish.** In `$E/work/pkg` write `package.json` `{"name":"@verify/hello","version":"1.0.0","main":"index.js","license":"MIT"}` and `index.js` `module.exports = "1.0.0";`. Run `npmpub publish` from there. Exit 0, and the output has `+ @verify/hello@1.0.0`.
- **Install with the reader token.** In `$E/work/app` write `package.json` `{"name":"app","version":"1.0.0","private":true,"dependencies":{"@verify/hello":"^1.0.0"}}`. Run `npmrd install` there. Exit 0, and `node -p 'require("@verify/hello")'` prints `1.0.0`.
- **Republish refused.** Run `npmpub publish` again in `pkg`. Non-zero exit, and the output contains `cannot publish over the previously published versions`.
- **Reader cannot publish.** Bump to `1.1.0`, then run `npmrd publish`. Non-zero exit with `403`.
- **Read-back.** Run `curl -s -H "Authorization: Bearer $STOWHOUSE_TOKEN_READER" "$R/@verify%2fhello" | jq '.versions|keys'`. Prints `["1.0.0"]`.
- **Proof.** Save each command with its output and exit code in `$E/steps.txt`. Also save `grep '@verify/hello' "$STOWHOUSE_AUDIT" > "$E/audit.jsonl"`. That file has a `serve` line for principal `reader`.

## Gotchas

- npm reads the packument before it publishes, so the publishing token needs both read and write.
- npm matches `_authToken` by registry host and path. Use `127.0.0.1`, the host in `$STOWHOUSE_URL`, not `localhost`.
- `npm publish --dry-run` never contacts the registry, so it proves nothing.
- Without `--userconfig` and a private `HOME`, npm reads the user's real `~/.npmrc`.
