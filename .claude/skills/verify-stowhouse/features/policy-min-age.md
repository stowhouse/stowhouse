# Policy refusal (min-age)

Policy runs in the request path. A version that a rule refuses disappears from the
metadata clients see, and a direct fetch of its file gets `403` with the
reason. The refusal is audited with the rule and the reason. In a hosted
repository the publish time of an upload is its upload time, so `min-age` holds back
anything just published.

## Sub-features

- `policy-hide` removes the refused version from the packument.
- `policy-403` answers a direct tarball fetch with 403 and the reason.
- `policy-client` makes `npm install` fail and print the reason.
- `policy-audit` writes one audit line with `decision`, `rule: "min-age"` and the `reason`.

## How to get to it (user POV)

- Publish to `npm-gated` (rule `min-age`, 7d), then install from it with npm.
- Read `$STOWHOUSE_AUDIT`, as an operator reads the audit log.

## Driving it with npm and curl

Preconditions:

- Baseline run loaded and `verify.sh doctor` passing.
- `E=$STOWHOUSE_EVIDENCE/policy-min-age; R=$STOWHOUSE_URL/repository/npm-gated; mkdir -p "$E/work"`.
- Private npm configs as in [npm-hosted.md](./npm-hosted.md), pointing at `$R`.

- **Publish.** Publish `@verify/fresh@1.0.0` to `$R/` with the publisher config. Exit 0. Publishing is allowed. The rule judges reads.
- **Hidden from metadata.** Run `curl -s -H "Authorization: Bearer $STOWHOUSE_TOKEN_READER" "$R/@verify%2ffresh" -w '\n%{http_code}\n'`. Either the `versions` object has no `1.0.0`, or the packument is a 404 because no version is left. Record which one you see.
- **Direct fetch refused.** Run `curl -s -H "Authorization: Bearer $STOWHOUSE_TOKEN_READER" -w '\n%{http_code}\n' "$R/@verify/fresh/-/fresh-1.0.0.tgz"`. Prints `403`, and the body names `min-age`.
- **Client sees it.** Run `npm install @verify/fresh@1.0.0` with the reader config in a clean project. Non-zero exit, and the output carries the refusal reason or `403`.
- **Audit.** Run `grep '@verify/fresh' "$STOWHOUSE_AUDIT" | jq -c 'select(.decision != "allow")' > "$E/audit.jsonl"`. At least one line has `"rule":"min-age"`, a `reason` about the age, and principal `reader`.
- **Proof.** Save each command with its output and exit code in `$E/steps.txt`.

## Gotchas

- The rule's age is measured from the upload, so the refusal only lasts 7 days. That never matters inside a run, but a long-lived instance would start serving the version.
- `npm-internal` has no policy. Run this recipe against `npm-gated` only.
- `dry_run` (per repository or global) turns refusals into audited would-refuse lines with a response header. The run config has no dry-run, so a refusal here is a real one.
