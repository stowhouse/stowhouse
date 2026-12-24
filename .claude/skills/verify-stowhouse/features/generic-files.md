# Generic files

A generic (raw) hosted repository stores files at paths the client chooses.
A user uploads with `PUT`, downloads with `GET`, replaces a file when the
repository allows redeploy, and deletes with `DELETE`. Each operation needs its
own token scope.

## Sub-features

- `files-put` uploads a file with a write-scoped token.
- `files-get` downloads the same bytes with a read-scoped token.
- `files-redeploy` replaces a file (the `files` repository is `allow_redeploy`).
- `files-delete` removes a file with a delete-scoped token. After that, reads get 404.
- `files-authz` refuses anonymous requests (401) and a read-only token's write (403).

## How to get to it (user POV)

- `curl -T <file> $STOWHOUSE_URL/repository/files/<path>` with a bearer token, from CI or a shell.
- `curl -O $STOWHOUSE_URL/repository/files/<path>` with a token to fetch it.

## Driving it with curl

Preconditions:

- Baseline run loaded and `verify.sh doctor` passing.
- `E=$STOWHOUSE_EVIDENCE/generic-files; mkdir -p "$E"`.
- `printf 'hello from %s\n' "$STOWHOUSE_VERIFY_ID" > "$E/hello.txt"`.

Define `pub=(-H "Authorization: Bearer $STOWHOUSE_TOKEN_PUBLISHER")` and
`rd=(-H "Authorization: Bearer $STOWHOUSE_TOKEN_READER")`.

- **Anonymous refused.** Run `curl -s -o /dev/null -w '%{http_code}\n' -T "$E/hello.txt" "$STOWHOUSE_URL/repository/files/demo/hello.txt"`. Prints `401`.
- **Reader may not write.** Run `curl -s -o /dev/null -w '%{http_code}\n' "${rd[@]}" -T "$E/hello.txt" "$STOWHOUSE_URL/repository/files/demo/hello.txt"`. Prints `403`.
- **Upload.** Run `curl -s -w '%{http_code}\n' "${pub[@]}" -T "$E/hello.txt" "$STOWHOUSE_URL/repository/files/demo/hello.txt"`. Prints a JSON body (`name`, `path`, `size`, `sha256`, `content_type`) followed by `201`.
- **Read back with another token.** Run `curl -s "${rd[@]}" "$STOWHOUSE_URL/repository/files/demo/hello.txt" -o "$E/got.txt"` and `cmp "$E/hello.txt" "$E/got.txt"`. `cmp` exits 0.
- **Redeploy.** Upload different bytes to the same path. Run `printf 'v2\n' > "$E/v2.txt"` and `curl -s -w '%{http_code}\n' "${pub[@]}" -T "$E/v2.txt" "$STOWHOUSE_URL/repository/files/demo/hello.txt"`. Prints the JSON body with the new `sha256`, then `200` (not `201`). A reader `GET` now returns `v2`.
- **Delete.** Run `curl -s -w '%{http_code}\n' "${pub[@]}" -X DELETE "$STOWHOUSE_URL/repository/files/demo/hello.txt"`. Prints `204`. A reader `GET` then prints `404`.
- **Side effects.** Run `grep 'demo/hello.txt' "$STOWHOUSE_AUDIT" > "$E/audit.jsonl"` and `grep '"msg":"http request"' "$STOWHOUSE_LOG" | grep 'demo/hello.txt' > "$E/access.jsonl"`. The audit file has, in order: `hosted_publish` (principal `publisher`, digest of hello.txt), `serve` (`reader`), `hosted_overwrite` (`publisher`), `serve` (`reader`) and `hosted_delete` (`publisher`). The access log has 8 lines: PUT 401, PUT 403, PUT 201, GET 200, PUT 200, GET 200, DELETE 204 and GET 404. `grep -c stw_` on both files prints `0`.
- **Proof.** Save each command with its output and exit code in `$E/steps.txt`.

## Gotchas

- A path that was never uploaded reads `404`. That is not the same as `401`, so always check
  anonymous access with a path that exists.
- `files` allows redeploy. A repository with the default `disable_redeploy`
  refuses the second upload, so do not generalise the redeploy result.
- Generic repositories may not name `osv-malicious`, and no policy rule judges
  generic files. Use npm or PyPI to verify policy.
- In the access log, the 401 and 403 lines have an empty `principal`, even though the
  403 request carried the reader token. Identify the reader's refusal by its order and status, not by the principal.
