# Hosted OCI images

A hosted oci repository is a container registry under `/v2/<repository>/<image>`.
Clients push and pull images and artifacts by tag or digest. Tags matching
an immutable pattern are set once.

## Sub-features

- `oci-push` pushes an image with a write token.
- `oci-pull` pulls the same digest with a read-only token.
- `oci-tag-move` re-points a mutable tag (`latest`).
- `oci-immutable` refuses moving or deleting a `v*` tag.
- `oci-authz` refuses a push with the read-only token.

## How to get to it (user POV)

- `crane push <tarball> 127.0.0.1:<port>/images/<image>:<tag>` or `docker push` after `docker login`.
- `crane pull` / `crane digest` / `crane manifest` against the same reference.

## Driving it with crane

Preconditions:

- Baseline run loaded and `verify.sh doctor` passing.
- `make tools-oci` has put `crane` in `./bin` (it installs with `go install` at the version pinned in the Makefile).
- `E=$STOWHOUSE_EVIDENCE/oci-hosted; H=${STOWHOUSE_URL#http://}; mkdir -p "$E/work"`.
- `export DOCKER_CONFIG=$E/work/docker`. crane then never reads or writes `~/.docker`.

- **Login.** Run `./bin/crane auth login "$H" -u token -p "$STOWHOUSE_TOKEN_PUBLISHER"`. Exit 0.
- **Push.** Make a one-file layer: `echo v1 > "$E/work/note.txt"; tar -cf "$E/work/layer.tar" -C "$E/work" note.txt`. Then run `./bin/crane append -f "$E/work/layer.tar" -t "$H/images/hello:v1"`. Exit 0, and it prints the pushed reference with its digest.
- **Digest read-back.** Run `./bin/crane digest "$H/images/hello:v1"` and save it as `$E/digest.txt`. A `sha256:` digest is printed.
- **Pull with the reader token.** Run `./bin/crane auth login "$H" -u token -p "$STOWHOUSE_TOKEN_READER"`, then `./bin/crane pull "$H/images/hello:v1" "$E/work/pulled.tar"`. Exit 0, and `./bin/crane digest` gives the same digest.
- **Reader cannot push.** Run `./bin/crane tag "$H/images/hello:v1" latest`. Non-zero exit with `DENIED` or `403`.
- **Immutable tag.** Log back in as the publisher. Make a different layer (`echo v2 > "$E/work/note.txt"; tar -cf "$E/work/layer2.tar" -C "$E/work" note.txt`), then run `./bin/crane append -f "$E/work/layer2.tar" -t "$H/images/hello:v1"`. Non-zero exit, and `crane digest` still prints the saved digest.
- **Proof.** Save each command with its output and exit code in `$E/steps.txt`. Also save `grep 'images' "$STOWHOUSE_AUDIT" > "$E/audit.jsonl"`.

## Gotchas

- crane talks plain http to `127.0.0.1` and `localhost` only. Any other host needs `--insecure`.
- The image name must be a valid OCI name component, all lowercase.
- `crane append` with no `--base` makes a single-layer image with no config entrypoint. That is enough for registry proof.
- Run the OCI distribution-spec conformance suite with `make oci-conformance`, not with this recipe. This recipe proves the user path. The suite proves the spec.
