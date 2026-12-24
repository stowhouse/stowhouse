# FIPS 140-3 mode

For an operator who must use a validated cryptographic module: a build of
stowhouse that uses a frozen version of the Go Cryptographic Module, what works
in it, and what still uses algorithms outside that module
([ADR 0124](adr/0124-fips-140-3-build.md)).

**stowhouse itself is not validated or certified, and makes no such claim.** This
page says which code computes what. Whether that meets the rules you are bound
by is for you and your assessor to decide.

## The module

The variant is built with `GOFIPS140=v1.26.0-cd900eea` by Go 1.27.5. The [Go
documentation](https://go.dev/doc/security/fips140), read on 2026-12-24, says of
the module's versions:

| Version | CMVP certificate it names |
| --- | --- |
| v1.26.0 | #5581 |
| v1.0.0 | #5247 |

- **Check the certificate with NIST** before you rely on it: its status, the
  version it names and the operating environments it was tested in, at the
  [CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program).
  It was not checked there for this page.
- Go 1.27.5's own alias `certified` still means v1.0.0. The documentation says
  that the aliases change only with a major Go release.
- Go 1.27.4 had an earlier iteration of v1.26.0. The build names the
  snapshot by its hash, so it fails with a toolchain that has another.
- For another version: `make build-fips FIPS_MODULE=v1.0.0-c2097c7c`. Only the
  default is tested.

## Build and run it

Releases do not have this variant yet. Build it from the release's tag:

```sh
git checkout v<version>
make build-fips            # dist/stowhouse-fips
```

It is a static binary of the same source, made as the release makes its own, and the
same commit gives the same file. For another architecture, set `GOOS` and
`GOARCH` and leave out the target's last step, which runs the binary:

```sh
CGO_ENABLED=0 GOFIPS140=v1.26.0-cd900eea GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags='-s -w' -o dist/stowhouse-fips ./cmd/stowhouse
```

Put it in the place of the normal one: `/usr/bin/stowhouse` of the deb and rpm
packages, or in an image of your own for the Helm chart (`image.repository`,
`image.digest`):

```dockerfile
FROM ghcr.io/stowhouse/stowhouse@sha256:<digest of the release>
COPY dist/stowhouse-fips /ko-app/stowhouse
```

The configuration, the database and the stored files are those of the normal
build. Replicas of both can run side by side, so you can switch with a rolling
restart, and back.

It needs 32 MiB more memory: the module gathers entropy from the CPU's timing.

## Prove the mode

```console
$ stowhouse version
stowhouse v0.11.0, FIPS 140-3 mode on, Go Cryptographic Module v1.26.0-cd900eea
```

The same line is at `/version`, in the log line `listening`, and in the footer of
the web UI. "On" is what the running process reports, not what it was built for.
The module checks its own integrity when the process starts, and the process
ends if that fails. `go version -m stowhouse` shows `GOFIPS140` for a file.

`GODEBUG` can change the mode, so `serve` refuses to start:

- with `fips140=off` in this variant. Use the normal build instead.
- with `fips140=only` in any build. Go means it for tests: the SHA-1 of every
  uploaded file panics in it.

The normal build with `GODEBUG=fips140=on` runs in the mode too, but with the
module's code as it is in that Go release, and says `not a frozen version`.

## What changes

**TLS**, as a server and to PostgreSQL, object stores, upstreams, LDAP and
identity providers, offers and accepts only:

- TLS 1.2 and 1.3 with AES-GCM, and in TLS 1.2 also AES-128-CBC with
  SHA-256. No ChaCha20-Poly1305.
- Key exchange over P-256, P-384, P-521 and the ML-KEM hybrids. A peer that has
  only X25519 cannot connect.
- Certificates with RSA keys of 2048 bits or more, ECDSA on those curves,
  Ed25519 or ML-DSA. No SHA-1 signatures.
- In TLS 1.2 the peer must support Extended Master Secret (RFC 7627). Old
  clients and middleboxes may not.

**Random numbers** (tokens, sessions, salts, nonces) come from the module's
generator.

Nothing else is refused. Go's mode `on` does not stop a program from using an
algorithm outside the module, so the next section matters.

## Which algorithms are used

Inside the module:

| Use | Algorithm |
| --- | --- |
| Content addresses; digests of tokens and sessions | SHA-256 |
| Offline bundles, signed replication feeds | Ed25519 |
| ID tokens and workload tokens (OIDC) | RSA, ECDSA, Ed25519 |
| Sigstore, Notation, npm provenance, PyPI attestations, the Go checksum database | ECDSA, RSA, Ed25519 |
| apt and rpm signatures with an RSA key, or an ECDSA key on a NIST curve | RSA, ECDSA |
| Signatures that stowhouse makes for apk repositories | RSA with SHA-256 |
| S3, Azure and webhook signatures, download links, exchanged tokens | HMAC-SHA-256 |
| Google Cloud service account keys | RSA with SHA-256 |
| Authenticator secrets in the database | AES-256-GCM |
| PostgreSQL passwords with `scram-sha-256` | PBKDF2, HMAC-SHA-256 |

**Outside the module and protecting something:**

| Use | Algorithm | What you can do |
| --- | --- | --- |
| Passwords of local users | argon2id | Leave `ui.local_users` off and sign in with OIDC or LDAP. `serve` logs a warning when it is on, and `check-config` prints one |
| Codes of two-step sign-in, local users only | HMAC-SHA-1 (TOTP) | The same. The second factor is then your identity provider's |
| apt and rpm signatures with an Ed25519 key, or on a curve that is not NIST's | A library's own code | Sign with RSA 3072 or 4096. An upstream's keys are its choice |
| Indexes of Alpine upstreams | RSA with SHA-1, where the upstream signs so; the index names a package by a SHA-1 | Do not proxy Alpine |
| Conan files | MD5, all that a manifest has | Do not use Conan repositories for what this must protect |
| Files whose source states nothing stronger: npm without `integrity`, Maven with only `.sha1`, Composer, conda with only `md5` | SHA-1, MD5 | Watch for them; TLS to the upstream still holds |
| rpm entries with only a SHA-1 | SHA-1 | Leave `rpm.allow_sha1` off, the default |
| PostgreSQL passwords with `md5` | MD5 | Set `password_encryption = scram-sha-256` and set the password again |

In every row about files, stowhouse keeps the file under its SHA-256 from the
first download on; the weak checksum is what the first download is compared
with.

Outside the module and protecting nothing, because a client or a service demands
the value:

- the SHA-1 of each stored file (npm's `shasum`, `X-Checksum-Sha1`, search)
- Maven's `.sha1` and `.md5` files, the MD5 and SHA-1 fields of apt's source
  indexes, the MD5s of RubyGems indexes
- the fingerprints of OpenPGP keys (SHA-1 of the key, for version 4 keys)
- the MD5 that Azure compares an upload with in transit

Not part of stowhouse's process, and not covered by this page: the scanners that
[rescans](operations.md#vulnerability-rescans) run, the package managers, and
the database.

A [policy plugin](operations.md#policy-plugins-wasm) must be built without
`GOFIPS140` in the environment: Go has no FIPS 140-3 mode for WASI, and such a
plugin fails at its start.

## Tests

`make test-fips` runs, in CI too, the tests of the server and of the packages
that use cryptography with the mode on. The packages that stay inside the module
run again with `fips140=only`, where the standard library refuses everything
else. The Makefile lists what is left out of that, and why. That mode does not
see algorithms that other libraries implement, such as argon2id: the tables above
come from reading the code as well.

`make e2e-fips` runs the end-to-end tests with real clients against the variant.
It is not in CI. Run it when the module or the Go version changes.
