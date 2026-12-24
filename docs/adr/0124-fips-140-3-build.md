# 0124 A build variant in FIPS 140-3 mode

Date: 2026-12-24
Status: Accepted (issue #410). Relates to 0006 (no cgo), 0062 and 0120 (argon2id
and TOTP stay) and 0111 (keys that sign repositories).

## Context

Some operators may only use a validated cryptographic module. ADR 0006 rules out
cgo, and with it BoringCrypto. Since Go 1.24 the toolchain has its own module, the
Go Cryptographic Module: `GOFIPS140` links a frozen version of it and turns FIPS
140-3 mode on, without cgo or a dependency.

What the sources of Go 1.27.5 and its documentation say, as of today:

- GOROOT has two frozen versions, v1.0.0 and v1.26.0. The documentation names
  CMVP certificate #5247 for the first and #5581 for the second, and says that
  older versions go once a newer one has a certificate. The aliases `certified`
  and `inprocess` still mean v1.0.0 and v1.26.0.
- In the mode `on`, TLS negotiates approved algorithms only and random numbers
  come from the module. Other algorithms go on working.
- In the mode `only` the standard library returns errors or panics for them. It
  is a best effort for tests, "not intended to be used in production", and does not
  see what other libraries implement.

With `only`, stowhouse cannot store a file: npm's `shasum` is a SHA-1.

## Decision

1. **A variant, not a switch.** `make build-fips` builds `stowhouse-fips` from the
   same source. The normal build does not change.
2. **The module is pinned by name and hash**, `v1.26.0-cd900eea`. An alias moves
   with the Go release, and `v1.26.0` alone meant other code in Go 1.27.4. v1.26.0
   and not v1.0.0, because the documentation names a certificate for it too, and
   v1.0.0 is to be removed.
3. **The mode is `on`.** `serve` refuses `only` in any build, and `off` in the
   variant: whoever runs it needs the mode.
4. **The process says what it runs in** wherever it says its version:
   `stowhouse version`, `/version`, the start log, the footer of the web UI. The
   normal build says nothing new.
5. **Functions outside the module are documented, not refused**
   ([fips.md](../fips.md) has the list). They are off by default (local users,
   `allow_sha1`), or what a format is made of (Alpine, Conan). Local users also
   get a warning at the start, since the choice there is stowhouse's own.
   argon2id stays: PBKDF2 is in the module but weaker against guessing, and a
   change would touch every stored password.
6. **The authenticator secret is sealed with a nonce that the module draws**, in
   every build. FIPS 140-3 does not accept AES-GCM with a nonce from outside.
   The stored form is the same, and older values open.
7. **CI runs `make test-fips`** in the checks job: the server and the packages that
   use cryptography with `on`, and those that stay inside the module with `only`.
   What cannot pass is listed in the Makefile, with the reason.
8. **No claim.** Nothing says that stowhouse is validated, certified or compliant.
   The certificate's state is for the operator to check with NIST.
9. **Not published yet.** A second set of archives, packages and images doubles what
   a release builds, signs and lists, and promises support. If it comes: archives
   and packages named `stowhouse-fips`, and the image's tag with the suffix `-fips`,
   never `latest`.

## Alternatives

- **The mode `on` in the normal build.** Old clients would lose TLS, for a
  rule that most operators do not have.
- **Refusing local users in the variant.** It would lock out the break-glass
  admin of an installation that switches. An operator can leave them off.
- **Making `only` work** by wrapping each checksum in
  `fips140.WithoutEnforcement`. Dozens of places, for a mode that is not for
  production.

## Consequences

- A Go upgrade that drops the pinned snapshot fails `make test-fips`, and somebody
  chooses the next one.
- The variant takes 32 MiB more memory, for the module's entropy source.
- Database and blobs are the same for both builds, so replicas can be mixed.
