# 0111 Two signing keys for apt and rpm repositories, and named keys

Date: 2026-12-24
Status: Accepted (issue #391). ADR 0118 uses the three keys of the
configuration for apk repositories, with RSA keys in PEM form.

## Context

Hosted apt and rpm repositories (ADR 0048, ADR 0050) and groups of them (ADR
0059) sign their indexes with one OpenPGP key, from the environment variable
that `signing_key_env` names. Replacing that key broke every client at the
same moment: no client can trust the new key before it is served, and none
accepts the old one after.

`signing_key_env` is refused in a runtime repository, since whoever may create
one would otherwise choose among the server's environment variables. So an apt
or rpm repository that signs could be declared in the configuration file only.

What clients do with two signatures was tried, with one key they have and one
they do not (Ed25519 and RSA 3072):

| Client | One block, both signatures | A block for each signature |
|---|---|---|
| apt 2.2.4, 2.8.4 (gpgv), 3.0.4 (sqv), `InRelease` | accepted, either order | not possible |
| the same, `Release.gpg` | accepted, either order | apt 3.0.4 reads only the first block |
| dnf 4.7 and 4.14 (Rocky 8 and 9) | accepted, either order | accepted, either order |
| dnf5 5.2.18 (Fedora 42) | **refused, whatever keys it has** | reads only the first block |
| zypper 1.14.94 (Leap 15.6) | accepted, either order | accepted, either order |

A file signed by an unknown key alone was refused by all of them. `rpm
--import` of a file with two keys took both on Fedora 42, Rocky 8 and Rocky 9;
on CentOS 7 it took only the first of one block, and both of two blocks.

## Decision

### Two keys

1. **`signing_key_envs: [CURRENT, NEXT]`** in the `apt` or `rpm` block of a
   hosted repository or group, instead of `signing_key_env`, which keeps its
   meaning. One of `signing_key_env`, `signing_key_envs` and
   `signing_key` (below) is set.
2. **The key that every client has is first.** A new key is appended, and the
   old one is removed later. The issue sketched `[new, old]`; with that order
   dnf5 would refuse the repository until it had the new key, as the table
   shows. For apt, dnf 4 and zypper the order does not matter.
3. **At most two.** A rotation needs no more, and each key is a signature on
   every index. The limit can be raised later.
4. **The same key twice is refused**: the same variable by validation, the
   same key in two variables at start, with both names and the fingerprint.
5. **An expired key of two is left out**, of the signatures and of the served
   keys, with a warning in the log. A rotation that is finished late must not
   stop the server. When no key is left the repository fails at start, as it
   does with one key.
6. **Form.** For apt, `InRelease`, `Release.gpg` and `archive-key.asc` are one
   block each, with both signatures or both keys. For rpm, `repomd.xml.asc`
   and `repomd.xml.key` have a block for each key, in the configured order.
   The armor has its checksum line (see "Found on the way").

### Stored indexes

7. **Nothing stored is signed, so there is no migration.** `hosted_indexes`
   (ADR 0054) shares unsigned indexes; signatures are in the memory of the
   replica that made them. Keys are read at start, and a restart signs again.
8. **Replicas with different keys agree on what they sign.** `Release` and
   `repomd.xml` do not depend on the keys, so a signature from one replica
   fits the file from another. In a rolling restart from `[CURRENT]` to
   `[CURRENT, NEXT]` to `[NEXT]`, neighbouring steps share a key.

### Named keys, for runtime repositories

9. **`signing_keys` in the configuration file**, as ADR 0088 does for upstream
   credentials: each has a `name`, `key_envs` (one or two, as above) and
   `repositories`. A repository of the file or of the runtime names one in
   `apt.signing_key` or `rpm.signing_key`. In a runtime repository the two
   settings that name variables stay refused.
10. **`repositories` is required**, unlike in ADR 0088: exact names, or `"*"`
    alone. A credential without the list is still bound to its hosts; a
    signing key has no such second limit, and whoever may create a repository
    would sign anything with it. The names need not exist yet.
11. **A key that cannot be used** stops the server when a repository of the
    file needs it. A runtime repository that names it is listed with a
    problem and is not served, and a write that names it is refused.
12. **`GET /api/v1/signing-keys`**, for admins, gives names, fingerprints,
    repositories and a problem if there is one. Keys are never in an API
    answer, a log, an error, a bundle or an export. The names of the variables
    are only in the text of a problem.
13. **Which key a repository uses is in its change history.** There is no
    audit event for each signature.

## Alternatives

- **One block with both signatures for rpm too.** dnf5 refuses it.
- **A second file with the new signature.** No client asks for one.
- **Reading the keys again while the server runs**, as ADR 0088 does. The keys
  are environment variables, which do not change in a running process.
  Rotations are rare, and a rolling restart loses no request.
- **Keys kept in the database, set through the API.** A private key would then
  be in backups and within reach of every admin session.

## Consequences

- Clients must still fetch the new key while both sign; nothing does it for
  apt. dnf5 imports a new key only when it has no cached metadata, so Fedora
  clients need a `dnf clean metadata` after the old key is gone. The steps are in docs/operations.md, "Replacing a signing key".
- The previous release refuses a file with the new settings, and does not
  serve a runtime repository that has `signing_key`.
- A key that expires while the server runs stays in the signatures that are
  already made until the next build. Remove a key before it expires.
- A stowhouse rpm proxy in front of such a repository reads the first
  signature only, as dnf5 does. The order rule covers it.

## Not done

- **A signer in a KMS or HSM.** It would need a client for each vendor or a
  signing protocol of our own, against ADR 0006 and ADR 0010, and OpenPGP
  signatures made from raw ones. `pgp.Signers` is where one would go.
- **`terraform.signing_key_env`** stays a single key.

## Found on the way

The library writes a signature without the optional checksum line of the
armor, and GnuPG before 2.4 finds "no valid OpenPGP data" after such a block when its
base64 ends without padding. So the `repomd.xml.asc` of a single RSA 3072 key,
and about one in 500 by an RSA 2048 key, was refused by dnf on EL 8 and EL 9
with `repo_gpgcheck=1`. Every signature now carries the line, also with one
key; it is the only change to what an existing configuration serves.
