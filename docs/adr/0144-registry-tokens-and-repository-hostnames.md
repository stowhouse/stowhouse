# 0144 Registry tokens and hostnames that name an OCI repository

Date: 2026-12-25
Status: Accepted. Extends ADR 0021 and ADR 0023. Leaves ADR 0137's exclusion of
oci repositories from the trash as it is, and says why.

## Context

Stowhouse's registry asked for credentials with a Basic challenge only (ADR 0023).
Every client we test sends Basic, but three things were missing for people who
come from another registry:

- **The token flow.** Most registries answer 401 with a Bearer challenge that
  names a token endpoint, and the client fetches a short token for the scopes it
  needs. Some tools and platform integrations are written against that flow, and
  with it the credential a client holds crosses the wire once per token instead of
  with every layer request.
- **Image names without the repository.** An image is
  `<host>/<repository>/<image>`. Installations that move from a registry of their
  own have references of the form `registry.example.com/team/app` in manifests and
  pipelines, and want a hostname to stand for one repository.
- **A trash for images.** ADR 0137 left oci repositories out.

## Decision

### Registry tokens

1. **Off by default; on with a key.** `oci.token_auth.key_file` holds at least 32
   random bytes, the same on every replica, read at startup, as the keys of
   `auth.token_exchange` and `auth.download_links` are. With it `GET /v2/token` is
   served and registry tokens are accepted under `/v2/`. Without it there is no
   endpoint and nothing changes. It is a key of its own: a token signed for one
   purpose is never valid for another.

2. **Which challenge a 401 carries is a second setting**, `oci.token_auth.challenge`:
   `basic` (the default, as before), `bearer`, or `both` (Bearer first, then Basic).
   The key alone therefore changes no answer a client sees. That gives a rollout
   in two restarts: the key on every replica first, then the challenge; a replica
   that challenges for tokens another cannot verify does not occur. Basic
   credentials are accepted in every mode, as they were.

3. **The endpoint is `GET /v2/token`**, as the distribution token specification
   describes: `scope` parameters (`repository:<name>:<actions>`,
   `registry:catalog:*`), credentials as Basic or none, and the answer
   `{"token", "access_token", "expires_in", "issued_at"}`. `service` and `account`
   are accepted and not used. Bad credentials are 401 and count against the
   failure limit as any other failed authentication. More than 32 scopes, or scopes
   that do not fit a token of 4 KiB, are 400.
   - **The OAuth2 form (`POST`) is not served, and no refresh token is issued.** A
     refresh token is a second long-lived credential that the client stores; it
     would have to be revocable, bound to its parent and stored, and would buy
     nothing: every client that asks with `POST` falls back to `GET` on a 404,
     which is what it gets, and presents the credential it already holds.

4. **What a token is good for is the intersection of the scopes asked for and what
   the credential may do when it asks.** Each action of each scope is asked of
   `auth.Authorize` with the image name as the path, exactly as the repository's
   guard and handler ask it. So token scopes, repository lists, path patterns,
   groups, custom roles and scoped bindings (ADR 0139), a proxy's and a group's
   rules and anonymous-read settings decide, with no second copy of them. A scope
   the credential may not have is left out of the token, not refused: the client
   then gets `insufficient_scope` where it uses it, as the specification has it.
   The scope names are `pull` (read), `push` (write) and `delete`; `*` asks for all
   three.

5. **A token is a reference to its parent, checked at every use.** The token names
   the credential it was issued for: the digest of a configured, robot or personal
   token, the ID of an agent run (ADR 0134), or the federation rule and subject of
   a workload identity. Each request that presents it
   1. verifies the MAC and the expiry,
   2. resolves the parent as it is now, through the same lookup a request with the
      parent itself goes through, including its allowed source addresses, and
   3. is held to the token's scopes at the `/v2/` gate, and then
   4. proceeds as a request of the parent, so the repository's guard and handler
      authorize it once more against the parent's current rights.

   A token is therefore never broader than its parent (step 4), never outlives it
   (the lifetime is cut to the parent's expiry at issue, and step 2 fails once it
   is revoked, expired, suspended or its run ended), and loses at once what its
   owner loses. The audit log and the access log name the parent.

6. **The lifetime is short anyway**: `oci.token_auth.token_lifetime`, 5m by
   default, 1m to 1h. Rechecking and a short lifetime are both kept because each
   covers what the other cannot. Rechecking covers revocation, which a lifetime
   only bounds. The lifetime covers what the recheck cannot see: a platform JWT
   cannot be verified again without the JWT, so a token issued for one is good
   until its own expiry or the JWT's, whichever is first, as long as the
   federation rule is unchanged (a changed or removed rule ends it at once); and
   a token that leaks from a log or a process list is useless minutes later.
   The recheck costs what a request with the parent costs: a lookup that is
   cached as the parent's is.

7. **Anonymous tokens.** A request without credentials gets a token for what
   anonymous may read: repositories with `anonymous_read`, or everything readable
   with `auth.anonymous_read`. It carries no `push` and no `delete`. Where
   nothing is open the token has no access, and its use is `insufficient_scope`.
   A wrong password is not treated as none: it is 401.

8. **Tokens are accepted under `/v2/` only.** `/repository/`, the admin API, the
   UI, `/auth/workload-token` and the token endpoint itself refuse one as an
   unknown credential. A token can therefore not mint tokens.

9. **Challenges name what is needed.** With `bearer` or `both`, a 401 from a route
   below an image carries `scope="repository:<name>:pull"` for a read,
   `pull,push` for a write and `delete` for a delete; the catalog
   `registry:catalog:*`; `GET /v2/` none. A token that lacks the scope gets
   `error="insufficient_scope"`, an expired or damaged one
   `error="invalid_token"`. An expired token does not count as a failed
   authentication (clients present one routinely); one whose MAC is wrong does.
   With every oci repository open to anonymous reads `GET /v2/` is 200 as before,
   and carries the challenge so that clients that read it there know the realm.

10. **Cross-repository mounts** need `pull` on the source in the same token, which
    is what clients ask for (`repository:<source>:pull` beside the target's
    scope). Without it the mount parameters are dropped and an upload session is
    opened, which is the registry's answer to a source the principal may not read.

11. **Key rotation.** `oci.token_auth.previous_key_file` is accepted for
    verification and never signs. Put the old key there, the new one in `key_file`,
    restart every replica, and remove the old one after `token_lifetime`.

12. **Referrers and tag listings** are reads of the image (`pull`). The catalog
    needs `registry:catalog:*`, which every credential gets: the catalog itself
    lists only what the parent may pull (ADR 0079).

### Hostnames that name a repository

13. **`oci.hosts` maps a hostname to an oci repository**, off by default:

    ```yaml
    oci:
      hosts:
        - {host: images.example.com, repository: images}
        - {host: "*.registry.example.com"}   # team.registry.example.com is repository "team"
    ```

    An entry is an exact hostname with its repository, or one wildcard whose first
    label is the repository's name. At most one wildcard, of one label; an exact
    name wins over it. On such a host `/v2/<image>/...` is the repository's
    `/v2/<repository>/<image>/...`. The path form keeps working on the host of
    `server.base_url`, and nothing but `/v2/` is changed on a mapped host. A
    wildcard label that names no oci repository is `NAME_UNKNOWN`. A hostname may
    not be, and a wildcard may not cover, the host of `server.base_url`.

14. **Which host a request is for** is the `Host` header, or `X-Forwarded-Host`
    when the peer is in `server.trusted_proxies`: the rule every other use of the
    public host follows. No new trust is added. A forwarded host from any other
    peer is ignored.

15. **What follows from the mapping**, each tested:
    - `Location` of upload sessions, manifests and mounts, and `Link` of paged
      listings, are written without the repository on a mapped host.
    - The token realm is on the mapped host (`https://images.example.com/v2/token`),
      so a client is never sent to a host it has no credentials for. Scopes name
      the image as the client names it. The token itself holds the repository and
      the image, so a token issued on one host means the same on another, and a
      token for `images.example.com` reads nothing of another repository.
    - The catalog of a mapped host lists that repository's images, without the
      prefix.
    - A mount's `from` names an image of the same repository. Mounting from
      another stowhouse repository is not expressible on a mapped host; the path
      form does it.
    - Groups and proxies are mapped as hosted repositories are: the mapping is
      made before the repository's handler is chosen. A group is tested, a proxy
      is not.
    - Signed-URL redirects (ADR 0126) point at the object store and are unchanged.
    - The client set-up snippets of the UI and the API show the hostname when one
      names the repository, and say that the path form names the same images.
      Sandbox profiles (ADR 0136) keep the path form.

16. **TLS and the reverse proxy are the operator's.** The certificate must cover
    the hostnames (a wildcard certificate for a wildcard entry), and the proxy or
    ingress must route them to stowhouse and pass `Host`, or set
    `X-Forwarded-Host` and be a trusted proxy.

17. **No port per repository.** Nexus offers a connector port for each docker
    repository. A port needs a listener, a Service or ingress entry and a firewall
    rule each, cannot be told apart behind one TLS-terminating proxy without more
    configuration there, and an image reference with a port is no shorter than one
    with a path. A hostname needs a DNS record and a certificate name, which
    ingress controllers and wildcard certificates handle already. Hostnames cover
    the need; ports are not built.

### The trash and oci repositories

18. **Not built. ADR 0137's exclusion stands**, and `trash.enabled: true` on an oci
    repository is still refused at validation. The reasons, as far as the code
    shows them:
    - **A deleted manifest is not restorable from its own rows.** A trash entry
      holds one version and its files and a restore writes them back. A manifest
      is valid only while every blob it names is linked under the image and every
      child manifest of an index is held there; `PutOCIManifest` enforces that.
      Deleting a manifest leaves those links and children. From then on nothing
      references them, and retention deletes the blob links ("no remaining
      manifest references it"), the index's children and the manifests whose
      subject it was (`untagged_after`), each as a unit of its own, and a client
      may delete a blob link itself. An entry would then name content that is no
      longer in the image.
    - **Keeping the closure means one of two things.** Either the entry holds and
      re-creates everything the manifest reaches (links with their sizes and
      times, children, referrers), and since layers and children are shared
      between the manifests of an image, two entries hold the same rows and a
      restore of one writes rows that belong to another, with rules for that still
      to be found. Or retention and blob deletes leave alone what an entry names,
      and then the live delete and planning paths read the trash, which is what
      decision 1 of ADR 0137 exists to avoid.
    - **An untag deletes no content.** Its entry would be a name and a digest, and
      restorable only until the manifest goes, which happens in another entry with
      another cause. "Restore the image I untagged" becomes two entries in the
      right order.
    - **`immutable_tags`.** A tag in the trash reserves nothing (ADR 0137, decision
      8). If it is pushed again, a restore must skip it, and the restored manifest
      is untagged. `untagged_after` then counts from the manifest's creation, since
      a manifest has no arrival time as a hosted version has (`imported_at`), and
      the next retention run deletes what was just restored unless a column and
      its handling are added.
    - **The blob garbage collection is not the obstacle.** `trash_blobs.digest`
      would keep the bytes as it does for the other formats. What is missing is
      the rows that make the bytes an image.

    What exists for images instead is unchanged: `immutable_tags`, the 409 for a
    manifest or blob still referenced, retention's dry runs and brake, and
    `gc.sweep_delay` (168h by default), within which a deleted image can be
    pushed again without uploading a layer.

## What was deliberately not built

- **The OAuth2 `POST` token endpoint and refresh tokens** (decision 3).
- **Tokens signed with a key pair, and a JWKS document.** The registry and the
  token endpoint are one program holding one key; nobody else verifies the token.
- **A token endpoint for other registries**, or accepting another issuer's tokens.
- **A revocation list of registry tokens.** Revoke the parent.
- **Removing Basic.** No mode refuses Basic credentials.
- **A port per repository** (decision 17), and mapping by path prefix or header.
- **More than one wildcard, wildcards of more than one label, or a wildcard with a
  name pattern.**
- **Hostnames for formats other than oci.** Their clients take a URL with a path.
- **Certificates.** Stowhouse issues none for the hostnames.
- **A trash for oci repositories** (decision 18).

## Alternatives

- **A token that carries its rights and is not checked against its parent.** This
  is what most registries do, and it makes revocation wait for the expiry. With
  the parent resolved from a cache the recheck is cheap, and ADR 0134 and the
  token exchange set the precedent that a derived credential ends with its parent.
- **Storing registry tokens in the database** (as agent runs are). A row for every
  pull of every client, to learn what the parent's row says already.
- **Reusing the token-exchange key.** One key for two purposes makes each token's
  validity depend on the other format's parsing.
- **Switching the challenge to Bearer as soon as a key is set.** A replica without
  the key would refuse what another issued during the rollout.
- **Redirecting a mapped host to the path form.** Clients do not follow redirects
  for pushes with credentials, and the reference in the manifest would be wrong.

## Consequences

- With `bearer`, a pull costs one more request for every token, at most one each
  `token_lifetime` per scope set and client.
- A client that keeps one token for a long push must fetch another when it
  expires; clients do on `invalid_token`. An upload session is not bound to the
  token that opened it.
- With `bearer` alone, a client that knows Basic only would not log in. None of
  the clients below is one; `both` exists for the case.
- The key is a secret of the same weight as a token that may do everything any
  parent may: who holds it can mint a token for any parent whose digest or run ID
  they know. It never grants more than that parent has, and nothing for a parent
  that is revoked.
- A mapped hostname is another origin for `/v2/` only. The UI, the API and the
  other formats answer on it as on any host that reaches stowhouse.

### Clients

| Client | Checked | How |
|---|---|---|
| crane 0.22.1 (go-containerregistry, which ko, cosign, kaniko and the kubelet credential providers build on) | Token flow with `bearer` and `both`: push, pull, copy with a mount, tag listing, catalog, anonymous pull, refusals; the same by hostname | `e2e.TestOCITokenFlow` |
| containerd's registry client 2.x (`core/remotes/docker`, which docker with the containerd image store, BuildKit, nerdctl and the kubelet pull through), as a library | Token flow with `bearer` and `both`: push and pull of a two-platform image by tag and digest, and a limited token's refusals | `e2e.TestOCITokenFlowContainerd` |
| The docker daemon and CLI | Not run: there is no daemon where this was built. `docker login` asks the endpoint with `GET` and Basic, or with `POST` first and `GET` on a 404; both requests are in the HTTP tests | `server.TestOCITokenLogin` |
| podman, skopeo, buildah (containers/image) | Not run. They read the challenge of `GET /v2/`, which carries it also when that answer is 200 | `server.TestOCITokenAnonymous`, `server.TestOCIChallengeModes` |
| oras, helm, notation | Not run with the token flow; they run with Basic in the existing suites, which `both` and `basic` keep | |

Test docker by hand before a release, as the registry section of the operations
guide already says for Basic.

| Predicate | Test |
|---|---|
| 401, token, pull and push over HTTP; the audit names the parent | `server.TestOCITokenFlow` |
| `docker login`'s request; bad credentials are 401; `POST` is 404; scopes that do not fit one token are refused | `server.TestOCITokenLogin`, `auth.TestRegistryTokenTooManyScopes` |
| A token holds the requested scopes cut to what the parent may do: path patterns, read-only tokens, groups, catalog; `insufficient_scope` names the scope | `server.TestOCITokenScopes` |
| Expired, tampered, signed with another key, presented outside `/v2/`, parent revoked | `server.TestOCITokenRefused`, `auth.TestRegistryTokenForged`, `auth.TestRegistryTokenOnlyUnderV2`, `auth.TestRegistryTokenExpiredIsNoFailure` |
| The token follows its parent: a robot's revocation and narrowed rights, a run's end, a workload rule's change | `auth.TestRegistryTokenFollowsRobot`, `auth.TestRegistryTokenFollowsRun`, `auth.TestRegistryTokenOfWorkload` |
| Never longer than the parent; the previous key verifies and does not sign; off without a key | `auth.TestRegistryToken`, `auth.TestRegistryTokenKeyRotation`, `auth.TestRegistryTokenOff` |
| Anonymous pull of an open repository, refusal elsewhere and of every push | `server.TestOCITokenAnonymous`, `auth.TestRegistryTokenAnonymous` |
| A mount needs both scopes; without the source's it uploads | `server.TestOCITokenMount` |
| `basic`, `bearer` and `both`; Basic credentials in each | `server.TestOCIChallengeModes` |
| A hostname and a wildcard name a repository: pulls, a push, `Location` and `Link`, mounts, catalog, unknown label; the path form still works | `server.TestOCIHosts`, `server.TestOCIWriterHeaders` |
| Realm, scopes and tokens by hostname; a token of one host reads no other repository | `server.TestOCIHostsTokenFlow` |
| `X-Forwarded-Host` names a repository only from a trusted proxy | `server.TestOCIHostsForwarded` |
| The settings and their refusals | `config.TestOCIRegistryDefaults`, `config.TestOCIRegistryValidation`, `config.TestOCIHosts` |
| The set-up snippets by hostname | `clientconfig.TestSnippetsOnOCIHost` |
| Real clients | `e2e.TestOCITokenFlow`, `e2e.TestOCITokenFlowContainerd` |
