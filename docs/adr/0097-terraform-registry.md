# 0097 Terraform and OpenTofu: provider proxy, hosted providers and modules, groups

Date: 2026-12-23
Status: Accepted (issue #377)

## Context

Terraform and OpenTofu download providers, which are programs that run with the
user's credentials, and modules. Both speak the same protocols to a registry,
and a second one to a mirror:

- **Service discovery.** A source address starts with a host name,
  `registry.example.com/acme/web`. The client reads
  `https://<host>/.well-known/terraform.json` for the URLs of the services
  `providers.v1` and `modules.v1`. A `host` block in its settings file replaces
  that document.
- **The provider registry protocol** names for each version and platform a zip,
  its SHA-256, a `SHA256SUMS` list, a signature of the list and the keys that
  may sign it.
- **The network mirror protocol** answers for any registry's providers, below
  `<hostname>/<namespace>/<type>/`, with `index.json` and `<version>.json`. The
  client takes it over https only, from the mirror its settings name.
- **The module registry protocol** answers with a URL in a header, of any kind
  that go-getter knows: a git repository, an S3 bucket, an archive.

What follows was read in the source of Terraform 1.17.3 and OpenTofu 1.13.13
and tried with both. One thing decides much of it: **the clients send a token
with the protocol's requests, and none with the downloads** that those answers
link to.

Stowhouse serves a repository at `/repository/<name>/`, and has one host for
all of them.

## Decision

### Repositories, paths and names

1. **A proxy repository is one registry,** and `upstream.url` is its host. Its
   discovery document says where `providers.v1` is, which must be on the same
   origin. The upstream can be another stowhouse's repository.
2. **Both protocols are served below the repository:** `v1/providers/`,
   `v1/modules/` and the mirror below `<hostname>/`. A proxy mirrors one host
   name, that of `upstream.url` or `terraform.hostname`; every other is 404. A
   hosted repository answers for any host name, so that it can hold approved
   copies of another registry's providers.
3. **No setting is needed at the host's root.** The mirror, and a `host` block
   with the repository's URLs, work without. For source addresses that start
   with stowhouse's own host name and no settings on each machine,
   `server.terraform_repository` names the one repository that the host's
   discovery document leads to. The document has the repository's name in it,
   so it is answered to those who may read the repository; to others it is a
   401 like the repository's own, and without the setting a 404. A list of all
   repositories, or one chosen by a token, would tell more than anybody asked
   for.
4. **Coordinates are `terraform:<namespace>/<type>@<version>`** for a provider
   and `terraform:<namespace>/<name>/<system>@<version>` for a module: the
   number of parts tells them apart. They are in lowercase, as clients
   normalize providers. A version is SemVer without a `v`. The zips of a
   version are its files, one for each platform.

### Proxy

5. **What the registry signed is checked before anything is served.** The list
   of checksums must have a valid signature by a key that the registry names
   for the provider, the list and the registry's answer must state the same
   SHA-256 for the zip, and the zip must have it. A failure is a 502, audited
   as a denial by the built-in rule `terraform:signature` or
   `terraform:digest`. The list, the signature and the keys are passed on
   unchanged, so that a client checks them again and still says "signed by
   HashiCorp". A list or a signature that fails is not kept, so the version is
   served once the registry answers right.
6. **The keys are the registry's word.** The protocol has no other source for
   them, and the clients trust it alike. So the signature protects against a
   changed file host, not against the registry. A registry that names no key is
   accepted, as OpenTofu does; the checksums must still agree. Terraform
   refuses such a provider from a registry, and takes it from a mirror.
7. **Weak keys are refused, renewed ones are not.** The rules are those for apt
   and rpm (ADR 0037): no SHA-1, no DSA, RSA of 2048 bits or more. But a list
   is signed once, years before it is read, and a key whose expiry was moved
   since no longer says that it was valid then. HashiCorp's own key was renewed
   in February 2026, and everything it signed before would have been refused.
   The key's newest statement therefore counts for the time of the signature
   too.
8. **A mirror's answer has `zh:` hashes only,** the SHA-256 of each zip from
   the signed list. An `h1:` hash is of the unpacked files, so it would take a
   download of every platform's zip to answer one request.
9. **`min-age` counts from the first time this repository saw the version.**
   The protocol has no publish time.
10. **Files are on other hosts,** which `upstream.artifact_hosts` must name. A
   URL that is not http or https, has a user name or leads to another host is a
   502 that says so. Nothing is fetched but through the upstream client.
11. **Modules are not proxied.** Most of the public registry's modules are git
   URLs. Fetching those means running git, or an API of each forge, on an
   address that somebody else chose; there is no checksum to hold the result
   against. A module request to a proxy is a 404 that says so. A module that
   matters can be uploaded to a hosted repository.

### Rules

12. **Judged in lists and at the download.** Versions that are refused are not
   listed. The mirror's list of zips, the description of a download and each
   zip are judged again, so a lock file does not get around a rule.
13. **Validation refuses `osv-malicious` and `osv-vulnerability`,** as for
   conda: OSV has no such ecosystem. `licence` finds no data: its `on_unknown`
   decides. `provenance` and `signature` find no evidence and refuse every
   version.

### Hosted

14. **An upload is a `PUT` of a zip or an archive** at the path it is served
   at. Neither client has a command that publishes. A provider's zip must have
   the program at its root. A module must have a `.tf` or `.tofu` file at its
   root, and is one archive for each version. Archives are read to their end
   for paths and links that lead out of them and for their unpacked size;
   nothing is unpacked to disk.
15. **Stowhouse signs hosted providers,** with the key in
   `terraform.signing_key_env`. The list of checksums is made when it is asked
   for, since platforms are uploaded one by one. Without a key the repository
   is a mirror only, and its `v1/providers/.../download` is a 501 that says so
   (clients do not repeat a 501). A group's discovery document has
   `providers.v1` whatever its members have, and passes that 501 on.
16. **A publisher's own `SHA256SUMS` and signature are not taken.** They exist
   only when all platforms do, and would need an upload in several steps.
   `protocols` is not stated either; both clients read that as any version.

### Group

17. **A name comes from one member, with all its versions.** Hosted members
   come first, and a name that one holds or has claimed, or that
   `group.exclusive` matches, never comes from a proxy (ADR 0019). Nothing is
   merged: two registries' `acme/web` are different programs. So the first
   proxy that has a name answers for it alone, also with a 404 for a version
   it lacks and with a 502 for one that fails its check. One that does not
   answer may have the name, so its failure is the answer as well: below
   `v1/providers/`, a name that only a later proxy has fails with it. The
   mirror's paths name the registry, so there another one's failure does not
   matter.
18. **A mirror's zips are linked below the host name,** not below
   `v1/providers/`, so that a group of two registries' proxies finds the right
   one of two providers of one name.

### Downloads without credentials

19. **Links carry a permission of their own,** with
   `auth.download_links.key_file`. An answer to a client that sent a token
   links to each file with a query parameter: an HMAC-SHA256 over the
   repository, the path, who asked and when it ends. It is good for ten
   minutes, for that file, for reading. The download is authorized, judged and
   audited as the one who asked. The key is a file, the same for every replica.
20. **Off by default.** Without it, a repository that is not read anonymously
   works only for Terraform's network mirror and modules, with the token in
   `~/.netrc` as well. A signature is something to steal, if for a short time,
   so turning it on is a decision.
21. Access logs have no query strings. A reverse proxy's may.

## Consequences

- No migration, no new dependency.
- Tried with the real clients: `init` through the mirror, by the host's
  discovery document and with a `host` block; modules; `providers lock`; a
  refused version, a changed zip and a wrong token fail. With the real provider
  `null` 3.2.4 from `releases.hashicorp.com`, behind a stand-in for the
  registry, `apply` ran it and Terraform reported it as signed by HashiCorp.
- A client shows the status of a refusal and not the reason. The audit log and
  `stowhouse policy explain` have it.
- A link outlives a token that is revoked meanwhile, by ten minutes at most.
- A zip uploaded between a client's requests for the list and for its signature
  makes them differ. That client fails once.
- A module's URL is a relative one, which needs a client that resolves it; both
  do.
- A release without this format refuses a file with `format: terraform`.
- Migration from other servers does not know the format yet.

## Alternatives rejected

- **A host name for each repository.** It would need DNS, certificates and
  virtual hosts for what a setting on the client, or one repository for the
  host, does.
- **Signing proxied lists again with stowhouse's key.** The client would no
  longer see who made the provider.
- **Tokens in the links.** They would be in every log on the way, and good for
  everything.
- **Links that are remembered in the database.** A row for each file of each
  answer, to be read on another replica, for what a signature does.
- **Proxying modules that are https archives.** It would work for few, and a
  build fails on the first that is not.
