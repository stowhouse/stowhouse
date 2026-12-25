# Moving from Nexus or Artifactory

This page moves an installation from Sonatype Nexus Repository 3 or JFrog
Artifactory to stowhouse without a day on which nothing can be built:

1. [Run beside the old server](#1-run-beside-the-old-server): stowhouse
   proxies it, and what your builds use is promoted out of the cache.
2. [Copy definitions and content](#2-copy-definitions-and-content) with
   `stowhouse migrate`, as often as you like.
3. [Cut over](#3-cut-over).

Each stage is useful alone, and the old server is only ever read. Design:
[ADR 0074](adr/0074-migration-from-nexus-and-artifactory.md).

> **Not checked against a live server.** The shapes of the two REST APIs are
> those of the vendors' documentation and general knowledge. The tests run
> against fake servers written from the same sources. Start with a plan and
> one small repository, and report what differs in your version.

## Before you start

- Run stowhouse with its own Postgres and blob storage
  ([operations.md](operations.md)). The blob storage must have room for the
  hosted content of the old server; the plan of stage 2 says how much.
- Turn on `runtime_repositories.enabled` if repositories should be created
  for you. Otherwise the tool writes them out for the configuration file,
  which defines repositories when `file_definitions_enabled` is true. Stage 1
  needs that too.
- Take an administrator's account of the old server. A lesser one works, but
  does not see the settings of its repositories: which members a group has
  and which upstreams need a login.
- Decide who may publish. Passwords cannot be carried over, see
  [Users and permissions](#users-and-permissions).

## 1. Run beside the old server

Declare the old server's repositories as upstreams, in the file, because
they need credentials and usually have a private address:

```yaml
repositories:
  - name: npm-old-proxy
    format: npm
    type: proxy
    upstream:
      url: "https://nexus.example.com/repository/npm-all"
      # Artifactory: https://example.jfrog.io/artifactory/api/npm/npm-all
      credentials: {username_env: OLD_SERVER_USER, password_env: OLD_SERVER_PASSWORD}
    policy: [osv-malicious]          # a rule of policy.rules
  - name: npm-prod
    format: npm
    type: hosted
    hosted: {deployment: read_only}  # only promotion fills it
```

`url` is where the old server serves the format to its own clients:

| Format | Nexus | Artifactory |
|---|---|---|
| npm | `/repository/<repo>` | `/artifactory/api/npm/<repo>` |
| pypi | `/repository/<repo>` | `/artifactory/api/pypi/<repo>` |
| maven | `/repository/<repo>` | `/artifactory/<repo>` |
| go | `/repository/<repo>` | `/artifactory/api/go/<repo>` |
| oci | the origin of the repository's Docker connector | the repository's own registry host |

- **Give the proxy a name the migrated repository will not have**
  (`npm-old-proxy`, not `npm-local`). `stowhouse migrate` never turns one
  repository into another, and skips a name that is taken by another type.
- An upstream with credentials must be https.
- A PyPI upstream must answer in the JSON form of the simple API (PEP 691).
  Older servers have only HTML, and the proxy answers 502 for them. Check
  with

  ```sh
  curl -fsS -o /dev/null -w '%{content_type}\n' -H 'Accept: application/vnd.pypi.simple.v1+json' \
    https://nexus.example.com/repository/pypi-all/simple/requests/
  ```

  which must print `application/vnd.pypi.simple.v1+json`. If it does not,
  leave PyPI to stage 2.
- Policy applies at once. Set `policy.dry_run: true` first to see what your
  rules would refuse ([Dogfooding in dry-run](operations.md#dogfooding-in-dry-run)).

Point one team's clients at `https://stowhouse.example.com/repository/npm-old-proxy/`
and build. What they pull is cached and can be promoted, judged by the rules
of both repositories ([Promotion](operations.md#promotion)):

```sh
printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H @- -H 'Content-Type: application/json' \
  -d '{"from":"npm-old-proxy","to":"npm-prod","package":"@acme/lib","version":"1.4.0","dist_tags":true}' \
  https://stowhouse.example.com/api/v1/promotions
```

Promotion out of a cache works for npm, PyPI, Maven, apt, rpm, helm, nuget, conda and oci,
not for go, cargo and generic. It takes only what was pulled, which is the
point: the versions you use move first, and what nobody asks for stays
behind. A repository you want in full goes through stage 2.

## 2. Copy definitions and content

`stowhouse migrate` connects to the old server and, like `stowhouse import`,
straight to stowhouse's database and blob store. Run it where both can be
reached, with the server's configuration file, environment and version: like
every command it brings the database schema to its own version. The servers
keep running and serve new repositories within
`runtime_repositories.poll_interval`.

### Plan

```sh
export NEXUS_USER=migrator
read -rs NEXUS_PASSWORD && export NEXUS_PASSWORD

stowhouse migrate nexus -config stowhouse.yaml -url https://nexus.example.com \
  -user-env NEXUS_USER -password-env NEXUS_PASSWORD \
  -report plan.ndjson -repositories-out repositories.yaml
```

For Artifactory the URL ends in the context path:

```sh
stowhouse migrate artifactory -config stowhouse.yaml -url https://example.jfrog.io/artifactory \
  -token-env ARTIFACTORY_TOKEN
```

Without `-apply` nothing is written. The plan lists every repository of the
old server, with one of these words:

| | |
|---|---|
| `create` | a runtime repository would be created |
| `exists` | stowhouse has a repository of this name, type and format: it is used as it is, and differences are noted |
| `file` | it can only be defined in the configuration file, and why: take it from `-repositories-out` |
| `skip` | it is not migrated, and why |

and for hosted repositories what they hold: files already here, files to
copy and their size, conflicts, and files that have no place here. Add
`-definitions` to leave the content out: listing it takes one request per
thousand files from Artifactory and one per page of components from Nexus.

The plan compares names and checksums. It does not download anything, so it
cannot say which versions your policy would refuse, whether an archive is
readable, or whether npm dist-tags differ.

### What maps

| Nexus | Artifactory | stowhouse | Definitions | Content |
|---|---|---|---|---|
| npm | npm | npm | all | versions, deprecations, dist-tags |
| pypi | pypi | pypi | all | wheels, `.tar.gz` and `.zip` sdists |
| maven2 | maven, gradle | maven | all | releases and snapshots |
| go | go | go | proxy, hosted | module zips |
| cargo | cargo | cargo | proxy, hosted | crates, yanked state |
| helm | helm | helm | all | charts and provenance files |
| conda | conda | conda | all | `.conda` and `.tar.bz2` packages |
| docker | docker, oci, helmoci | oci | all | tagged and untagged manifests with their layers |
| raw | generic | generic | all | files |
| apt | debian | apt | hosted and group in the file | binary `.deb` packages |
| yum | rpm, yum | rpm | hosted and group in the file | `.rpm` packages |
| nuget | nuget | | not yet | not yet |

Every other format is reported as `skip`, never left out silently.

- **Names** are lowercased. Use `-map SRC=DST` for one that is not a
  repository name here, or that is taken.
- **Groups** are flattened: a group in a group is replaced by its members. A
  group is skipped when one of its members is not migrated. Without it, a
  name that only that member has would be asked of the public registry behind
  a proxy member ([dependency confusion](operations.md#group-repositories)).
  Migrate the member, or define the group yourself.
- **Proxies that log in** need the names of the variables that will hold the
  credentials in the server's environment, because the old server does not
  return its passwords:
  `-proxy-credentials npm-partner=PARTNER_USER:PARTNER_PASSWORD`, or
  `=PARTNER_TOKEN` for a bearer token. A runtime repository may use only
  variables listed in `runtime_repositories.credential_env`
  ([Private upstreams](operations.md#private-upstreams-for-runtime-repositories)),
  and they must be set where you run the command. Otherwise the
  repository is left to the file.
- **apt and rpm proxies** are skipped: they verify the signatures of their
  upstream, and the old server does not say with which key. Define them by
  hand ([apt](operations.md#apt-repositories), [rpm](operations.md#rpm-repositories)).
- **Hosted apt and rpm** sign their indexes with a key you supply. Take the
  definition from `-repositories-out`, put an armored OpenPGP secret key in
  the variable it names, correct `apt.distributions`, restart, and run
  again. Clients must trust the new key.
- **Alpine (apk) repositories** are not mapped: define them by hand
  ([Alpine](operations.md#alpine-apk-repositories)).
- **Ansible repositories** of Artifactory are mapped to
  [`format: ansible`](operations.md#ansible-galaxy-collections): a local
  repository's tarballs named `<namespace>-<name>-<version>.tar.gz` are
  copied, whatever directory they are in, and checked against their
  `MANIFEST.json`. Nexus has no such format.
- **R repositories** (`r` in Nexus, `cran` in Artifactory) are mapped to
  [`format: cran`](operations.md#r-package-repositories-cran): a hosted
  repository's package files are copied to the path they have in the layout
  of CRAN, those below `src/contrib/Archive` beside the current ones, and
  checked against their `DESCRIPTION`. `PACKAGES` is written anew.
- **Hex repositories** (`hex` in Artifactory) are mapped to
  [`format: hex`](operations.md#hex-repositories): a hosted repository's
  `<name>-<version>.tar` files are copied to `tarballs/` and checked against
  their `metadata.config`; the registry is written and signed anew, and a
  retirement, which is in the source's registry, is not moved. The mapped
  repository needs a `hex.signing_key`, and a proxy of anything but
  repo.hex.pm its upstream's public key, before the configuration loads.
  How Artifactory lays the files out was not checked against a server.
- **Pub and Swift repositories** of Artifactory are reported as not migrated:
  define them by hand ([Pub](operations.md#pub-repositories-dart-and-flutter),
  [Swift](operations.md#swift-package-registries)) and publish the packages
  again. Nexus has neither format.
- **Settings without a counterpart** (routing rules, include and exclude
  patterns, cleanup policies, version policies) are noted for each
  repository. See [Limiting what a proxy
  serves](operations.md#limiting-what-a-proxy-serves) and
  [Retention policies](operations.md#retention-policies).

### Apply

```sh
stowhouse migrate nexus -config stowhouse.yaml -url https://nexus.example.com \
  -user-env NEXUS_USER -password-env NEXUS_PASSWORD \
  -repos npm-internal,pypi-internal -apply -report applied.ndjson
```

Start with one or two repositories. Then leave `-repos` out.

- **Stop and repeat at will.** A run that is interrupted keeps what it
  wrote. The next one finds it by checksum and copies the rest. The old
  server's 429 and 5xx answers are retried with growing waits; if it stays
  away the run stops.
- **Checked content.** A file is stored only when it has the size and the
  checksums the old server states. One with no checksum but an MD5 is
  refused.
- **Times and people.** Versions keep the publish time the old server
  states, so `min-age` and retention see their real age. The publisher reads
  `migrate:nexus/<account>`.
- **Policy, quota and names** apply as for a bundle import: the target's
  `promote` and `publish` rules judge every version, quotas are kept, and a
  package's name is claimed. `-skip-publish-policy` and `-ignore-quota` turn
  the first two off, and the run's `import` event in the audit log says so. A signature rule judges an
  image when it arrives, which may be before its signature: run again, or
  skip the policy for that run.
- **Nothing is overwritten.** Where stowhouse holds other content the file is
  a `conflict` and stays. `-on-conflict replace` takes the old server's
  instead. That includes tags: an image tag or dist-tag that has moved on the
  old server since the last run is a conflict without it.
- **One at a time.** An import or another migration that is running makes the
  command exit with status 3.
- **Exit status** 0 means everything that could be migrated was. 1 means a
  file failed, conflicted or was refused, or the run stopped. Formats and
  files that are not supported do not count.

`-report` has one JSON line per file: `repo`, `path`, `status` (`copied`,
`held`, `planned`, `conflict`, `refused`, `failed`, `unsupported`) and
`reason`.

```sh
jq -r 'select(.status=="failed" or .status=="refused") | [.repo,.path,.reason] | @tsv' applied.ndjson
```

### Credentials and redirects

The source's credentials come from the environment or from a file of one line
`USER:PASSWORD` (`-credentials-file`), never from an argument. They are sent
to the scheme, host and port of `-url` and nowhere else, and are in no log
or report. Over plain http they are sent only to this machine, unless
`-allow-plain-http` is given.

A cloud Artifactory or a Nexus on object storage may answer a download with a
redirect to another host. The run then stops and names it. Allow it with
`-allow-redirect-host HOST`; it is asked without credentials.

A server with a certificate of your own CA: set `SSL_CERT_FILE` to a bundle
that holds it.

### What is not carried over

- Metadata of the old server's own: Artifactory properties and build info,
  Nexus tags, download counts, staging and release bundles. A Build Info
  document saved from the old server can be recorded afterwards, one at a
  time, with `stowhouse build import` (see
  [What a build used and where it ran](operations.md#what-a-build-used-and-where-it-ran)).
- Files a hosted repository here makes itself (`maven-metadata.xml`,
  checksum files, `index.yaml`, `repodata/`, `dists/`). They are counted as
  generated.
- PyPI eggs and `.asc` files, Debian source packages, and image layers no
  manifest names.
- Images with a Docker schema 1 manifest, or with a platform or layer the old
  server no longer has. They count as failed.
- Raw files whose path stowhouse refuses, for example one with a space.
- The distribution and component of a `.deb`: every package goes to the
  first distribution and component of the target.
- A deprecation or yank after a version was copied: a repeated run leaves
  versions it finds as they are.
- The `registry` of a crate's dependencies, which still names the old server.
- The content of proxies: it is fetched again from upstream when asked for,
  or promoted in stage 1. If an upstream no longer has a version, fetch it
  through stage 1 while the old server still does.

## 3. Cut over

1. **Freeze the old server.** Set its hosted repositories to refuse
   deployments (Nexus: deployment policy *Read-only*; Artifactory: take the
   deploy permission away).
2. **Run the migration a last time**, with `-on-conflict replace` so that
   tags that moved meanwhile follow. Do this only while nobody publishes to
   the same repositories in stowhouse: it replaces what differs.
3. **Look at the report** until exit status is 0 or what is left is
   understood.
4. **Take a backup** of stowhouse ([Backup and
   restore](operations.md#backup-and-restore)).
5. **Move the clients.** A Nexus client keeps its path when only the host
   changes: both serve `/repository/<name>/`. Images are
   `<host>/<repository>/<image>` here, without a port per repository.
   Artifactory's `/artifactory/api/<format>/<name>/` has no counterpart, so
   change the URL. [Client configuration](operations.md#client-configuration)
   has the settings of each client. Lockfiles that hold absolute URLs of the
   old server (npm's `resolved`, `uv.lock`) must be written again.
6. **Keep the old server, read only,** until a release cycle has passed
   without a request in its log. Then remove the stage 1 proxies, whose
   upstream it is, and revoke the migration's account.

To go back, point the clients at the old server again: it was never written
to. What was published to stowhouse since is only there.

## Users and permissions

Neither server returns password hashes, and permissions there and roles here
do not mean the same. The tool therefore creates no account and grants
nothing. It lists what there is, with the closest role:

```sh
stowhouse migrate nexus -people -url https://nexus.example.com \
  -user-env NEXUS_USER -password-env NEXUS_PASSWORD
```

```text
user "ci" ("default"): "npm-internal": publisher (["ADD" "EDIT" "READ"])
```

Use it to give people roles through your identity provider or `stowhouse
admin` ([Authentication](operations.md#authentication), [Roles per
repository](operations.md#roles-per-repository)), and to replace service
accounts by [workload identity](operations.md#workload-identity) or robot
tokens. A role allows no less than the actions listed and may allow more:
check `maintainer`, which may delete. Privileges by content selector and
Artifactory's include patterns are not shown.
