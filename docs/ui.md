# Web UI and admin API

With `ui.enabled`, stowhouse serves a server-rendered web UI under `/ui/`
and a JSON admin API under `/api/v1/` on its main listener (ADR 0015).
People sign in with your OpenID Connect provider (ADR 0016); automation
uses a bearer token with the `admin` scope. With
`runtime_repositories.enabled`, admins can add, edit and remove proxy
repositories ("remotes"), hosted and group repositories, policy rules and
robot tokens at runtime, with no restart, and every replica serves them
within one poll interval (ADR 0014, ADR 0017 to ADR 0020).
Every change is versioned: you can see what it changed and restore it.

Both are off by default. Off, `/ui/` and `/api/v1/` are not mounted and
answer 404.

What you can do:

| | Viewer | Admin |
|---|---|---|
| Overview: repositories, readiness, OSV feed state | yes | yes |
| Repositories: settings (defaults applied), source (`file` or `runtime`), change history | yes | yes |
| Cached packages of a repository, each version with its latest policy decision and reason | yes | yes |
| A package's SBOMs (ADR 0036) on its versions page: format, component count, the file each describes, tool, source; components as JSON | yes | yes |
| SBOMs: coverage by repository (the share of stored versions with at least one SBOM) and every stored SBOM of the repositories you can read, filtered by repository, format and source | yes | yes |
| Component search: the stored versions whose SBOM lists a component, by name (whole, or its start with `*`), version and package URL, in the repositories you can read; versions without an SBOM are not searched | yes | yes |
| Each SBOM's latest vulnerability scans (ADR 0042) in the versions page's Vulnerabilities column: per scanner, findings counted by severity, "none found" or "not scanned yet" (hover for the database version or, for an admin, the last error) | yes | yes |
| How often each version was downloaded and when last (ADR 0081), with the date counting began for one stored before it | yes | yes |
| Known vulnerabilities of proxied versions (`/ui/vulnerabilities/proxied`, ADR 0072): what OSV's records say about the versions the proxies have cached, with CVSS score, known exploitation and EPSS score (ADR 0099) gate status and waiver (ADR 0101), filtered by repository, severity, advisory, package and fix | yes | yes |
| Findings of scanned SBOMs (`/ui/vulnerabilities`): the waiver that accepts one, what a VEX document that counts says about it, and, with one repository chosen, a VEX export (ADR 0101). An admin gets a link to waive a finding | yes | yes |
| Licences (`/ui/licences`, ADR 0089): what versions declare and what SBOMs say of their components, counted by licence and repository, with what the repository's licence rules make of it, and the packages behind each number; filtered by repository, licence, SPDX identifier, status and source, with a CSV export | yes | yes |
| Hosted repositories: deployment policy, upload limit, published packages; groups: members in order and the writable member | yes | yes |
| Policies: every rule with its type, settings, source and the repositories that use it | yes | yes |
| Version history of runtime repositories and rules: each version's settings and its diff | yes | yes |
| Changes: one log of every change to runtime repositories and rules, newest first | yes | yes |
| Audit log, filtered by repository, package, version, principal, agent and run (with `auth.agent_runs`, ADR 0134), dates and decision, with a CSV export of what the filters select (ADR 0077) | yes | yes |
| Refused versions (`/ui/refused`, ADR 0105): what clients asked for and policy refused, by which rules, how often and when last; for each, whether it is still refused and what would let it through. An admin gets a link to the approval or waiver, filled in | yes | yes |
| Search packages across repositories, each with its latest policy decision (ADR 0026) | yes | yes |
| Search stored files by SHA-256 or SHA-1, name, group and version (ADR 0075) | yes | yes |
| Robot tokens: repositories, scopes, path patterns, state (active, expired, revoked), expiry, creator, last use and owner (a viewer sees only the owner's number); never a token or its digest | yes; only their own with `auth.repository_roles` on | yes |
| CLI setup: client configuration to paste for a repository, with a token placeholder | yes | yes |
| Add, edit and delete runtime proxy repositories | no | yes |
| Add, edit and delete runtime hosted and group repositories (JSON mode) | no | yes |
| Add, edit and delete runtime policy rules | no | yes |
| Restore a past version of a runtime repository or rule, also after a delete | no | yes |
| Export runtime repositories and rules as YAML for the file | no | yes |
| Create robot tokens (the token is shown once) and revoke them | no; their own with `auth.repository_roles` on | yes |
| Users (ADR 0062): kind, username or subject, name, email, role, last sign-in, state and the tokens they own; create, change, disable and delete users | no | yes |
| Workload identity rules: settings, source, history | yes | yes |
| Add, edit and delete runtime workload identity rules (JSON mode); download `federation.yaml` | no | yes |
| Hosted content: packages, versions, files, claims, SBOMs and their scans | yes | yes |
| Upload files into a hosted repository (ADR 0084) | no; with the publisher role on it | yes |
| Delete a hosted version or file; release a claimed name | no | yes |
| Promotions log, filtered by repository and package | yes | yes |
| Builds (`/ui/builds`, ADR 0112): what CI builds published, compared with another build, and the builds a version or file came from | yes | yes |
| Releases (`/ui/releases`, ADR 0127): sets of versions promoted together, what became of the versions, where they were promoted, and the signed manifest | yes | yes |
| Storage usage per repository, retention runs and garbage collection runs with their reports | yes | yes |
| Recount usage; start retention and garbage collection runs | no | yes |
| Global settings: the effective configuration outside the repositories, by file key, read-only, secrets redacted | yes | yes |

Repositories and rules in the configuration file are read-only in the UI
and the API; they show `source: file`. For a file rule an admin can
propose an edit, which the UI turns into YAML for the file without
changing anything (see *Edit a file rule* below). Tokens in the configuration file
or the tokens file are not shown at all. Runtime oci repositories
(proxies, hosted repositories and groups) are created like the others.
OSV and other global settings stay in the file: the Global settings page
shows them and changes none. Two API resources have
no page: the replication feed, blob and configuration reads, which are for machines.

A repository or rule taken from another installation (`replication.config`, ADR
0125) is marked `replicated` and is read-only here; change it there.

## Page layout

A rail on the left holds the brand and the navigation; a bar across the
top of the workspace holds a package search box that works from every
page, a **CLI setup** link and the signed-in account. The navigation has five groups:
Inventory (overview, repositories, search, promotions, builds, releases), Security
(policies, approvals, SBOMs), Access (robot tokens, workload identity and, for admins, users and role bindings), History (changes,
audit log) and Storage (usage, retention runs, garbage collection,
export). Each group's heading collapses and expands the group; that is
a `details` element, not script, so every page load shows all groups
open again and the current page's entry is always in view. At phone
width the rail becomes a strip under the bar, with the groups flattened
into one row and no headings.

Every signed-in page ends with a status footer: on the left `Ready` or
`Not ready` with a dot, the time of that check and a link to the
overview; on the right the build, the same line `GET /version` answers.
The readiness is this replica's, the one that rendered the page, from
its latest check: a serving replica checks itself every 10 seconds, so
the footer can be that much behind `/readyz`. What is wrong is listed on
the overview, which runs a fresh check. There is no count of replicas:
replicas do not know each other (ADR 0004); use `stowhouse_ready` per
pod for the cluster's view ([operations.md](operations.md)).

The look follows the Stowhouse design system: cool mist and obsidian
tonal surfaces, cobalt primary actions, IBM Plex Sans and IBM Plex Mono
type, light and dark from `prefers-color-scheme`. The fonts are embedded
in the binary and served from `/ui/static/fonts/` (Latin 1 subsets, WOFF2,
SIL Open Font License 1.1); the browser fetches nothing from another
origin, and text outside the subset is drawn in the system face.

Every page starts with a heading: a breadcrumb trail, the title, an
optional one-sentence lede and the page's actions. A format badge
(`NPM`, `PYPI`, `OCI`, ...) stands before each repository name.

- **Overview** shows this replica's readiness and the time of the check.
  Summary cards show repository counts, default policy mode and OSV feed
  health. The overview lists up to ten repositories, with unavailable ones
  first. Availability and policy mode have separate columns.
- **Repositories** can be filtered by any part of a name, ignoring case.
  The filter is included in the URL so you can bookmark a filtered list.
- **Destructive actions** (deleting a repository, rule, workload identity
  rule or hosted version, revoking a robot token, disabling a user, deleting a role binding, restoring a change) ask
  for confirmation in a popover on the page itself. Each still has its
  own confirmation page, linked from the popover, which works in every
  browser. A deleting retention or garbage collection run is confirmed on
  a page after the start form.
- **Refused versions** (`/ui/refused`) adds up the audit log's refusals by
  version (ADR 0105), filtered by repository, package, rule and start date.
  Versions left out of a listing, which nobody asked for, are shown only when
  chosen. A version's page evaluates it again and links to the new-approval
  form with the repository, package, version and rules, or the one advisory,
  filled in; the reason and the expiry are yours to give. A name for the held
  names queue links there. A maintainer reaches the page for their repository
  from its audit log.
- **Approvals** has two tabs. **Held names** (`/ui/held-names`) lists
  the names dependency-confusion rules held as possible typosquats (ADR
  0032), filtered by state and rule. Admins approve or refuse each one,
  with an optional note. **Policy approvals** (`/ui/approvals`) lists the
  dated exceptions that let named packages past named rules (ADR 0052)
  and the waivers that accept one advisory of a package (ADR 0101),
  filtered by state (active, expired, revoked, all): what each covers,
  the rules it bypasses, its reason, who wrote it and when it expires,
  with a link to its events in the audit log. Admins add one with *New
  approval*, edit or extend one, and revoke one with an optional note; a
  change applies on this replica at once and on the others within the
  poll interval, at most 30 seconds. The approvals of the configuration
  file are listed below, read-only. The new-approval form takes
  `repository`, `ecosystem`, `package`, `version`, `rule` and `advisory` as query
  parameters to prefill it.
- **CLI setup** (`/ui/cli-setup`, also linked from each repository's
  page) shows the client configuration for one repository, ready to
  paste: `.npmrc`; `pip.conf`, uv and `.netrc`; `GOPROXY` (with
  `GOSUMDB` and `GOPRIVATE` when the repository has its own checksum
  database or `private_patterns`); Cargo `config.toml`; Maven
  `settings.xml` with the snapshot profile, and Gradle; `docker login`
  and pull; apt sources and `auth.conf`; a dnf `.repo` file; `helm repo add`; a `nuget.config`; `.condarc`, pixi and `.netrc`; Bundler's mirror and `gem sources`; `.terraformrc`; `composer.json` and `auth.json`; `conan remote add`; `/etc/apk/repositories`, `.netrc` and the signing key; curl for a
  generic repository. Publishing commands appear for a hosted repository
  that is not read-only and for a group whose writable member is one. A
  hosted npm, PyPI or Maven repository's page says that it serves only
  what was published to it. A hosted go repository's page lists it in
  `GOPROXY` with `GONOSUMDB` for its modules, and a hosted cargo
  repository's names it as a registry beside crates.io, not in place of
  it. The base URL is quoted or escaped for each
  place it is pasted into (shell, XML, quoted strings), and Python index
  URLs carry no credentials: the token goes in `.netrc`. The
  blocks are built from `server.base_url` and the repository's name,
  format and type, as in
  [Client configuration](operations.md#client-configuration). No token
  is ever on the page: a block names the `STOWHOUSE_TOKEN` environment
  variable where the client expands one, and `<YOUR_TOKEN>` elsewhere.
  When the repository is open to anonymous reads the page says the
  credential lines can be
  left out for reading. A URL in a block carries the path of
  `server.base_url` exactly as it is configured, empty segments and all,
  since that is what the server and any reverse proxy in front of it
  route on; it is the same prefix the repository's page and the URLs in
  generated metadata use. A credential key, by contrast, is written as
  the client's own URL parser prints it, since that is what the client
  looks the token up under. A shell command never has the token in its
  arguments, where other local users could read it: curl takes the
  header on its input (`printf … | curl -H @-`), `docker login` the
  token (`--password-stdin`), and `uv publish` reads
  `UV_PUBLISH_PASSWORD`. The `.npmrc` credential key is the registry URL
  as npm's own URL parser prints it: the host in lower case, in ASCII
  (punycode) form, an IPv6 address in its shortest form, an IPv4 address
  as four decimal numbers (`127.0.0.1` for `0x7f.1` or `127.1`), and the
  port as a number (so a leading zero is dropped and the scheme's default
  port left out). The path is the configured one: it has no dot segment
  for a parser to resolve, since `server.base_url` is refused with one.
  Where that parser refuses the host (an IPv6 address with a zone, a host
  that ends in a number but is no IPv4 address) the block says that npm
  cannot use the URL. The
  `.netrc` entry for pip and uv names the host in lower case, without its
  port; where a URL parser prints the host another way (a name outside
  ASCII, an IPv4 address not written as four decimal numbers) it gets a
  second line with that form, since pip asks netrc for the host as
  written and uv for the parser's form.
  An OCI repository's host carries the scheme's default port when it has
  no dot and no colon and is not `localhost`, which is the only way
  docker, podman, crane and oras read it as a registry rather than as a
  Docker Hub namespace; login, the image references and the endpoint all
  name that same host. For
  a Go repository with `private_patterns` the block adds them to
  `GOPRIVATE`, and to `GONOPROXY` and `GONOSUMDB` where one is already
  set, since a set one replaces `GOPRIVATE`; an unset one stays unset
  and keeps following it. For a group that takes publishes the page names
  the writable member, which the publishing token must cover too. The
  `.netrc` and Cargo credential blocks say how a backslash or a double
  quote in an imported token is written: with a backslash before it,
  which pip, uv and cargo all read back as the character itself. Each block has a Copy button when script runs;
  without it the text is selectable. The same configuration is served as
  JSON by `GET /api/v1/repositories/{name}/client-config`
  ([Admin API](#admin-api)), and `test/e2e` pastes what that answers into
  real npm, uv, pip, cargo and curl.
- **SBOMs** (`/ui/sboms`) starts with coverage by repository: stored
  versions, how many have at least one SBOM, and a `meter` of the share.
  Below it are the stored SBOMs, newest first, each linking to its
  package's page (the hosted package page in a hosted repository, the
  cached versions page otherwise) and, from the component count, to the
  components as JSON. The filters (repository, format, source) are GET
  parameters, so a filtered view is a link; choosing a repository also
  narrows the coverage table. An SBOM is listed under each repository that
  holds the bytes it describes (ADR 0036).
- **Component search** (`/ui/sboms/components`), from the search box at the
  top of the SBOM page, lists the stored versions whose SBOM contains a
  component, newest SBOM first, by name, version, package URL and
  repository; the search is GET parameters, so it is a link. The page says
  that versions without an SBOM were not searched and links to the
  coverage table. It needs the viewer or admin role: someone with roles on
  single repositories only does not see it.
- **Licences** (`/ui/licences`, under Security) has a row for each licence and
  repository: how many versions declare it, how many SBOM components have it,
  and whether the repository's licence rules allow it. "Allowed as unknown" is
  a licence the rule cannot read and lets through. Each number links to
  **Packages by licence** (`/ui/licences/components`) with the filters that
  select it. Filters are GET parameters, and Export CSV takes them along; no
  script is needed. Someone with roles on single repositories sees those.
- **File search** (`/ui/search/assets`), from the button on the Search page,
  lists the stored files that have a pasted SHA-256 or SHA-1, or a name,
  group, version or custom property (`key=value`), in the order chosen; each
  links to its package's page.
  The search is GET parameters, so it is a link. A result found through a
  group links to the group.
- An empty list says what to do next.

Confirmation popovers use the HTML `popover` attribute. Page transitions use
CSS and respect `prefers-reduced-motion`. Promotions uses a local script
to search the API and populate its repository and package selectors, and
CLI setup one for its Copy buttons.

**Search shortcut.** On any signed-in page, Cmd+K (Apple platforms) or
Ctrl+K (elsewhere) moves focus to the package search box in the top bar
and selects what is in it; Enter searches, and Escape in the empty box
returns focus to where it was (if you left the box another way, Escape
only leaves it). The box shows the key as a hint. This is a
small local script that makes no request: with script off the hint is
absent and the box is the same GET form to `/ui/search`.

## Configuration

```yaml
server:
  # Required with the UI: the redirect URI, the session cookie and the CSRF
  # origin check are built from it, never from a Host header. https, except
  # an http loopback URL for tests.
  base_url: https://stowhouse.example.com

ui:
  enabled: true
  session_ttl: 12h            # absolute session lifetime
  session_idle_timeout: 1h    # ends a session with no request for this long
  # title: Acme packages      # in place of "stowhouse"; see "Title and banner"
  # banner: {text: "Read-only on Saturday 22:00 to 23:00 UTC.", level: warning}
  oidc:
    issuer: https://login.example.com/realms/main   # must equal the ID token's iss exactly
    client_id: stowhouse
    client_secret_env: STOWHOUSE_OIDC_CLIENT_SECRET # the variable's NAME; the secret never goes in the file
    scopes: [openid, profile, email]                # default; must include openid
    groups_claim: groups                            # default; "roles" for Entra app roles
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
  # oidc_providers:           # more identity providers to choose from (ADR 0114); see below
  # saml_providers:           # SAML 2.0 identity providers (ADR 0138); see "SAML"
  # ldap:                     # LDAP or Active Directory accounts (ADR 0087); see below
  # proxy_sign_in:            # people a reverse proxy has authenticated (ADR 0136); see below
  local_users:                # username and password sign-in (ADR 0062); default off
    enabled: false
    max_concurrent_hashes: 2  # argon2id hashes at once per replica, about 19 MiB each
    bootstrap_admin_env: STOWHOUSE_BOOTSTRAP_ADMIN  # the variable's NAME
    mfa:                      # codes of an authenticator app (ADR 0120)
      key_envs: []            # NAMES of one or two variables with a key; without one nobody can enrol
      required_for: none      # none, admins or all
    # password_max_age: 90d   # makes passwords expire (ADR 0122); default off, and best left off

runtime_repositories:
  enabled: true
  poll_interval: 5s           # how often each replica checks for changes
  allow_private_upstreams: false
  credential_env: []          # variables runtime repositories may use for upstream credentials

upstream_credentials:         # credentials that change without a restart (ADR 0088)
  dir: /etc/stowhouse/upstream-credentials
```

The node does not start with `ui.enabled` and the client secret variable
unset. `stowhouse check-config` prints whether it is set (never its value).
On Kubernetes, the chart fills it from `oidc.existingSecret`
([helm.md](helm.md#web-ui)).

`runtime_repositories.enabled` does not need the UI: stored repositories
are served with the UI off, but without the UI nothing can change them.

### Title and banner

`ui.title` names the installation and `ui.banner` puts a notice above every
page (ADR 0096). Both are off by default.

```yaml
ui:
  title: Acme packages
  banner:
    text: "Read-only on Saturday 22:00 to 23:00 UTC while the database moves."
    level: warning                               # or info, the default
    url: https://wiki.example.com/maintenance    # optional
```

**Both are public.** The sign-in and signed-out pages show them to anyone who
can reach the server, before they sign in. Write nothing there that a stranger
may not read, such as an internal host name or a contact's telephone number.

- The title replaces "stowhouse" in the header and in the browser's page
  titles. It is at most 40 characters; the header shows up to three lines. The
  status footer still names the software and its version.
- The banner's text is at most 300 characters. A warning has another colour and
  icon, and a screen reader hears "Warning" before the text. `url` must be https
  and becomes a "More information" link after the text.
- Both are plain text on one line: markup is shown as typed, and control
  characters, bidi overrides, zero-width spaces and line breaks are refused. A folded YAML string needs `>-`, since
  `>` ends in a line break.
- They are on every page of `/ui/`, error pages included. With single sign-on
  alone, `/ui/auth/login` goes straight to the provider, whose page does not
  have them.
- Package clients never see them: they are not in error messages, `/version` or
  the admin API, except as settings of `GET /api/v1/settings`.
- To change them, change the file and restart. The notice cannot be dismissed;
  remove it when it is over.

### Microsoft Entra ID

1. **App registration.** In the Entra admin center, *App registrations >
   New registration*: name `stowhouse`, single tenant, platform **Web**,
   redirect URI `https://stowhouse.example.com/ui/auth/callback`
   (`<server.base_url>/ui/auth/callback`, exactly).
2. **Client secret.** *Certificates & secrets > New client secret*. Put the
   value in the variable `client_secret_env` names (a Kubernetes Secret,
   see helm.md). Note its expiry date: sign-in fails once it expires.
3. **App roles.** *App roles > Create app role* twice, allowed member
   types *Users/Groups*: values `stowhouse.admin` and `stowhouse.viewer`.
   Then in *Enterprise applications > stowhouse > Users and groups*, assign
   people or groups to each role. Setting *Assignment required* on the
   enterprise application keeps everyone else from signing in at all.
4. **Configuration:**

   ```yaml
   ui:
     enabled: true
     oidc:
       issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
       client_id: <application (client) id>
       groups_claim: roles
       admin_groups: [stowhouse.admin]
       viewer_groups: [stowhouse.viewer]
   ```

Use **app roles and `groups_claim: roles`, not the `groups` claim.** Entra
puts at most 200 groups in an ID token; a person in more gets an "overage"
claim (`_claim_names`) instead of the list. Their role is then unknown, so
that person is refused and the log names this fix, but their user is not
disabled as one with no matching role is. The `roles`
claim has no such limit, carries readable values instead of group object
IDs, and only lists roles of this application.

The issuer must be the v2.0 one, with the tenant ID, exactly as the
`issuer` field of
`https://login.microsoftonline.com/<tenant-id>/v2.0/.well-known/openid-configuration`.
stowhouse sends the secret with `client_secret_basic`, which Entra accepts.

### Keycloak, Authentik, Dex and other providers

Any provider with discovery, the authorization code flow and PKCE (S256)
works:

1. Create a **confidential** client (Keycloak: *Client authentication* on;
   Authentik: an OAuth2/OpenID provider, client type *Confidential*; Dex: a
   `staticClients` entry with a `secret`) with the redirect URI
   `<server.base_url>/ui/auth/callback`.
2. Put the client's groups (or roles) in the **ID token**, under a claim
   whose value is a string or an array of strings. Keycloak: a *Group
   Membership* mapper (claim `groups`, *Full group path* off, *Add to ID
   token* on). Authentik: the default `groups` claim of the `profile`
   scope. Dex: request the `groups` scope (`scopes: [openid, profile,
   email, groups]`).
3. Set `issuer` to the provider's issuer exactly as its discovery document
   prints it, trailing slash included (Keycloak:
   `https://<host>/realms/<realm>`; Authentik:
   `https://<host>/application/o/<slug>/`; Dex: its `issuer` setting).

stowhouse reads `<issuer>/.well-known/openid-configuration` and refreshes
it hourly, and verifies ID token signatures with the keys at its
`jwks_uri` (see [Security model](#security-model)): the provider must sign
ID tokens with RS256 (the usual default), RS384, RS512, ES256, ES384 or
EdDSA, not HS256. It uses `client_secret_basic`, or `client_secret_post` when the
discovery document lists only that.

### Several identity providers

`ui.oidc_providers` lists more providers, beside `ui.oidc` or in place of it
([ADR 0114](adr/0114-several-identity-providers.md)):

```yaml
ui:
  enabled: true
  oidc:
    display_name: Staff       # what the sign-in page calls it; default: the issuer's host
    issuer: https://login.example.com/realms/main
    client_id: stowhouse
    admin_groups: [stowhouse-admins]
  oidc_providers:
    - name: partner           # required; do not change it later
      display_name: Partner Ltd   # default: the name
      issuer: https://login.partner.example
      client_id: stowhouse
      client_secret_env: STOWHOUSE_PARTNER_CLIENT_SECRET   # required, one for each provider
      viewer_groups: [stowhouse]
```

An entry takes the keys of `ui.oidc` and has the same defaults, but for
`client_secret_env`, which has none.

- **The redirect URI** of an entry is
  `<server.base_url>/ui/auth/callback/<name>`. Register that one at the
  provider, not a wildcard: it is part of what keeps one provider's answer from
  being taken for another's.
- **The sign-in page** at `/ui/auth/login` lists the providers. Link to
  `/ui/auth/login?provider=<name>` to skip it, with `default` for `ui.oidc`. With
  one provider there is no page.
- **Groups belong to a provider.** `admin_groups` and `viewer_groups` are read
  against its own tokens only. Whoever runs a provider that has `admin_groups`
  can make themselves an admin, so leave them out for a provider you do not run.
- **Users belong to a provider too.** The same person at two providers is two
  users. In the audit log people of an entry are `sso:<name>:<sub>`; those of
  `ui.oidc` stay the bare `sub`.
- **An answer that does not name its issuer** is refused if the provider's
  discovery document says it always does
  (`authorization_response_iss_parameter_supported`). In Keycloak, leave the
  client's *Exclude Issuer From Authentication Response* off.
- **Taking a provider out** ends sign-ins with it, not the sessions and tokens
  its people have. Disable them on the Users page.

## Roles

`groups_claim` (default `groups`) is read from the ID token. A person is an
**admin** if any of its values is in `admin_groups`, otherwise a
**viewer** if any is in `viewer_groups`. Matching neither, sign-in is
refused with a "not authorised" page and no session is made.

The role is derived **only at sign-in**. Removing someone from a group
takes effect at their next sign-in, in any browser: a lower role then also
applies to the sessions they already have, while a higher one needs a new
sign-in. Until they sign in again, a session keeps its role until it is idle
for `session_idle_timeout`, reaches `session_ttl`, or they sign out. Keep
`session_ttl` short where that matters.

Each SSO sign-in that matches a role writes a user row keyed by the issuer
and the `sub` claim, with the role of that sign-in (ADR 0062). Name and
email are kept for display only and never link users. A sign-in that
matches no role **disables** that person's row, if they have one, and ends
their sessions, and **revokes the tokens they own**, which cannot be undone.
Both are audited with principal `system`. A token without the groups claim
counts as no role, so check `ui.oidc.groups_claim` before you change it: a
wrong name disables, and revokes the tokens of, each person who signs in. A
disabled user cannot sign in again until an admin enables
them, on their page or with `POST /api/v1/users/{id}/enable` (under "Admin
API"). The issuer is compared exactly as `ui.oidc.issuer` is written:
changing it, even by a trailing slash, makes every SSO user a new user.

## Roles on single repositories

With `auth.repository_roles.enabled`
([ADR 0063](adr/0063-per-repository-roles.md)), a role binding gives a
person, or everyone with a group value, a role on one repository. It adds to
a viewer's role, and is all that someone whose global role is `none` has.
Off (the default), bindings count for nothing.

| On that repository | Reader | Publisher | Maintainer |
|---|---|---|---|
| Browse packages, versions, files and claims; search; CLI setup; storage usage; SBOMs and findings | yes | yes | yes |
| Upload files into it | no | yes | yes |
| Promote a version into it, from a repository you may read | no | yes | yes |
| Delete a version or file; move a version out of it | no | no | yes |
| Its audit log and refused versions, and who each decision was made for | no | no | yes |

Everything else stays with the global roles: settings, rules, approvals,
held names, releasing a claim, federation, storage, retention, garbage
collection, users.

What someone with role `none` sees:

- **Pages:** Overview, Repositories, Search, Promotions, Vulnerabilities,
  SBOMs and CLI setup, for the repositories they have a role on. A
  maintainer reaches the audit log from the repository's page, and the refused
  versions from there. Other pages
  answer 403 and are not in the navigation.
- **A repository** is its name, format, type and URL, not its settings: those
  name upstreams, rules and members.
- **A repository they may not read** answers 404, as one that does not exist.
  Lists, counts and totals leave it out.
- **A group** gives its reader what clients get through it. Search shows a
  member's package under the group's name with the policy verdict alone, and
  the file search only the files the group serves. The
  group's page does not list members, and SBOMs and findings, which are kept
  per member, are not shown for a group (the API answers 400). A role on a
  group gives none on its members.
- **A promotion** is listed when they may read both repositories.
- **In a maintainer's audit log**, a repository they may not read is "a
  repository you cannot read", and reasons do not name hosted repositories
  that claim a name.

Promoting to, from or into a repository you lack the role on is a 403 that
does not say whether the repository exists.

A custom role ([ADR 0139](adr/0139-groups-custom-roles-and-scoped-bindings.md))
gives the rows of the table whose action it has: `read` the first, `write`
the upload, `promote` the promotion, `delete` the fourth, `audit` the last;
`annotate` lets its holder change [custom properties](#custom-properties),
as a publisher may. A role held through a user group or on a pattern of
repository names counts like one bound directly. **A role limited to paths
counts for package clients and tokens only**: these pages show a repository
as a whole, so they show its holder nothing of it.

## Local users

With `ui.local_users.enabled`, people can also sign in with a username and
a password at `/ui/auth/local` (ADR 0062). It is meant for one break-glass
admin, for when the identity provider is down or misconfigured. Keep exactly
one, give it a long random password, and alert on its `user_sign_in` rows
(package `local:<username>`) in the audit log.

**No identity provider.** `ui.oidc` may be left out when `ui.local_users.enabled`
is true (or with `ui.ldap` or `ui.proxy_sign_in`, below). The UI then offers only the local form: `/ui/auth/login` redirects
to `/ui/auth/local` (keeping the return address), `/ui/auth/callback` is not
served, and the form shows no single sign-on link. No client secret is read,
and the Helm chart needs no `oidc.existingSecret` or issuer egress rule. The
first admin comes from `bootstrap_admin_env`, or from `stowhouse admin
create` ([operations.md](operations.md#managing-users-from-the-command-line));
that admin creates the others on the Users page.

- **Bootstrap.** At startup, if the variable `bootstrap_admin_env` names
  (default `STOWHOUSE_BOOTSTRAP_ADMIN`) is set, it must hold
  `username:<argon2id PHC hash>`, never a password. The hash must cost at
  least `m=19456,t=2,p=1`. The admin is created only while no enabled local
  admin exists, and each value works once: disabling the admin and
  restarting does not bring it back. A changed value is a new bootstrap. A
  malformed value stops the node with an error that names the variable,
  never its value. Each start with the variable set records a `user_bootstrap` audit row saying
  whether it created the user.
- **Sign-in.** Unknown user, wrong password, locked and disabled accounts
  all get the same 401 page. Each costs one password hash and is answered
  250 ms after it, so that the database write that counts a failure does not
  show, and neither the answer nor its time tells them apart. Attempts are limited per
  client (20 in a row, then one every 3 s; this budget is separate from
  the token and federation one), and the budget is spent before a hash
  slot is taken. At most `max_concurrent_hashes` hashes run at once per
  replica; past a 2 s wait the answer is 503. After 5 failures in a row
  an account locks for 2 s, doubling with each further failure up to
  5 minutes; attempts while locked are refused and do not count. Logs name
  a failed attempt by client address and the first 16 hex digits of the
  SHA-256 of the username, never the username as typed. The audit log has
  refused sign-ins and lockouts too, repeated ones as a number
  ([operations.md](operations.md#sign-ins-in-the-audit-log)).
- **Sessions.** A local user's principal is `local:<username>`. Sign-in
  makes a new session ID. A user who must change the password (an admin
  set a one-time password) can reach only `/ui/auth/password` and sign-out.
  A password change needs the current password, a new one of 12 characters
  to 1024 bytes, ends every session of the user and starts a new one. A
  disabled user's sessions stop working at once.

### Expiry of passwords

`ui.local_users.password_max_age` (for example `90d`, at least 24 hours) makes
local users choose a new password when theirs is that old
([ADR 0122](adr/0122-sessions-and-password-expiry.md)). It is off by default.
**Leave it off unless a rule you are bound by demands it.** NIST SP 800-63B advises
against periodic changes, because people then choose weaker passwords; a long
random password and [two-step sign-in](#two-step-sign-in) do more.

- **An expired password still signs in**, and then reaches only the password change
  and sign-out, as a one-time password does. Open sessions get there at their next
  request. So nobody is locked out, the break-glass admin included. The new
  password must differ from the old one; older ones are not remembered.
- **Counted from** when the password was set. For passwords from before the upgrade
  to the release that has the key, that is the time of the upgrade.
- **Not affected**: tokens, and people who sign in through an identity provider or
  a directory, which have rules of their own.
- An admin sees the date on the user's page. There is no warning ahead.

### Two-step sign-in

Local users can add a second factor
([ADR 0120](adr/0120-local-mfa.md)): signing in then takes the password and a
6-digit code from an authenticator app (TOTP, which all of them have). People
who sign in through an identity provider or a directory are not concerned; the
provider asks them for one.

An operator turns it on with a key, 32 random bytes in base64, that encrypts the
apps' secrets in the database:

```sh
openssl rand -base64 32    # the value of STOWHOUSE_MFA_KEY, the same on every replica
```

```yaml
ui:
  local_users:
    enabled: true
    mfa:
      key_envs: [STOWHOUSE_MFA_KEY]
      required_for: admins    # none (the default), admins or all
```

The node does not start when a variable named there is unset or is not such a
key. How to replace a key, and what happens when it is lost, is in
[operations.md](operations.md#two-step-sign-in-of-local-users).

- **Set it up** at `/ui/auth/mfa`, where your name in the top bar leads: enter the
  password, scan the QR code or type the key, and enter a code. Then keep the
  **10 recovery codes**. They are shown once, and each lets you in once, with the
  password, when you do not have the app.
- **A code works once**, and for about half a minute before and after its time.
  After 5 wrong codes in a row codes are refused for 2 s, doubling with each
  further one up to an hour. The answer does not say so. A recovery code works
  meanwhile. The code must be given within 5 minutes of the password.
- **Another app, new recovery codes, turning it off**: on the same page, with the
  password and a code or recovery code. Each signs out your other sessions.
- **`required_for`** makes it a duty for local users with the role admin, or for
  all of them. Who has not set it up can still sign in, but reaches only that page, the
  password change and sign-out until they have; their tokens go on working. They
  cannot turn it off.
- **Lost the app and the codes**: an admin resets it on the user's page, or
  `stowhouse admin reset-mfa` does.
- **Tokens** are credentials of their own and need no code. A local user's password
  is accepted by the sign-in form alone: `npm login` with a password is refused,
  and basic auth takes tokens.

## Your sessions

**Your sessions** (`/ui/sessions`) lists where you are signed in to the web UI:
when you signed in, when the session was last seen (up to a minute behind), the
browser and the client address of the sign-in, and for a local user the second
factor ([ADR 0122](adr/0122-sessions-and-password-expiry.md)). Your name in the top bar
leads there; a local user's leads to two-step sign-in, which links to it.

- **End** a session, or **End all other sessions**. It is signed out at its next
  request, on every replica. An `npm login` you have approved but the client has
  not collected yet, and a sign-in that waits for its code, are ended too.
- **A session you do not know**: end it and change your password, here or with your
  identity provider. Ending it alone does not keep out somebody who knows the
  password.
- The browser and address are those of the sign-in. A cookie that was stolen later
  does not show in them.
- Tokens are not sessions: revoke those on **Robot tokens**.

The browser is kept as a coarse name such as "Firefox on Windows". It and the
address are deleted with the session. An admin sees them for every user.

## LDAP and Active Directory

With `ui.ldap`, people sign in at `/ui/auth/ldap` with their directory username
and password ([ADR 0087](adr/0087-ldap-sign-in.md)). **If you have an identity
provider, prefer `ui.oidc`**: stowhouse then never sees a password, and the
provider can ask for a second factor.

Active Directory:

```yaml
ui:
  enabled: true
  local_users: {enabled: true}       # one admin for when the directory is down
  ldap:
    name: corp                       # part of each user's identity: do not change it later
    urls: [ldaps://dc1.corp.example.com, ldaps://dc2.corp.example.com]
    ca_file: /etc/stowhouse/ldap/ca.crt   # default: the system's authorities
    bind_dn: CN=stowhouse,OU=Service Accounts,DC=corp,DC=example,DC=com
    bind_password_env: STOWHOUSE_LDAP_BIND_PASSWORD   # the variable's NAME (this is the default)
    user_base_dn: DC=corp,DC=example,DC=com
    user_filter: (&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))
    id_attribute: objectGUID
    username_attribute: sAMAccountName
    name_attribute: displayName
    # Nested groups. Without these two lines memberOf is read: direct groups only.
    group_base_dn: DC=corp,DC=example,DC=com
    group_filter: (member:1.2.840.113556.1.4.1941:={dn})
    admin_groups: ["CN=Stowhouse Admins,OU=Groups,DC=corp,DC=example,DC=com"]
    viewer_groups: ["CN=Developers,OU=Groups,DC=corp,DC=example,DC=com"]
```

OpenLDAP, 389 Directory Server and others with `inetOrgPerson` entries:

```yaml
  ldap:
    urls: [ldap://ldap.example.com]  # port 389, always with StartTLS
    bind_dn: cn=stowhouse,ou=services,dc=example,dc=com
    bind_password_file: /etc/stowhouse/ldap/password   # instead of the variable
    user_base_dn: ou=people,dc=example,dc=com
    group_base_dn: ou=groups,dc=example,dc=com         # (member={dn}); leave out if entries have memberOf
    admin_groups: ["cn=stowhouse-admins,ou=groups,dc=example,dc=com"]
```

For `posixGroup` groups set `group_filter: (memberUid={username})`.

| Key | Default | |
|---|---|---|
| `name` | `directory` | The users' issuer is `ldap:<name>`. A new name makes everybody a new user |
| `urls` | required | Up to 10 servers with the same content, tried in order |
| `ca_file` | the system's | PEM file with the only authorities trusted for these servers; read for each connection |
| `insecure_plaintext` | `false` | `ldap://` without StartTLS: every password crosses the network in the clear |
| `timeout` | `5s` | For each step with a server, 100ms to 10s |
| `bind_dn` | required | The service account that searches; in Active Directory `user@domain` works too |
| `bind_password_env`, `bind_password_file` | `STOWHOUSE_LDAP_BIND_PASSWORD` | One of them. The file is read at each sign-in |
| `user_base_dn` | required | Where people are |
| `user_filter` | `(&(objectClass=inetOrgPerson)(uid={username}))` | Must match one entry; more than one is refused |
| `id_attribute` | `entryUUID` | What a user is known by. Never a DN |
| `username_attribute`, `name_attribute`, `email_attribute` | `uid`, `cn`, `mail` | For display, and the first for `{username}` in `group_filter` |
| `group_attribute` | `memberOf` | The attribute of a person's entry with their groups' DNs |
| `group_base_dn`, `group_filter` | none, `(member={dn})` | Search for the groups instead |
| `admin_groups`, `viewer_groups` | one is required | DNs of groups |
| `max_failures`, `failure_window` | `3`, `15m` | Wrong passwords for one person that each replica passes on before it stops, and for how long after the last of them it does |

- **The service account** needs to read people and groups, no more. A user
  filter can also shut people out, for example with
  `(!(userAccountControl:1.2.840.113556.1.4.803:=2))`, but there is no need to:
  the directory refuses disabled accounts itself.
- **Roles** work as with OIDC: groups are read at each sign-in, and somebody
  with no matching group and no role binding is refused and, if they have a
  user, disabled. If the directory does not send all of a person's groups, the
  sign-in is refused and nothing else happens.
- **The sign-in page** is the directory's form, with links to single sign-on and
  local sign-in if they are on. When the directory is down it says so (503),
  and local users and single sign-on still work.
- **Set `max_failures` below the directory's lockout.** Otherwise somebody
  guessing at the form can lock a person out of the directory.
  - `replicas x max_failures` has to be lower than its threshold.
  - `failure_window` has to be at least as long as the time after which the
    directory forgets failures. With several replicas and a directory that
    forgets only after a quiet period since the last failure, as Active
    Directory does, it has to be `(replicas - 1) x max_failures + 1` times as
    long: 1 hour for 2 replicas, `max_failures: 3` and 15 minutes. Guesses that
    alternate between the replicas otherwise never leave it that quiet.

  Past the limit a person cannot sign in here with the directory, even with the
  right password, until `failure_window` has passed since the last wrong one the
  directory saw.
- **Leavers.** A disabled account cannot sign in again, but an open session goes
  on until `session_ttl` and personal tokens until
  `auth.personal_token_owner_idle_timeout`. Disable the user in stowhouse to end
  both at once.
- **An account made anew** under an old name is a new user here, without the old
  one's tokens and roles. A person renamed or moved keeps theirs.
- **`username_attribute` and the attributes in `user_filter`** must not be ones people
  can change on their own entry.
- Active Directory's primary group (Domain Users) is not in `memberOf` and cannot
  give a role.
- Package clients cannot use a directory password. Make a token.

Set the block after every replica runs a release that knows it.

## SAML

With `ui.saml_providers`, people sign in with a SAML 2.0 identity provider
([ADR 0138](adr/0138-saml-single-sign-on.md)). Each entry is on the sign-in
page beside the OpenID Connect providers, and can stand alone. Where the
identity provider speaks OpenID Connect too, use that: it is the simpler
protocol.

```yaml
ui:
  enabled: true
  saml_providers:
    - name: corp                 # required; do not change it later
      display_name: Corp         # what the sign-in page calls it; default: the name
      idp_entity_id: https://idp.example.com/saml   # required: the entityID of its metadata
      idp_metadata_file: /etc/stowhouse/saml/corp.xml
      admin_groups: [stowhouse-admins]
      viewer_groups: [stowhouse-viewers]
```

Give the identity provider either the metadata this server serves at
`<server.base_url>/ui/auth/saml/<name>/metadata`, or by hand:

| It asks for | Value |
|---|---|
| Assertion consumer service, reply URL, single sign-on URL | `<server.base_url>/ui/auth/saml/<name>/acs`, binding HTTP-POST |
| Entity ID, audience, identifier of the service provider | `<server.base_url>/ui/auth/saml/<name>/metadata`, or `entity_id` |
| Signature | On the assertion, the response, or both. RSA-SHA256 or better |
| Encryption of assertions | **Off.** Encrypted assertions are not read |
| Name ID | One that is never given to somebody else. Not transient |

| Key | Default | |
|---|---|---|
| `name` | required | The users' issuer is `saml:<name>`, and `saml:<name>:<subject>` is how the audit log names them. A new name makes everybody a new user. Not a name of `ui.oidc_providers` |
| `display_name` | the name | What the sign-in page calls it |
| `idp_entity_id` | required | The identity provider's entity ID, exactly as its metadata has it. Answers of another issuer are refused |
| `idp_metadata_file` | | The identity provider's metadata, read at start: where to send people, and the certificates its signatures are checked with. One of the two is required |
| `idp_metadata_url` | | The same from an https URL: read at the first sign-in, then every hour. Redirects are not followed. If it cannot be read the last good one serves, or the file if there is one |
| `entity_id` | the metadata URL of this entry | This server's entity ID, which the answer's audience must name |
| `subject_attribute` | none: the `NameID` | The attribute, with one value, that says who somebody is |
| `name_attribute`, `email_attribute` | none | For display only |
| `groups_attribute` | `groups` | The attribute whose values pick the role |
| `admin_groups`, `viewer_groups` | one is required | As in [Roles](#roles); role bindings work too, with `"issuer": "saml:<name>"` |
| `clock_skew` | `1m` | How far the two clocks may differ, 1s to 5m |
| `request_signing_key_env`, `request_signing_key_file` | none | A PEM RSA key of 2048 bits or more, in a variable or a file, never in this file. Requests are then signed (RSA-SHA256), and the metadata carries a certificate made from the key. The server does not start without the key |
| `allow_idp_initiated` | `false` | Takes sign-ins started at the identity provider. See below before turning it on |

Attributes are matched by their `Name` exactly, not by a friendly name.

**What is checked.** The assertion must be signed, or the response around it,
with a certificate of the metadata that is valid now; a certificate in the
answer itself counts for nothing. SHA-1, RSA keys under 2048 bits, more than
one assertion, an encrypted assertion, a document type, and a comment anywhere
in the answer are refused. The answer must be for this server (audience,
recipient), in time, an answer to the request this browser made, and new: an
assertion signs in once, on whichever replica. A refused answer is in the
audit log as `user_sign_in_refuse` with `SAML sign-in (<name>): SAML response
rejected`; the server log has the reason.

**When the identity provider changes its signing certificate**, give it the
new metadata first if it comes from a file: put both certificates in the file,
restart, and take the old one out later. With `idp_metadata_url` the new
certificate is picked up within the hour, as long as the provider publishes it
before it signs with it. An expired certificate verifies nothing.

**Sign-in started at the identity provider** (a tile on its portal) is off.
Nothing ties such an answer to the browser that brings it, so whoever has a
valid one, their own included, can sign another person's browser in with it,
and that person then works in the wrong account without noticing. Where the
portal can take a link instead, give it
`<server.base_url>/ui/auth/login?provider=<name>`, which starts the sign-in
here and is as quick. `allow_idp_initiated: true` accepts the risk; such
answers are still checked in every other way and used once.

**Not there:** encrypted assertions, single logout (signing out here ends
the session here), the POST binding for requests, and the Helm chart's values
for all of this.

### Okta

Create an app integration of type *SAML 2.0*. *Single sign-on URL* is the
assertion consumer service above, *Audience URI (SP Entity ID)* the entity ID.
For *Name ID format* and *Application username* choose a pair that does not
change when somebody is renamed; where the username is an e-mail address that
is reused for a successor, add an attribute statement with the Okta user ID
(`user.id`) and name it in `subject_attribute`. Add a *group attribute
statement* called `groups` with a filter for the groups that matter. Leave
*Assertion Encryption* on *Unencrypted*. The metadata URL on the *Sign On* tab
is `idp_metadata_url`, and its `entityID` is `idp_entity_id`.

### Microsoft Entra ID

Create an *Enterprise application* (not from the gallery) and set up single
sign-on with SAML. *Identifier (Entity ID)* and *Reply URL* are the two values
above; put `<server.base_url>/ui/auth/login?provider=<name>` in *Sign on URL*
so that the My Apps tile starts the sign-in here. *App Federation Metadata Url*
is `idp_metadata_url`; `idp_entity_id` is the `entityID` in it, which looks
like `https://sts.windows.net/<tenant id>/`.

```yaml
      subject_attribute: http://schemas.microsoft.com/identity/claims/objectidentifier
      name_attribute: http://schemas.microsoft.com/identity/claims/displayname
      email_attribute: http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress
      groups_attribute: http://schemas.microsoft.com/ws/2008/06/identity/claims/groups
      admin_groups: ["4f0c6f1e-0000-0000-0000-000000000000"]   # object IDs of groups
```

The default Name ID is the user principal name, which changes with a rename
and can be given to somebody else later; the object ID does neither. Add the
group claim under *Attributes & Claims*, and choose *Groups assigned to the
application*: somebody in more groups than Entra ID puts in a SAML token gets
a link in place of the list, which is no group here, so they would lose their
role. Leave token encryption off.

### Keycloak

Create a client of type *SAML* in the realm; importing this server's metadata
fills in most of it. The *Client ID* is the entity ID, and the assertion
consumer service goes in *Valid redirect URIs* and *Master SAML Processing
URL*. `idp_entity_id` is `https://<host>/realms/<realm>` and
`idp_metadata_url` is that with `/protocol/saml/descriptor`.

- *Sign documents* or *Sign assertions*, either or both, with `RSA_SHA256` or
  better. *Encrypt assertions* off.
- *Client signature required* is on for a new client: turn it off, or set
  `request_signing_key_env` and import the metadata again so that Keycloak has
  the certificate.
- *Name ID format* `username` or `persistent`. Not `transient`.
- Add a mapper of type *Group list* with the attribute name `groups` and
  *Single Group Attribute* on. With *Full group path* on, the values start
  with `/`, and so must the entries of `admin_groups`.

## Sign-in by a reverse proxy

With `ui.proxy_sign_in`, people whom a reverse proxy has authenticated sign in at
`/ui/auth/proxy` as whom the proxy names in a header
([ADR 0136](adr/0136-sign-in-by-a-reverse-proxy.md)). **Whoever can send that
header and have it believed is an admin.** If the proxy, or what it asks, speaks
OpenID Connect, use `ui.oidc`.

```yaml
ui:
  enabled: true
  proxy_sign_in:
    allowed_peers: ["127.0.0.1/32"]   # required: where the proxy connects from
    secret_env: STOWHOUSE_PROXY_SIGN_IN_SECRET   # the variable's NAME (this is the default)
    admin_groups: [stowhouse-admins]
    viewer_groups: [stowhouse-viewers]
```

| Key | Default | |
|---|---|---|
| `name` | `proxy` | The users' issuer is `proxy:<name>`, and `proxy:<name>:<user>` is how the audit log names them. A new name makes everybody a new user |
| `display_name` | the name | What the sign-in page calls it |
| `allowed_peers` | none, required | Address ranges the proxy's connections come from. `server.trusted_proxies` has no part in this, nor has `X-Forwarded-For` |
| `secret_env` | `STOWHOUSE_PROXY_SIGN_IN_SECRET` | The variable with the secret the proxy sends: 32 to 1024 characters, such as `openssl rand -hex 32` gives. The server does not start without it |
| `secret_header` | `X-Stowhouse-Proxy-Secret` | The header it is sent in |
| `user_header` | `X-Remote-User` | Who it is: printable ASCII without spaces and commas, at most 255 bytes, taken in lower case. Send an identifier that is never given to somebody else |
| `groups_header`, `groups_separator` | `X-Remote-Groups`, `,` | Their groups, in one header. A group whose name has the separator in it is taken for two, so choose one that no name has |
| `name_header`, `email_header` | none | For display only |
| `admin_groups`, `viewer_groups` | one is required | As in [Roles](#roles); role bindings work too, with `"issuer": "proxy:<name>"` |
| `sign_out_url` | none | Where the proxy's own session ends: a path or an https URL, linked on the signed-out page |

**What the proxy has to do**

1. Authenticate everybody who asks for `/ui/`.
2. **Take these headers out of what clients send**, the secret's too, on every
   path, and set its own. A header that arrives twice is refused, so a proxy that
   adds its own to the client's does not work, rather than let the client choose.
3. Drop headers with `_` in their name, or refuse them. stowhouse refuses
   `X_Remote_User` too.
4. Send the secret with them, from a file that only it can read.
5. Leave `/repository/`, `/v2/`, `/api/v1/` and `/auth/workload-token` to package
   clients, which go on with tokens. The headers do nothing there.

[`examples/reverse-proxy/nginx-sign-in.conf`](../examples/reverse-proxy/nginx-sign-in.conf)
does this with nginx, on top of
[`nginx.conf`](operations.md#a-proxy-on-a-bare-host), and oauth2-proxy. It is
tested with nginx 1.24 and a stand-in for oauth2-proxy.

**What to know**

- **Let only the proxy reach the server**, with `server.listen` on loopback, a
  firewall or a NetworkPolicy. Past the proxy the headers are refused, but
  sessions and tokens work.
- **The secret is sent with each request to the UI.** If the proxy is on another
  machine, use [`server.tls`](operations.md#tls).
- **List the proxy in `server.trusted_proxies` too**, or the audit log has its
  address for everybody. `check-config` says when it is missing.
- **Refused headers are in the audit log** as `user_sign_in_refuse`, with a reason
  such as `reverse proxy sign-in: wrong proxy secret`. Alert on them: either the
  proxy is set up wrongly, or somebody is trying.
- **Signing in takes a click**, so that no other site can do it for somebody, and
  so that signing out lasts. Signing out ends the session here, not the proxy's.
- **If the proxy names somebody else** than the session is of, the session ends.
  That goes for the proxy's own people; a local user behind the proxy stays
  signed in.
- **Leavers.** Whom the proxy shuts out can no longer reach the UI through it.
  Their tokens go on: disable the user. One who signs in without a group that
  gives a role, or without the groups header, is disabled and loses their tokens.
- **Other ways in** stay as they are and are linked on the page. Two-step sign-in
  is for local users; ask for a second factor at the proxy. `ada` at the proxy and
  the local user `ada` are two users.
- **To change the secret**, change it on both sides and restart. There is one at a
  time, so nobody can sign in in between; sessions go on.

Set the block after every replica runs a release that knows it.

## Security model

- **Sessions** are server-side, in Postgres, so any replica can serve them
  and a sign-out ends the session everywhere. The cookie
  (`__Host-stowhouse-session`: `Secure`, `HttpOnly`, `SameSite=Lax`,
  `Path=/`) holds 32 random bytes; the database keeps only their SHA-256.
  Idle timeout and absolute lifetime are enforced on the server. Expired
  sessions and abandoned sign-ins are deleted by a cluster-wide GC. A session is
  shown and ended by a number that opens nothing.
- **Sign-in** is the authorization code flow with PKCE, `state` and
  `nonce`. The pending sign-in is stored in Postgres for 10 minutes and
  used once, so the callback may land on another replica; a short-lived
  login cookie binds it to the browser that started it (login CSRF). The
  page to return to after sign-in must be a path on this server (no open
  redirect). Starting sign-ins is rate-limited per client and per replica
  (429).
- **CSRF.** Every state-changing request with the session cookie needs the
  session's CSRF token (form field `csrf` or header `X-CSRF-Token`) and an
  `Origin` (or `Referer`) equal to `server.base_url`. Bearer-token requests
  carry no cookie and skip it. In an upload the token is the form's first
  part, checked before any file is read. A request with an `Authorization` header is
  a token request; any session cookie on it is ignored.
- **Headers.** Every UI response has `Content-Security-Policy: default-src
  'none'; style-src 'self'; script-src 'self'; img-src 'self'; font-src
  'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and
  `Cache-Control: no-store`.
  Same-origin script files are allowed for the search shortcut and for
  CLI setup's Copy buttons; inline script is not. Promotions also allows same-origin connections for its
  selectors.
  UI assets are embedded in the binary. The font files under
  `/ui/static/fonts/` are the one exception to `no-store`: they are public,
  served without sign-in like the stylesheet, and sent with `Cache-Control:
  public, max-age=31536000, immutable`. API responses are `no-store` too.
- **Token scopes.** A token's `scopes` are `read` (the default),
  `write`, `delete` (repositories; operations.md, "Tokens"), `admin`
  (the admin API) and `viewer` (the admin API's reads only, ADR 0046).
  `admin` and `viewer` need repositories `["*"]` and no `paths` (the
  admin API ignores them); `admin` implies every repository action (ADR
  0020), `viewer` none. A token with neither gets
  403 from every `/api/v1/` endpoint.
- **Upstream credentials.** A runtime repository's
  `upstream.credentials` may name only the environment variables in
  `runtime_repositories.credential_env` (none by default; ADR 0022). Any
  other name is a 400 naming the field, and the variable is not read.
  Every admin can direct a listed variable to an upstream of their
  choosing, so the operator lists only credentials meant for that
  (operations.md, "Private upstreams for runtime repositories"). The form
  has no credentials fields and an edit keeps them; it refuses to change
  the upstream URL or `token_realm_hosts` of a repository with
  credentials, so that they are not sent to a new host unseen. Set and
  repoint them in the JSON editor or through the API. The blocks that use
  the server's cloud identity (`aws_ecr`, `google_artifact_registry`,
  `azure_acr`; ADR 0079) are always a 400 on a runtime repository.
  A credential of `upstream_credentials.dir` (ADR 0088) goes only to the
  hosts its file lists, whoever points a repository where. The form has a
  field for those, and only their names and hosts are ever shown.
- **SSRF guard.** Unless `runtime_repositories.allow_private_upstreams`, a
  runtime repository's upstream, go checksum database, `artifact_hosts` and `token_realm_hosts`
  may not resolve to loopback, private, link-local, unique-local,
  unspecified, multicast, shared (100.64.0.0/10) or IPv6 transition
  (6to4, Teredo) addresses. This is checked when the repository is saved
  (a 400 naming the field) and again at every connection, since DNS can
  change later. Behind an HTTP proxy only the save-time check applies; the
  proxy's egress policy does the rest. Repositories in the file are not
  restricted: the operator owns the file.
- **ID token trust.** The ID token comes straight from the token endpoint
  over TLS, and its signature is verified as well, against the keys the
  provider publishes at the `jwks_uri` of its discovery document. The
  algorithm must be RS256, RS384, RS512, ES256, ES384 or EdDSA and agree
  with the key's type; `none` and the HMAC algorithms (HS256...) are
  refused, so a client configured for HS256 ID tokens cannot sign in: set
  it to RS256. Anything that keeps the signature from being verified (a
  `kid` the provider does not publish, a key of another type, no usable
  key because the key set could not be fetched) refuses the sign-in with
  "The identity provider's answer did not pass verification"; the node
  logs `sign-in: ID token rejected` with the reason. Keys are cached for
  an hour and fetched again (at most once a minute) when a token names a
  key the node lacks or does not verify with the key it names, so a
  rotation needs no restart, even one that keeps the `kid`. A refresh
  that fails keeps the keys at hand (logged as `oidc: key set refresh
  failed`), so an outage of the key set does not stop sign-ins on a
  replica that already has the key; keys are no longer trusted 24 hours
  after the last successful fetch. A sign-in that would wait for a
  hanging key set past the 15 s of the code exchange fails with a 502. stowhouse also checks the issuer, audience
  (and `azp`), expiry, issue time (60 s of skew) and nonce.
  **Limits:** the keys are fetched over the same TLS as the token, so
  this is defence in depth, not protection from a TLS-intercepting proxy
  whose CA the node trusts: such a proxy sees the client secret and every
  authorization code and could answer the key request too. The node's CA
  bundle stays part of the sign-in trust boundary: keep interception
  proxies off the path to the issuer. A provider that signs with keys
  missing from the `jwks_uri` of `<issuer>/.well-known/openid-configuration`
  (Microsoft Entra ID for an application with a custom signing key, whose
  keys are only listed with `?appid=`) is not supported.

## Workload identity

`/ui/federation` lists the workload identity federation rules (ADR 0023):
rules that let CI jobs and workloads sign in with their own OIDC token
instead of a stored robot token. Each row shows the rule's issuer, the
claims it matches, what it grants (repositories and scopes), its source
(file or runtime, with version) and whether it is applied. A stored rule
that no longer validates shows "not applied"; one whose name the file has
taken shows "shadowed by the file". A rule's page (`/ui/federation/<name>`)
shows its settings, the principal it signs workloads in as
(`oidc:<rule>:<sub>`) and its history, newest first, with each change's
rule as JSON.

Admins create (`/ui/federation/new`) and edit runtime rules in a JSON
editor that uses the file's field names. It goes through the same
validation as `POST`/`PUT /api/v1/federation`: unknown fields are refused,
errors are listed by field above the text, the name cannot change, and
the version stands in for `If-Match`, so a stale edit is refused. Delete
asks for confirmation in place, or on `/ui/federation/<name>/delete`.
File rules are read-only; from a file rule's page an admin can delete a
stored runtime rule it shadows. Admins download the runtime rules as
`federation.yaml` from `/ui/export-federation.yaml` or the export page.
These pages do not depend on `runtime_repositories.enabled`, like the API.
A rule named `new` has no page (that path is the create form); the API
still serves it.

## Hosted content

`/ui/hosted/<repo>` shows what a hosted repository holds, in three tabs:
**Packages**, **Files** (`/files`, see [below](#folders)) and **Claims**
(`/claims`), each filtered by a name or path prefix and paged. A package's page,
`/ui/hosted/<repo>/packages/<name>`, lists every version oldest first,
refused or not, with its downloads, dist-tags, deprecation, files, SBOMs and their
latest scans (the documents as JSON from the API), and for npm a link to
the version's attestations as clients read them. A package name with a
"/" (a scoped npm name, a generic file's path) is one segment with `%2F`
wherever a fixed segment follows it, as in the API. The Files tab of a
generic repository has each file's downloads. A hosted image's are on
`/ui/repositories/<repo>/versions?package=<image>`, by manifest digest.

Admins can delete a version (`…/versions/<version>/delete`), delete a
file (`/ui/hosted/<repo>/files/delete/<path>`; an npm tarball goes with
its version instead) and release a claimed name that has nothing
published under it (`/ui/hosted/<repo>/claims/<name>/release`). Each is
confirmed first and is authorized and audited as the matching
`DELETE /api/v1/hosted/...` call.

### Folders

The Files tab opens at the root folder of the repository
([ADR 0103](adr/0103-folder-browsing.md)). Follow the folders down and the path
above the table back up.

- **A folder** shows how many files are below it, counted up to 1000.
- **A file** shows its size, date and digest and links to its version and its
  download. Files and folders are in one order, by path.
- **Download** is the repository's own URL. The browser asks for credentials:
  any user name with a token that may read the repository as the password.
  Being signed in to the UI is not enough. A repository with anonymous read
  asks for nothing. A path that a browser would change, with `//` or `..`, has
  no link; use a client that sends it as it is (`curl --path-as-is`).
- **Every file in one list**: *List every file below this folder*, or filter by
  the start of the path. *Browse folders* leads back.
- **OCI repositories have no folders**: images have names, tags and digests.

A folder's address is `/ui/hosted/<repo>/files?dir=<folder>`. Scripts get the
same from `GET /api/v1/hosted/{repo}/tree`.

### Upload files

*Upload files*, on the page of a hosted repository and on its content,
publishes files from the browser ([ADR 0084](adr/0084-upload-through-the-web-ui.md)).
Admins see it, and so do people with the publisher or maintainer role on the
repository. On a group it leads to the writable member. It works without
JavaScript.

| Format | Pick | Fill in |
|---|---|---|
| generic | any files | a folder; for a single file, another name (both optional) |
| maven | the version's `.jar`, `-sources.jar` and so on, and its POM (`pom.xml` will do) | groupId, artifactId, version |
| pypi | `.whl` and `.tar.gz` from `python -m build` or `uv build` | nothing: project and version come from the file |
| helm | `.tgz` from `helm package`, then its `.tgz.prov` | nothing |
| apt | `.deb` | distribution and component, if there are several |
| rpm | `.rpm` | nothing |
| apk | `.apk` | the architecture, such as `x86_64` or `noarch` |
| rubygems | `.gem` | nothing |
| conda | `.conda` and `.tar.bz2` | the platform, such as `linux-64` or `noarch` |
| terraform | a provider's `.zip` files, or a module's `.zip` or `.tar.gz` | name and version |
| composer | `.zip` from `composer archive` | the version, unless composer.json has it |

npm, Cargo, Go, Conan and OCI repositories have no form: their clients send
more than the file.

- **The rules are the client's**: policy, quota, `max_upload_bytes`,
  `hosted.deployment`, audit event and webhook. The audit log names the
  person who is signed in.
- **At most 16 files at a time**, published one after the other. If one is
  refused, those before it stay published and those after it are not tried;
  the page lists all three. Upload the rest once the problem is fixed.
- **After an error the files have to be picked again.** Browsers do not keep
  them; the other fields keep what you typed.
- Losing the role, or the session, during an upload stops it: the file being
  sent is not published.
- Behind a reverse proxy, check its body limit (operations.md, "Uploads
  through the web UI").

## Custom properties

A hosted package's page lists the custom properties of each version, and of a
generic repository's file (ADR 0098, [operations.md](operations.md#custom-properties)).
*Find same* searches for the files with the same key and value. Who may publish
in the repository gets *Set a property*, which replaces the value of a key that
is there, and *Remove*; a `read_only` repository has neither. Everyone who may
read the package sees them, so they are no place for secrets.

## Promotions

`/ui/promotions` is the promotions log (ADR 0035), newest first:
package, version, from, to, copied or moved, who, when and the files,
filtered by repository (either side) and package and paged. Promote from
a hosted repository's page; the *Promote* link on a hosted package's
version fills in its form. A generic file's row has its new path, no version,
and its old path beside the file where that differs; *Promote files* on a
generic repository's folder and *Promote file* on a file's page fill in that form.

## Builds

`/ui/builds` lists the builds that CI jobs recorded (ADR 0112,
[operations.md](operations.md#build-records)), the latest first, filtered by
name. A build's page has its start, revision and link to the CI run, and every
artifact with its files as recorded and whether the repository still holds it:
present, changed or gone. *Compare* with another number of the same name shows
what was added, removed and changed. *Builds* on a hosted package's version, or
on a generic repository's file, lists the builds it came from, also after a
promotion.

Whoever has a role on single repositories sees the builds with an artifact they
may read, and of the other artifacts only how many there are. The pages change
nothing: record, promote and delete builds through the API.

## Releases

`/ui/releases` lists the releases (ADR 0127,
[operations.md](operations.md#releases)), the latest first, filtered by name. A
release's page has every version with its files as pinned and whether the
repository still holds them, says when it cannot be promoted for that, and lists
where it was promoted, when and by whom. *release.json* and, of a signed release,
*release.sig* are its manifest and signatures, for who may read all of it.

As for builds, a role on single repositories shows the releases with a version
of theirs. The pages change nothing: make and promote releases with
`stowhouse release` or the API.

## Storage

- **Usage** (`/ui/storage`) lists every repository's stored bytes and
  files, largest first. A repository with a quota or cache budget gets a
  meter, and an "over" badge once it reaches the limit. Admins can
  **Recount usage**, which runs the reconcile and corrects any drift.
- **Retention runs** (`/ui/retention`) lists runs newest first: mode,
  state, who started it and counts. Admins can **Start retention run**: a
  dry run by default; force overrides the brake and arming and needs a
  deleting run; the run can be limited to one repository. A deleting run
  is confirmed on its own page first. A run's page (`/ui/retention/<id>`)
  shows its summary per repository (armed, reported only, braked, counts,
  bytes), then its items, filtered by repository and action and paged 100
  at a time. While a run is going, the page says so.
- **Garbage collection** (`/ui/gc`) lists runs. Admins can **Start
  garbage collection** as a dry run (the default) or a delete; force N
  works only with delete, and N must be the eligible count from a recent
  dry run. A run's page (`/ui/gc/<id>`) shows the listed, eligible,
  marked and deleted counts with bytes, and the skipped counts by reason.
- **Trash** (`/ui/trash`, ADR 0137) lists what was deleted from hosted
  repositories and can still be restored, newest first: when, by whom and
  through what (a client, an administrator or retention), the files and bytes,
  and when the entry is purged. It filters by repository, package or path, who
  deleted, cause and date, and says how much each repository holds. **Restore**
  puts a version or file back as it was published; a version or path that
  exists again is not replaced, and the page says so. **Purge** deletes one
  entry for good, and **Empty the trash** all of a repository's, each after a
  confirmation page that lists what goes. Admins see every repository's trash;
  a maintainer sees their repository's (`/ui/trash?repo=<name>`), and reaches it
  from the page of its content. The confirmation page of a delete says whether
  the delete goes to the trash and for how long, or is final. The trash is off
  unless the configuration turns it on; see docs/operations.md, "Trash can".

- **Background jobs** (`/ui/jobs`, ADR 0116) lists the periodic work of all
  replicas: schedule and its configuration key, state (a disabled job names
  the setting), last run with its outcome, last success and the latest time of
  the next run. Admins can **Run now**: the run the schedule would start, in
  the configured mode. A job that deletes content or audit events is confirmed
  on its own page first. Schedules are changed in the configuration file.
- **Webhooks** (`/ui/webhooks`, ADR 0068) lists the configured webhooks with
  how many deliveries wait or are dead, then the deliveries, newest first,
  filtered by webhook, event and state. Of a URL only the scheme and host are
  shown. A delivery's page (`/ui/webhooks/deliveries/<id>`) shows its
  attempts, the last status or error and the JSON body. Admins can **Send
  test** and **Send again** a finished delivery; viewers see that an attempt
  failed, not why.

Runs started from the UI are recorded with trigger `api` and audited as
the API's. Without a service on this server, a list page says the feature
is not enabled; a busy run or recount answers 409 with a plain message.

## Retention on repository pages

A repository with a `retention:` block (ADR 0040) shows it on its page,
with its arming state (a changed block is reported on, not applied, until
it has been unchanged for `retention.arm_after`), the last run that
reported on it (mode, counts, brake) and up to 50 of that run's units with
their action and reason; the rest are linked as JSON. Runs are started from
the admin API or `stowhouse retention`.

A repository page also shows a Storage row: the bytes and files it
references and, with `quota.max_bytes` or `cache.max_bytes` set (ADR 0044),
the percentage of that limit, marked "over" past it. A proxy with only a
cache budget shows the retention section too, since retention evicts it.
Eviction runs of a proxy with `cache.evict_interval` appear in the same
run list, with trigger `evict` or `fill`. On the repository page the
retention section reports the block's arming and last report from
retention runs only, and such a proxy gets an "Eviction on its own
schedule" part below it with eviction's own arming and its last eviction
run. The proxy form has no field for
the `cache` and `retention` blocks; editing a runtime proxy through it
keeps both.

## Runtime repositories

- **Create repository.** Admins have a *Create repository* button in the
  top bar of every page while `runtime_repositories.enabled` is true
  (viewers never see it; with runtime repositories off nobody does). It
  opens a chooser (`/ui/new`) of the three types: *Remote (proxy)*
  (`/ui/remotes/new`), *Hosted* (`/ui/new/hosted`) and *Group*
  (`/ui/new/group`), each a form described below. The chooser and the
  forms answer a viewer with 403 and, with runtime repositories off, with
  the same "disabled" page as the remote form.
- **Create** a remote at *Repositories > New remote* (`/ui/remotes/new`):
  name, format (npm, pypi, go, cargo, maven, oci, helm, nuget, conda, rubygems, terraform, composer, conan, generic), upstream URL, policy
  rules (from the file's `policy.rules`), dry-run, anonymous read, the
  upstream connection (online, or offline: `upstream.offline`), and in
  *Advanced* the
  timeouts, cache lifetimes, breaker, size limits, `artifact_hosts` and,
  for oci, `token_realm_hosts` (Docker Hub needs `auth.docker.io` there; its blob CDN
  hosts are the default artifact hosts). Blank fields
  take the same defaults as an omitted key in the file. The candidate is
  validated merged with the file by the same code that validates the file,
  so a name taken by a file repository or an unknown rule is refused next
  to its field. An apt remote needs its archive keys and distributions,
  which the form has no fields for: create it with the API or the JSON
  mode (`apt.keys` inline; `apt.keyring_files` is refused at runtime).
  The same goes for an rpm remote (`rpm.keys`, `rpm.filter_metadata`) and
  an apk one (`apk.keys`, `apk.signing_key`).
  With `upstream_credentials.dir` set, *Upstream credential* offers the
  credentials found there with the hosts each may be sent to; a repository
  whose credential cannot be used says so on its page and has a "no upstream
  credential" badge in the list.
  `upstream.include` and `upstream.exclude` have no fields either: set them
  in JSON mode; an edit through the form keeps them. The same goes for a
  generic remote's `generic.immutable` and `generic.checksums`, and for a
  maven remote's `maven.require_checksums` and `maven.version_policy`.
  An offline repository has an "offline" badge on its page and in the list
  (operations.md, "Taking a proxy offline"). `upstream.proxy_url`, `ca_file`
  and the client certificate are refused at runtime; the page of a file
  repository shows them, the proxy's credentials only as "from the
  environment".
- **Edit as JSON.** The new and edit pages have a *JSON* mode
  (`/ui/remotes/new/json`, `/ui/repositories/<name>/edit/json`): one text
  box holding the whole repository in the stored JSON form, with the
  file's field names and value syntax (durations as `"5m0s"` or `"24h"`).
  Use it for settings the form does not show, such as a go repository's
  `go` block (checksum database, `private_patterns`). Unknown fields are
  refused, so a misspelt key is an error rather than a dropped setting.
  It goes through the same validation, CSRF check and version
  precondition as the form; a refused save lists every problem by path
  (`upstream.timeout: ...`) above the text box and keeps your text. On an
  edit the name and format cannot change (an omitted `name` means the
  repository's own); create a new remote instead.
- **Hosted and group repositories** have their own create forms. The
  hosted form (`/ui/new/hosted`) has the format (npm, pypi, maven,
  generic, oci, helm, nuget, conda, rubygems, terraform, composer, conan, and apt,
  rpm and apk, which sign with a key chosen from the configuration file's
  [`signing_keys`](operations.md#signing-keys-for-runtime-repositories)),
  name, deployment policy (`disable_redeploy`
  by default, `allow_redeploy`, `read_only`), upload limit in bytes (empty
  for the default: 512 MiB, 10 GiB for oci), policy rules and policy mode.
  The group form (`/ui/new/group`) has the format (npm, pypi, maven,
  generic, oci, and apt, rpm and apk with a signing key), name, the members one name per line in the order they
  are asked (the form lists the repositories that can be members) and the
  writable member (empty for a read-only group). Both go through the same
  validation as `POST /api/v1/repositories`: a refused form comes back as
  submitted with each problem next to its field (an unknown member, a
  member of another format, a writable member that is not hosted, a
  format that has no such type), and problems with settings the form does
  not show above it. Settings without a field (a `maven` block with a
  hosted repository's or group's `version_policy`, a hosted `oci` block, retention, a quota, a group's `exclusive`
  patterns) are set in JSON mode, which each form links to with a
  starting text of its type (`/ui/remotes/new/json?type=hosted&format=npm`).
  They are edited in JSON mode: `"type": "hosted"` with an optional `hosted`
  block, or `"type": "group"` with `group.members` and
  `group.writable_member` (operations.md, "Hosted repositories" and "Group
  repositories"); an oci group's members are oci repositories, and its page
  shows its registry prefix, `<base_url>/v2/<name>/` (operations.md, "OCI
  groups"). Their pages show the type, the deployment policy and
  upload limit, or the members in order; *Edit* opens JSON mode, since the
  remote form holds a proxy's settings. A hosted repository's page lists
  its published packages, each linking to its versions and files as JSON
  (`/api/v1/hosted/...`). A runtime repository that a runtime group names
  cannot be deleted, nor changed to a format or type the group cannot
  serve (409 naming the groups).
- **Every replica** checks a generation counter every `poll_interval`
  (default 5s) and, when it changed, loads the runtime repositories and
  swaps its routing table at once. The replica that made the change serves
  it immediately; the others within one poll interval. Requests in flight
  on a changed or deleted repository finish on the old settings.
- **Versions.** Each runtime repository has a version (its `ETag`). An edit
  or delete must name the version it was based on (the form does this; the
  API needs `If-Match`). If someone changed the repository meanwhile, the
  write is refused (412) instead of overwriting their change. Versions
  never repeat for a name, even after a delete and re-create.
- **History.** Every create, update and delete is recorded with who made
  it and the full settings (repository page, or
  `/api/v1/repositories/<name>/history`).
- **Invalid repositories.** A stored repository that no longer validates
  (say a file change removed a rule it names) is not served, logged at
  ERROR and shown by `stowhouse_runtime_repository_invalid{repo}`. It never
  stops a replica from starting. Fix the file or edit the repository.
- **Export.** *Export* (`/ui/export`) or `GET /api/v1/export/repositories`
  returns the runtime repositories as a `repositories:` list in the file's
  schema. *Download repositories.yaml* on the export page
  (`/ui/export.yaml`, admins only) saves the same YAML as a file; both it
  and the API answer `Content-Disposition: attachment;
  filename="repositories.yaml"`. To move them into Git, paste the list into the file, deploy, then
  delete the runtime copies (a runtime repository may not share a name
  with a file one, so delete first or rename).
- **Tokens.** With runtime repositories on, a token may name a repository
  that does not exist yet (it grants nothing until it does), and `["*"]`
  covers runtime repositories.

## Global settings

**Global settings** (`/ui/settings`, last in the navigation) shows the
effective configuration: what the configuration file sets outside
`repositories`, with defaults applied. It is read-only for admins and
viewers alike. Global settings are the file's (ADR 0007), so to change one,
change the file and restart; editing them at runtime would need an ADR of
its own, as runtime repositories had (ADR 0014).

- Four tabs: **General** (`server`, `storage`, `policy`, `osv`, `scan`,
  `supply_chain`, `audit`, `metrics`, `runtime_repositories` and any
  section no other tab takes), **OIDC & identity** (`auth`, `ui`),
  **Usage & export** (`usage`, `access`, `replication`) and
  **Retention & GC** (`retention`, `gc`). `?tab=identity`, `usage` or
  `retention` opens a tab.
  With `replication.config`, **Usage & export** starts with the state of taking
  over the other installation's configuration and lists what was refused.
- Each row is one value under its file key (`policy.dry_run`,
  `auth.anonymous_read`, `scan.scanners[0].name`) with its source: `file`,
  or `flag` for `server.listen` when `stowhouse serve -listen` replaced
  it (changing the file does not change it while the flag is given).
  Durations read as Go prints them (`24h0m0s`), sizes
  in bytes. A list is in brackets with its strings quoted
  (`["admins", "dev"]`); an empty list reads `[]`. A block that is not
  configured (`ui.oidc`, `storage.blob.s3`, `.azure`, `.gcs`) and an empty string read
  "not set".
- Never shown, here or by the API: the names of the environment variables
  that hold secrets (every `_env` key: the Postgres DSN, S3 and Azure keys,
  the OIDC client secret), `ui.ldap.bind_dn`, a scanner's `args` and `env`,
  and the credentials, query
  and fragment of a URL. They read "redacted" or, for a URL, "partly
  redacted". A value under a URL key (`url`, `*_url`, `endpoint`,
  `issuer`) that is not an absolute URL with a scheme and a host, such as
  `//user:token@host/feed` or `host:9000`, is redacted whole, and so is a
  value under any other key that looks like a URL or carries
  `user:password@` and cannot be taken apart. Secrets themselves are not
  in the configuration at all.
- `auth.tokens`, `auth.federation`, `policy.rules`, `webhooks.endpoints` and
  `audit.forward` are counts. Rules
  and workload identity rules link to their pages; static tokens are not
  listed anywhere.
- `ui.title` and `ui.banner` are shown whole, since they are public anyway.
- stowhouse has no region, and no setting for the minimum
  TLS version, which is 1.2 with `server.tls`: `server.base_url` is the
  registry's address, `policy.dry_run` the default policy mode and
  `auth.anonymous_read` whether anonymous pulls are allowed from the
  repositories that do not set their own `anonymous_read`.

## Runtime policy rules

Runtime rules are on with `runtime_repositories.enabled`; there is no
second switch.

- **Policies** (`/ui/policies`) lists every rule: name, type, settings,
  source (`file` or `runtime`), the repositories that name it, and whether
  it is enforcing, in rule dry-run, or not applied.
- **Create** a rule at *Policies > New rule* (`/ui/policies/new`): name,
  type (such as `osv-malicious`, `min-age` or `package-list`), minimum age (`72h`, `7d`), on error
  (`fail-closed` or `fail-open`) and rule dry-run. These are the fields of
  `policy.rules` in the file, validated by the same code. A rule type with
  a parameter block (the M4 types, ADR 0024) adds a *Parameters (JSON)*
  field: the block as a JSON object with the file's field names, parsed
  strictly, with errors inside it shown on that field. The field appears
  only when such a type is available, and the rule page shows the block.
  For `provenance` and `signature` rules (ADR 0034) it holds
  `identities`, `keys` (PEM strings, newlines as `\n`) and the other
  fields of the file's `provenance:` or `signature:` block. For a `licence`
  rule that reads Maven POMs (ADR 0090): `{"allow": ["MIT"], "on_unknown":
  "deny", "sources": ["pom"]}`.
  *Stages* and *Packages* narrow the rule (ADR 0113): none ticked is every
  stage, and an empty field every package. The API takes them as `stages` and
  `packages`, and refuses an empty list.
- **Edit or delete** it from its page (`/ui/rules/<name>`, then `edit` or
  `delete`). The name cannot change. Edits carry the version, as for
  repositories.
- **The file wins.** A runtime rule may not take the name of a rule in the
  file. File rules are read-only here: nothing in the UI or the API
  changes one at runtime.
- **Edit a file rule** (admins). A file rule's page has *Edit in file*,
  which opens the same form at `/ui/rules/<name>/edit` filled with the
  rule's effective settings; the name cannot change, and every rule type
  the file may use is offered, `wasm` included. Submitting it stores,
  applies and audits nothing. The edit is validated as a write would be:
  by the file's own validation with the edit in place of the rule (so the
  file's repositories naming it are checked too), and, with runtime state
  enabled, refused when a runtime repository naming the rule would stop
  validating. Errors are shown by field as on the other rule forms. A
  valid edit shows the rule as a `policy: rules:` block in the file's
  schema with its defaults written out, the same YAML as the rules export,
  and a `+`/`-` line diff against the rule in the file now. *Download
  <name>.yaml* saves the block (it posts the form again, so it needs no
  script), and *Change it again* returns to the form with the values. The
  change takes effect when the configuration file is updated and rolled
  out.
- **Who can name it.** Runtime repositories may name file rules and
  runtime rules; the remote form's rule picker offers both. Repositories
  in the file may name only the file's rules, so the file still validates
  on its own at startup.
- **In use.** A rule that runtime repositories name cannot be deleted. The
  refusal (409) names them; remove the rule from their policy first.
- **Every replica** applies a rule change within one poll interval. It
  rebuilds exactly the runtime repositories that name the rule; file
  repositories are never touched.
- **Invalid rules.** A stored rule that no longer validates (say the file
  now has a rule of its name) is not applied, logged at ERROR and shown by
  `stowhouse_runtime_rule_invalid{rule}`. The runtime repositories naming
  it become invalid too and are not served. Fix the file or the rule.
- **Export.** The export page also shows the runtime rules as a `policy:
  rules:` block. *Download rules.yaml* (`/ui/export-rules.yaml`) or
  `GET /api/v1/export/rules` saves it as `rules.yaml`. To move rules into
  Git, delete the runtime copies first (the names would clash), then add
  them to the file.

## Versions, diff and restore

Runtime repositories and rules share one version counter, so a version
never repeats, across names or kinds.

- **History.** Each entry on a repository or rule page links to its
  version page (`/ui/repositories/<name>/history/<id>`,
  `/ui/rules/<name>/history/<id>`). It shows who made the change and when,
  the settings after it (for a delete, the settings it removed) as JSON,
  and a diff against the previous change of the same object. The diff is
  of the JSON with sorted keys, one line per setting, marked `+` and `-`.
- **Restore.** An admin restores a version from its page. Restoring writes
  those settings back as a new change, recorded as `restore` from the
  version it restored. If the object exists, the restore replaces it and
  needs its current version (the form carries it; the API needs
  `If-Match`). If it was deleted, the restore creates it again. A restore
  is validated like any other change, against today's file and rules, so
  a version that no longer fits is refused with the reasons.
- **Changes** (`/ui/changes`, `GET /api/v1/changes`) lists every change to
  runtime repositories and rules, newest first, filtered by kind if you
  like. Use it to find something that was deleted: its last change still
  links to its version pages.

## Robot tokens

Robot tokens are tokens for CI and other automation that admins create at
runtime (operations.md, "Robot tokens"; ADR 0020). Their pages call the
same service as `/api/v1/tokens`, so they validate, apply and audit
exactly as the API does.

- **Tokens** (`/ui/tokens`) lists every robot token, revoked ones
  included: its repositories, scopes, path patterns, state (`active`,
  `expired` or `revoked`), expiry, who created it and when, and when it
  was last used (recorded at most once a minute). **Owner** is the user
  a personal token belongs to (ADR 0062), or `service token` for one with
  no owner. An admin sees the owner's username or name, linked to the
  user's page, and whether the user is disabled; a viewer, whom the API
  refuses the users, sees only the number the API gives as
  `owner_user_id`. A token's page
  (`/ui/tokens/<name>`) shows the same, plus when it was revoked. Viewers
  see both; neither ever shows a token or its digest.
- **Create** a token at *Tokens > New token* (`/ui/robots/new`): name,
  repositories (separated by commas or spaces, or `*`), scopes (`read`,
  `write`, `delete`, `viewer`, `admin`; independent of each other), path patterns
  (one per line, empty for every path), the address ranges it is accepted from (one per
  line, empty for every address; [operations.md](operations.md#address-ranges-of-tokens))
  and expiry. The expiry is a
  duration from now (`90d` or `720h`), a date
  (`2027-01-31`, midnight UTC), an RFC 3339 time or `never`. Empty means
  `auth.default_token_lifetime`, else `auth.max_token_lifetime`, else never;
  the form says which. It starts at the default lifetime, or 90 days without
  one, and never above the maximum. The token is validated like a token in the file, so a configuration token's
  name, `admin` or `viewer` without repositories `*` or a bad pattern is refused next
  to its field.
- **The token is shown once**, on the page that answers the create, in a
  read-only box that one click selects for copying. It is not in any URL,
  any later page or the database (only its SHA-256 is stored), and the
  page is `no-store`. Reloading that page resubmits the form, which is
  refused because a token name is never reused, so it cannot show the
  token again or create a second one. If the token is lost, revoke it and
  create another.
- **Revoke** a token from its page (`/ui/tokens/<name>/revoke`, then
  confirm). This replica refuses it at once and every other replica within
  `poll_interval`. A revoked token stays listed and its name is not
  reused. Revoking one that is already revoked changes nothing.
- **Rotate** a token from its page (`/ui/tokens/<name>/rotate`): it gets a
  new secret, shown once as after a create, and keeps its name, owner and
  grants (ADR 0083). *Overlap* is how long the old secret still works, `24h`
  unless changed, at most `7d`; `0` ends it at once. *Expires* left empty
  gives the token as long as it had before, counted from now. While two
  secrets work, the list and the token's page say so, and only an overlap of
  0 rotates again. The button is there for whoever may rotate: an admin for a
  service token, and for a personal token its owner alone. Reloading the
  answer does not rotate again. See operations.md, "Rotating a token".
- **Over the maximum lifetime** marks an active token that was given longer
  to live than `auth.max_token_lifetime` allows now.
- **Grants cannot change.** The API has no update for a token: to change
  one's repositories, scopes, paths or address ranges, create a new token and revoke the old
  one.
- **Audit.** Every create, rotation and revoke is in the audit log as
  `token_create`, `token_rotate` or `token_revoke`, with whoever did it as principal and the
  token's grants, never the token.

- **npm login** (`/ui/npm-login`, ADR 0069) is where the link of `npm login`
  leads. It shows the repository npm asks a token for, the address and client
  it asks from and until when, and approves or denies. Opening it changes
  nothing. A box, unticked, lets the token publish; it is there only for those
  who may. If the login was started at another address than the browser's, a
  second box must be ticked. It is for whoever may create tokens, signed in as
  a user; a bearer token cannot approve. See operations.md, "npm login, logout
  and audit".

With `auth.repository_roles.enabled` (ADR 0063) these pages are for everyone
who can sign in, each for **their own tokens**:

- Someone who is not an admin, a viewer included, sees, creates and revokes
  the tokens they own, and rotates them. Any other answers 404, as one that does not exist.
- Their form has a box for each scope they hold on each repository, in place
  of the repositories and scopes fields. A viewer also has the boxes of
  *every repository*. What they hold is read from the database again when the
  form is posted, so a role taken away meanwhile is refused next to the boxes.
- A token with different scopes on different repositories shows them per
  repository (*May do*). Admins create one through the API's `grants`; their
  form is unchanged.
- A token never does more than its owner can at the time (operations.md,
  "Personal tokens"). The pages show what it was created with.

## Users

The user pages (ADR 0062) are for admins only; a viewer gets 403, as from
`/api/v1/users`, and no navigation entry. They call the same service as the
API, so a change has the same effect and audit events either way
([ADR 0071](adr/0071-user-management.md)).

- **Users** (`/ui/users`) lists everyone who has signed in and every local
  user, disabled ones included, by number, 50 to a page: username (local)
  or subject (SSO), kind, name, email, role, state, last sign-in and how
  many of the robot tokens they own are active. A local and an SSO user
  with the same email are two users, never merged; on one page of the list
  they stand next to each other. Name and email come from the identity
  provider and are for display only.
- **A user's page** (`/ui/users/<id>`) adds the issuer, when the user was
  created and disabled, whether a password change is due, and the tokens
  they own. No page shows a password hash or the lockout state.
- **Disable** a user from their page (`/ui/users/<id>/disable`, then
  confirm). Their sessions end at once and they cannot sign in until an
  admin enables them again. The
  box to revoke their tokens is checked by default; unchecked, the tokens
  keep working, and the user's page offers to revoke them later. Service
  tokens are never touched. You can disable your own user, which the page
  warns about: you are signed out.
- **Enable** a disabled user from their page. Only the right to sign in comes
  back: revoked tokens stay revoked.
- **Access**, on a user's page, says what they may do and where it comes
  from: the global role, then each role on a single repository with its
  source (a binding on the user, or a group or app role they held at their
  last sign-in). See "Role bindings" below.
- **New local user** (`/ui/users/new`), while `ui.local_users.enabled`: a
  username, a role and a one-time password, which they must change at the
  first sign-in. Give it to them over a channel you trust; no page shows it
  again. A username is never used twice, not even after a delete.
- **Role** of a local user, on their page. A change ends their sessions; their
  tokens stay and may do no more than the new role. A single sign-on user's
  role comes from the identity provider's groups and cannot be set here.
- **Reset password** of a local user sets a one-time password, ends their
  sessions and clears a lockout. Tick the box to revoke their tokens too when
  somebody else may have known the password. For your own user the button
  leads to the page that asks for the current password.
- **Reset two-step sign-in** of a local user who lost their app and their recovery
  codes. Make sure that it is them who asks. It removes both and ends their
  sessions; the password alone signs them in then, or, where it is required, lets
  them set it up again. For your own user the button leads to the page that asks
  for the password and a code.
- **Sessions**, on a user's page, lists where they are signed in, as
  [Your sessions](#your-sessions) does, and ends one or all. They can sign in
  again: to keep somebody out, reset the password or disable the user.
- **Clear lockout** ends the wait after repeated wrong passwords or codes. The page
  does not say whether there is one.
- **Delete** a user from their page, then confirm. Sessions, role bindings and
  password go and their tokens are revoked. The record stays, off the list
  (*show deleted users* brings it up), so that the audit log keeps naming
  them. A local user cannot be brought back. A single sign-on user cannot
  sign in again until an admin enables them, and then starts with no token
  and no binding.
- **The last admin** who can sign in cannot be disabled, deleted or demoted:
  create or enable another first. Local admins count only while local users
  are on, single sign-on admins only for the issuers in `ui.oidc` and `ui.oidc_providers`, and a
  directory's or a reverse proxy's only for the current `ui.ldap.name` or
  `ui.proxy_sign_in.name`.

## Role bindings

A role binding (ADR 0063) gives a user, or everyone with a group or app role
of the identity provider, a role on one repository on top of their global
role. The pages are for admins only, like the user pages, because they show
who may do what. Set-up with Entra ID, the upgrade order and rollback are in
[operations.md](operations.md#roles-per-repository).

| Role | May |
|---|---|
| `reader` | read, browse and search the repository |
| `publisher` | also publish to it |
| `maintainer` | also delete from it |

- **Role bindings** (`/ui/role-bindings`) lists them by number, 50 to a page,
  filtered by repository or by group or app role. A user's own bindings are
  on their page. **Effect** says whether a binding is `in effect`, `adds
  nothing` because the user's global role gives it already, or `grants
  nothing` and why: the key is off, the configuration file no longer declares
  the repository (or now declares another one of its name), the value is of
  an issuer that is not in `ui.oidc`, `ui.oidc_providers`, `ui.ldap` or `ui.proxy_sign_in` now, or the user is disabled.
- **Create** one at *Role bindings > New role binding*, or from a
  repository's or a user's page. Choose the repository, then either type one
  value of the groups claim, exactly as the identity provider sends it,
  or choose a user. With `ui.ldap` a group of the directory works too, by its DN,
  and with `ui.proxy_sign_in` one that the proxy sends;
  where there are several of these the form asks which it is. **Whoever controls a group's name in the identity
  provider controls the access**, so bind an app role or a group's object ID,
  not a display name. The value need not be known to stowhouse yet; a
  mistyped one gives nobody anything.
- **A group repository** takes only `reader`, and its readers read every
  member through it, also members added later: the group's form says so.
  To let someone publish through a group, bind them to its writable member.
- **Change** the role or **delete** the binding from its page. Both act at the
  next request, in open sessions too; tokens follow on the other replicas
  within `poll_interval`. The subject and the repository of a binding never
  change.
- **A repository's page** shows admins its bindings, and the page that
  deletes a runtime repository says how many go with it. A repository
  created or restored under the name later starts with none.
- **A repository open to anonymous reads** (`anonymous_read`) is read by
  everyone by its URL, so `reader` there limits only the API and this UI. The
  page says so when there is one.
- **With `auth.repository_roles.enabled` off** (the default) no binding grants
  anything and none can be created or changed. Listing and deleting work.
- **Audit.** Every write is in the audit log as `role_binding_create`,
  `role_binding_update` or `role_binding_delete`, with the admin as principal,
  the repository as the name and the role and subject in the reason. The
  bindings a repository's delete removes have no event of their own.

## User groups and custom roles

With `auth.repository_roles.enabled`
([ADR 0139](adr/0139-groups-custom-roles-and-scoped-bindings.md)) a role
binding can name more than a user and one of three roles. The pages are for
admins only.

- **Roles** (`/ui/roles`) lists the built-in roles and the custom ones with
  what each allows. *New custom role* takes a name, which cannot change later
  because bindings hold it, and the actions: `read` (always), `write`,
  `annotate`, `promote`, `delete`, `audit`. `write` needs `annotate` and
  `promote`. A change holds from the next request for everyone the role is
  bound to. A role that a binding names cannot be deleted. No role changes a
  repository's settings, rules or members.
- **User groups** (`/ui/user-groups`) lists the groups. A group's page has
  its settings, the members added there with a button to remove each, a form
  to add a user, and the role bindings on the group. *Members from an
  identity provider* takes one group or app role per line (with several
  providers, `issuer | value`): whoever held it at their last sign-in is a
  member, and is not listed on the group's page; their own page shows the
  group. **Whoever controls that group in the identity provider controls what
  the user group gives.** Deleting a group deletes the bindings on it.
- **The role binding form** offers the user groups beside a user and a group
  or app role, and the custom roles beside the three. Under *Or several
  repositories by name, or only some paths* it takes names or patterns
  (`npm-*`, or `*` for every repository) in place of the one repository, and
  patterns of packages or paths to include and to leave out, as on a token.
  A binding on names covers a repository created later under a matching name.
- **A user's page** shows the groups whose bindings count for them, and each
  binding with where it comes from.
- **Audit.** `custom_role_create`, `custom_role_update`, `custom_role_delete`,
  `user_group_create`, `user_group_update`, `user_group_delete`,
  `user_group_member_add` and `user_group_member_remove`.

## Admin API

JSON under `/api/v1/`, authenticated by the session cookie (browsers) or
`Authorization: Bearer <token>` with the `admin` scope, or the `viewer`
scope for reads. Errors are `{"error": "...", "field": "...", "code":
"..."}` with a matching status; `field` names the offending setting on a
400, and `code` is the stable kind of error for automation (`exists`,
`read_only`, `stale`, `in_use`, ...; the full list is in the OpenAPI
document). Request bodies are limited to 64 KiB and unknown JSON fields
are refused.

The contract is the OpenAPI 3.1 document
[`internal/api/openapi.yaml`](../internal/api/openapi.yaml), also served
at `GET /api/v1/openapi.yaml` to any signed-in caller or token with
`admin` or `viewer` ([ADR 0046](adr/0046-admin-api-contract.md)).
`/api/v1` only changes additively: new operations, optional fields and
error codes; clients ignore response fields they do not know. Names are
the identifiers (never renamed); runtime objects carry their version as
`ETag`, and a `PUT` retried with an old `If-Match` but the body already
stored answers 200 without a write. Reads go to the database, so a `GET`
on any replica sees a write at once.

| Method and path | Who | What |
|---|---|---|
| `GET /api/v1/openapi.yaml` | any | This API's OpenAPI 3.1 document (`application/yaml`) |
| `GET /api/v1/me` | any, and role `none` | The caller: `principal`, `role` (`admin`, `viewer` or `none`), `repository_roles` (`[{repository, role}]`, by name; only for a user's session and with `auth.repository_roles.enabled`), `auth` (`session` or `token`), `can_write`; `csrf_token` for a session; `user_id` for a session of a user (ADR 0062), absent for a token |
| `GET /api/v1/repositories` | any, reader | Every repository with `source` (`file`, `runtime`), effective `config` (defaults applied), effective `dry_run` and `anonymous_read`, and for runtime ones `version`, `created_by`, `updated_by` and times |
| `GET /api/v1/repositories/{name}` | any, reader | One repository; a runtime one has `ETag: "<version>"`. For role `none`, here and in the list, only `name`, `format`, `type` and `url` |
| `GET /api/v1/repositories/{name}/client-config` | any, reader | The CLI setup page's configuration for the repository: `url`, `anonymous_read`, `publishes`, `publish_to` (a writable group's member), `token_env`, `token_placeholder` and `snippets`, each `{id, title, where, text, note}`. Never a token. Snippet texts are for people and may change between releases; 404 for an unknown repository |
| `GET /api/v1/profiles/{name}/client-config` | a token that may read the repositories, no session | The client configuration of a profile's repositories as files for a home directory, with token placeholders ([Agent sandboxes](operations.md#agent-sandboxes)). `complete` is false when a repository is left out; 404 when the token may read none |
| `POST /api/v1/repositories` | admin | Create a runtime repository (proxy, hosted or group): the file's repository schema as JSON. 201; 400 invalid (with `field`); 409 name exists |
| `PUT /api/v1/repositories/{name}` | admin | Replace it. Needs `If-Match: "<version>"`: 428 without, 412 stale; 409 for a file repository, or for a change of format or type that a runtime group naming it cannot serve |
| `DELETE /api/v1/repositories/{name}` | admin | Delete it. Same `If-Match` rules; 409 while a runtime group names it. A hosted repository's content stays and is served again by a repository re-created under the name |
| `GET /api/v1/repositories/{name}/history?limit=` | any | Change records, newest first, each with `action` (`create`, `update`, `delete`, `restore`) and `restored_from` |
| `GET /api/v1/repositories/{name}/history/{id}` | any | One change: `spec`, the `previous` settings (or null), `previous_id` and the `diff` as `{op, text}` lines. 404 for an unknown change or one of another repository |
| `POST /api/v1/repositories/{name}/history/{id}/restore` | admin | Restore that version. Over an existing repository: needs `If-Match` (428 without, 412 stale), 200. Of a deleted one: no `If-Match`, 201 (409 if it exists by then, 412 with an `If-Match`). 400 if it no longer validates; 409 for a file repository |
| `GET /api/v1/repositories/{name}/packages?prefix=&after=&limit=` | any, reader | Cached package names in byte order; `limit` default 50, at most 500; pass `next_after` as `after` for the next page |
| `GET /api/v1/repositories/{name}/versions?package=` | any, reader | A package's cached versions and files, each with its latest policy decision, plus recent decisions. A cached version has `downloads` and `last_downloaded` (ADR 0081; absent for none), and the answer `downloads_since`; all absent with `access.enabled: false` |
| `GET /api/v1/repositories/{name}/downloads?package=&limit=` | any, reader | The package's versions downloaded since `downloads_since`, most recent first (ADR 0081): `version` (a manifest digest for an image, empty for a generic file), `downloads`, `last_downloaded`; `truncated` when there are more than `limit` (default 50, at most 500). Proxy and hosted repositories of every format; 400 for a group, whose downloads count in its members |
| `GET /api/v1/audit?repo=&package=&version=&decision=&action=&principal=&agent_run=&agent_name=&run_id=&since=&until=&before=&limit=&format=` | any; maintainer, with `repo` naming the repository | Audit events newest first; pass `next_before` as `before` for the next page. An event of a personal token has `owner`, the id of the user who owned it, beside `principal`, and one of an [agent run](operations.md#tokens-for-agent-runs) `agent_run`, `agent_name` and `run_id`. `since` and `until` (exclusive) are RFC 3339 times or dates in UTC. `format=csv` streams every selected event, without `before` and `limit`; 429 `busy` while 4 exports run on the replica. See [Export](operations.md#export) |
| `GET /api/v1/settings` | any | The global settings of the effective configuration: `{settings: [{key, section, value, source, redacted}]}` (`source` is `file` or `flag`), redacted as on the Global settings page. Read-only: there is no write |
| `GET /api/v1/osv` | any | OSV feed state per ecosystem: last success, last attempt, records, last error; with `osv.vulnerabilities`, the same for the vulnerability records in `vulnerability_feeds`; with a feed of `exploit_feeds` on, its state in `exploit_feeds` (ADR 0099) |
| `GET /api/v1/refused?repo=&package=&rule=&since=&listings=&after=&limit=` | any; maintainer, with `repo` naming the repository | The versions policy refused (ADR 0105), the last refused first: `id`, `repository`, `ecosystem`, `package`, `version`, `cause` (`rule`, `error`, `held_name`, `built_in`), the last `decision`, `rule` and `reason`, `rules`, and the refusals counted as `requests`, `listings` and `unrecorded`. `since` is 7 days ago by default; `listings=true` adds versions nobody is known to have asked for, and `rule=upstream:patterns` shows the names a proxy's upstream patterns refuse, which are left out otherwise. `truncated` says that the log has more events than the 500000 read, and `since` in the answer where the count starts. Pass `next_after` as `after` |
| `GET /api/v1/refused/{id}` | any; maintainer of its repository | One refusal by its `id`, evaluated again from what is cached: `now`, and `proposals`, each the fields of a body for `POST /api/v1/approvals` and its `kind` (`approval` or `waiver`: leave it out of the body, and add an `id`, the reason and the expiry), or a `note` why there is none. 404 if unknown or not yours to read; 503 `busy` while too many evaluations run |
| `GET /api/v1/vulnerabilities/proxied?repo=&package=&severity=&advisory=&fixable=&offset=&limit=&format=` | any, reader | The cached versions of proxy repositories that OSV's vulnerability records cover (ADR 0072), each with its `findings`, their `cvss`, `kev`, `epss` and `known_since` (ADR 0099) their `gate` and `waiver` (ADR 0101); `enabled` is false without `osv.vulnerabilities`. A page examines at most 1,000 versions, so it can be short or empty and still have a `next_offset`. `format=csv` streams every finding, without `offset` and `limit`; 429 `busy` while 4 exports of findings and licences run on the replica, 400 without `osv.vulnerabilities` |
| `GET /api/v1/vulnerabilities.vex?repo=&package=&version=&format=` | any, reader | The findings of one repository (not a group) that are waived, or that a VEX document which counts is about, as a VEX document (ADR 0101): `format` `openvex` (default) or `cyclonedx`. 404 when there are none; 400 when there are more than 10,000; 429 `busy` as for the CSV exports |
| `GET /api/v1/packages/{repo}/{name}/{version}/vex` | any, reader | The VEX documents about bytes of the version (ADR 0101), whoever sent them, newest first: `format`, `author`, `file`, `artifact_digest`, `document_digest`, `source` (`upload`, `oci-referrer`), `created_by`, `counts` (whether a rule of the repository names the sender in `vex_from`) and `statements` |
| `PUT /api/v1/hosted/{repo}/vex/{name}/{version}?file=` | repository token, `write` | Send a VEX document about the version ([VEX documents](operations.md#vex-documents)). Served whatever `ui.enabled` says |
| `GET /api/v1/licences?repo=&licence=&identifier=&status=&source=&after=&limit=&format=` | any, reader | The licences declared in the repositories you may read (ADR 0089), one entry per licence and repository: `repository`, `format`, `licence` (an SPDX expression in a normal form, or what is declared instead), `status` (`recognised`, `unrecognised`, `none`, `unrecorded`), `identifiers`, `versions`, `components` and, for versions under a licence rule, `policy` (`outcome` `allowed` or `refused`, `rule`, `dry_run`, `exceptions`). `licence` is a whole expression in any spelling, `identifier` one that expressions name, `source` `declared` or `sbom`. `limit` default 50, at most 500; pass `next` as `after`, with the filters unchanged. `format=csv` streams everything. 400 for a report that ran over 10 seconds; 404 for an unknown `repo`. See [Licence report](operations.md#licence-report) |
| `GET /api/v1/licences/components?repo=&licence=&identifier=&status=&source=&after=&limit=&format=` | any, reader | What those count, one by one, with the same filters: the versions by repository, name and version, then the SBOM components, newest SBOM first: `repository`, `format`, `package`, `version`, `source`, `licence`, `status`, `identifiers`, `declared` (as stored; null when not recorded), `policy`, and for a component `component`, `file` and `sbom_id` |
| `GET /api/v1/search?q=&format=&repo=&sort=&offset=&limit=` | any, reader | Package search (ADR 0026) over the hosted and proxy repositories that exist, or only `repo` (a group: its members): `repository`, `format`, `name`, `version`, `description`, `keywords`, `updated_at` and the latest policy `decision` event (or null), best match first, or by `sort`: `name`, `repository` or `updated`, or one with `-` before it. `q` is words (all must match the name, keywords or description; `-word` excludes) or 3+ bytes of a name, and where Postgres has `pg_trgm` also 3+ bytes similar to a name (a misspelling); at most 256 bytes and 32 words (400 beyond, `field` `q`); empty lists everything. `limit` default 50, at most 100; pass `next_offset` as `offset` for the next page. 404 for an unknown `repo` |
| `GET /api/v1/search/assets?sha256=&sha1=&name=&group=&version=&property=&format=&repo=&sort=&after=&limit=` | any, reader | The stored files (ADR 0075) of the hosted repositories and proxy caches you may read, or only `repo` (a group: its members): `repository`, `format`, `name`, `group`, `version`, `path`, `size`, `sha256`, `sha1` (absent when not known) and `created_at`. One of `sha256` (64 hexadecimal digits, `sha256:` before it allowed), `sha1` (40), `name` (whole, or the part after its group), `group` (the part before the name's last `/` or `:`) and `property` (`key=value`, a custom property as it was written, up to 5 times) is required; what is given must all match, ignoring ASCII case but in a property. `name`, `group` and `version` may end in `*` for how they start (3 bytes of a name or group before it); no other character is special. `sort` is `name` (default), `version`, `repository`, `created` or `size`, or one with `-` before it. `limit` default 50, at most 500; pass `next` as `after`, with the other parameters unchanged, for the next page. There is no total, and policy is not asked. 400 for a missing or malformed search, or one that ran over 10 seconds; 404 for an unknown `repo` |
| `GET /api/v1/upstream-credentials` | admin | The credentials of `upstream_credentials.dir` as this replica has them (ADR 0088): `{configured, problem, credentials: [{name, type, hosts, repositories, loaded_at, problem}]}`, never a secret. Read-only: they are changed in the directory |
| `GET /api/v1/signing-keys` | admin | The keys of `signing_keys` as this replica has them (ADR 0111): `{keys: [{name, repositories, fingerprints, expired, problem}]}`, never a key |
| `GET /api/v1/rules` | any | Every rule, file then runtime, with `source`, effective `config` (defaults applied), `used_by` (file and runtime repositories naming it), and for runtime ones `version`, `created_by`, `updated_by`, times and any `problem` |
| `GET /api/v1/rules/{name}` | any | One rule; a runtime one has `ETag: "<version>"` |
| `POST /api/v1/rules` | admin | Create a runtime rule: the file's rule schema as JSON (`min_age: "72h"`). 201; 400 invalid (with `field`, such as `min_age`) or a file rule's name (`name`); 409 name exists |
| `PUT /api/v1/rules/{name}` | admin | Replace it. Needs `If-Match`: 428 without, 412 stale; 409 for a file rule |
| `DELETE /api/v1/rules/{name}` | admin | Delete it. Same `If-Match` rules; 409 while runtime repositories name it (the message names them) |
| `GET /api/v1/rules/{name}/history?limit=` | any | Change records, newest first, as for repositories |
| `GET /api/v1/rules/{name}/history/{id}` | any | One change with its previous settings and diff, as for repositories |
| `POST /api/v1/rules/{name}/history/{id}/restore` | admin | Restore that version, with the same `If-Match` rules and statuses as a repository restore |
| `GET /api/v1/changes?kind=&before=&limit=` | any | Changes to runtime repositories and rules, newest first, each with `kind` (`repository`, `rule`), `id`, `name`, `action`, `restored_from`, `actor`, `time`. `kind` filters (400 if unknown); `limit` default 50, at most 500; pass `next_before` as `before` for the next page |
| `GET /api/v1/export/repositories` | admin | Runtime repositories as YAML (`application/yaml`, as an attachment named `repositories.yaml`) |
| `GET /api/v1/export/rules` | admin | Runtime rules as a `policy: rules:` YAML block, as an attachment named `rules.yaml` |
| `GET /api/v1/tokens` | any | Robot tokens by name, revoked ones included: `repositories`, `scopes`, `paths`, `expires_at`, `created_by`, `created_at`, `revoked_at`, `last_used_at`, `active`, and `owner_user_id` for a personal token (absent for a service token). A rotated token has `rotated_at`, and `previous_secret_expires_at` while the secret before still works; `exceeds_max_lifetime: true` marks an active one given longer than `auth.max_token_lifetime`. Never the token or its digest. With `auth.repository_roles` on, a caller who is not an admin gets the tokens they own only; a `viewer` token that nobody owns still gets all. `grants` is present on a token with scopes per repository, and is then what counts: `repositories` and `scopes` list everything the grants name, which is more than the token may do. |
| `GET /api/v1/tokens/{name}` | any | One robot token; 404 if unknown, or not in the caller's list |
| `POST /api/v1/tokens` | admin | Create a robot token: `{"name", "repositories", "scopes", "paths", "expires_at"` (RFC 3339) or `"expires_in"` (`"720h"`, `"30d"`, `"never"`)`, "allowed_cidrs"}`, validated like a configuration token, with the same defaults: `scopes` left out is `["read"]` (an empty list is refused), `paths` left out is every path, `allowed_cidrs` left out is every address (an empty list is refused), and with no expiry it gets `auth.default_token_lifetime`, else `auth.max_token_lifetime`, else it never expires. Longer than the maximum, or `"never"` while there is one, is 400 at `expires_at`. 201 with the record and `token`, the plaintext `stw_` token, shown only this once; 400 invalid (with `field`), including a configuration token's name; 409 the name exists or existed (revoked names are not reused). A session of a user mints a personal token, owned by that user (`owner_user_id`); its scopes are capped by the user's role as the user row holds it now: a viewer's token may carry `read` and `viewer` only (400 on the scope, with its `field`), and a disabled user mints nothing (403). A bearer token, or a session without a user, mints a service token, which no disable revokes (ADR 0062) With `auth.repository_roles` on, a session of anyone with a role or a binding creates their own too, and `"grants": [{"repositories", "scopes"}]` may stand in place of `repositories` and `scopes`; each scope must be held by the owner on each repository now, else 400 at the field (`grants[0].scopes[1]`). |
| `POST /api/v1/tokens/{name}/rotate` | admin | Give it a new secret (ADR 0083), with an optional `{"overlap", "expires_at"` or `"expires_in"}`: `overlap` is how long the old one still works (default `"24h"`, at most `"7d"`, `"0"` ends it at once); without an expiry the token gets the lifetime it had, from now, cut to `auth.max_token_lifetime`. 200 with the record and `token`, the new `stw_` token, shown only this once. 409 `busy` while an earlier overlap runs, unless `overlap` is `"0"`; 409 `conflict` if it is revoked or expired, or another rotation or a revoke came first; 404 if unknown. A personal token is rotated by a session of its owner only: 403 for an admin, and for every bearer token. With `auth.repository_roles` on, a session rotates its user's own; another's is 404. Audited as `token_rotate` |
| `GET /api/v1/federation` | any | Every workload identity federation rule, file then runtime, with `source`, effective `config` (the file's rule schema, defaults applied) and for runtime ones `version`, `created_by`, `updated_by`, times and any `problem`; `shadowed: true` on a stored runtime rule whose name a file rule has taken (not applied; delete it) |
| `GET /api/v1/federation/{name}` | any | One federation rule; a runtime one has `ETag: "<version>"`. A file rule hides a runtime rule of its name |
| `POST /api/v1/federation` | admin | Create a runtime federation rule: the file's `auth.federation` rule schema as JSON, without `jwks_file`, `ca_file` or `bearer_token_file`. Applied by this replica at once and by the others within `runtime_repositories.poll_interval`. 201; 400 invalid (with `field`), a file rule's name, or an internal issuer address without `allow_private_upstreams`; 409 name exists |
| `PUT /api/v1/federation/{name}` | admin | Replace it. Needs `If-Match`: 428 without, 412 stale; 409 for a file rule |
| `DELETE /api/v1/federation/{name}` | admin | Delete it: its workloads are refused by this replica at once and by the others within the poll interval. Same `If-Match` rules. Also deletes a shadowed runtime rule; 409 for a name only the file has |
| `GET /api/v1/federation/{name}/history?limit=` | any | Change records, newest first, each with `action` (`create`, `update`, `delete`), `actor`, `time` and `config` |
| `GET /api/v1/export/federation` | admin | Runtime federation rules as an `auth: federation:` YAML block, as an attachment named `federation.yaml` |
| `DELETE /api/v1/tokens/{name}` | admin | Revoke it: refused at once by this replica and within `runtime_repositories.poll_interval` by the others. 200 with the record, also when it was already revoked; 404 if unknown With `auth.repository_roles` on, a session revokes its user's own too; another's is 404. |
| `GET /api/v1/users?deleted=&after=&limit=` | admin | Users by id, disabled ones included (ADR 0062): `id`, `kind` (`local` or `sso`), `username` or `issuer` and `subject`, `role`, `display_name`, `email`, `must_change_password`, `password_changed_at` (local users), `mfa_enrolled_at`, `created_at`, `last_sign_in_at`, `disabled_at`, `disabled`, `deleted_at`. Deleted users only with `deleted=true`. Never a password hash or the lockout state. Pass `next_after` as `after`. Viewers get 403: the list names every person who signs in |
| `POST /api/v1/users` | admin | Create a local user (ADR 0071): `{"username", "role", "password"}` and optionally `"display_name"`, `"email"`. The password must be changed at the first sign-in and is never returned. Audited as `user_create`. 201 with `Location`; 409 `exists` for a username anyone has or had, `disabled` with `ui.local_users.enabled` off; 503 `busy` when too many passwords are being hashed |
| `GET /api/v1/users/{id}` | admin | One user, deleted ones too; 404 if unknown |
| `PUT /api/v1/users/{id}/role` | admin | `{"role": "admin"}`, `viewer` or `none` (with `auth.repository_roles.enabled`), for a local user: ends their sessions, keeps their tokens, capped by the new role. Audited as `user_role_change`. 200 with the user; 409 `unsupported` for an SSO user, `last_admin` |
| `PUT /api/v1/users/{id}/password` | admin | Give a local user a one-time password: `{"password", "revoke_tokens"` (default `false`)`}`. Ends their sessions and clears a lockout; a disabled user stays disabled. Audited as `user_password_reset`. 200 with the `user` and the `revoked_tokens`; 409 `unsupported` for an SSO user and for your own user, `disabled` with `ui.local_users.enabled` off; 503 `busy` |
| `POST /api/v1/users/{id}/unlock` | admin | Clear a local user's failed sign-ins and lockout, of the password and of two-step sign-in's codes; no body. Audited as `user_unlock`. 200 with the user; 409 `unsupported` for an SSO user |
| `DELETE /api/v1/users/{id}/mfa` | admin | Remove a local user's second factor and recovery codes (ADR 0120) and end their sessions; no body. Audited as `user_mfa_reset`. 200 with the user, also when there was none, which is not audited; 409 `unsupported` for an SSO user and for your own user |
| `GET /api/v1/users/{id}/sessions` | admin | The user's web UI sessions that can still be used (ADR 0122), last seen first, at most 200: `id`, `created_at`, `last_seen_at`, `expires_at`, `mfa`, `client_ip`, `browser`, `current`. Never the cookie or its hash. 404 if the user is unknown |
| `DELETE /api/v1/users/{id}/sessions` | admin | End all of them, your own user's too, with the user's uncollected npm logins and sign-ins that wait for a code. Audited as `user_session_end`. 204, also when there was none |
| `DELETE /api/v1/users/{id}/sessions/{session}` | admin | End one, by its `id`; otherwise the same. 204; 404 if the user has no such session |
| `DELETE /api/v1/users/{id}` | admin | Delete the user: sessions, role bindings and password go, the tokens they own are revoked, the record stays with `deleted_at`. Audited as `user_delete` and one `token_revoke` per token. 200 with the `user` and the `revoked_tokens`, also when already deleted; 409 `last_admin`; 404 if unknown |
| `POST /api/v1/users/{id}/disable` | admin | Disable the user, with an optional `{"revoke_tokens": false}` to keep the tokens it owns (default `true`): its sessions end at once, and its personal tokens are revoked as `DELETE /api/v1/tokens/{name}` revokes one. Service tokens are never touched. Audited as `user_disable` and one `token_revoke` per token. 200 with the `user` and the `revoked_tokens`; a user already disabled is not disabled again, but still has its tokens revoked when asked. 409 `last_admin` for the last enabled admin who can sign in. 404 if unknown. Tokens minted by a previous-release replica during a rolling upgrade have no owner and escape this: finish the rollout first |
| `POST /api/v1/users/{id}/enable` | admin | Enable a disabled user again; no body. 200 with the user. Only the right to sign in comes back: sessions stay ended, revoked tokens stay revoked (mint new ones), and a local user keeps the password and any lockout (unlock clears that). A deleted SSO user comes back too; a deleted local user answers 409 `conflict`. An SSO user's role is computed at the next sign-in as always, so one with no matching role is disabled again. Audited as `user_enable`; enabling an enabled user changes nothing and is not audited. 404 if unknown |
| `GET /api/v1/role-bindings?repository=&user_id=&claim_value=&after=&limit=` | admin | Roles on single repositories by id (ADR 0063): `id`, `repository`, `source` (`file` or `runtime`), `role` (`reader`, `publisher`, `maintainer`), `user_id` or `issuer` and `claim_value`, `grants`, `problem` (why it grants nothing now), `note` (why nobody new gets it, while tokens and open sessions keep it), `created_at`, `created_by`. Filter by `user_id` or `claim_value` (of any issuer), not both. Pass `next_after` as `after`. Viewers get 403: the list says who may do what |
| `POST /api/v1/role-bindings` | admin | Create one: `{"repository", "role", "claim_value"}` or `{"repository", "role", "user_id"}`. `issuer` says whose value `claim_value` is: that of an entry of `ui.oidc_providers`, or `ldap:<name>` for the DN of a directory's group. Without it the value is that of `ui.oidc`, or of the only provider or directory there is. The server decides `source`. Audited as `role_binding_create`. 201; 400 (with `field`) for an unknown repository or user, a role other than `reader` on a group, or a claim value without `ui.oidc` or `ui.ldap`; 409 `exists` when the subject has a binding on that name, `disabled` with `auth.repository_roles.enabled` off |
| `POST /api/v1/role-bindings` with a group, a custom role or a scope | admin | ADR 0139: `group_id` in place of `user_id` or `claim_value`; a custom role's name as `role`; and in place of `repository`, `repositories` (names or patterns), with optional `paths` and `exclude_paths`. The answer has `source` `pattern`, `actions`, and a `note` when it is limited to paths. The list takes `group_id=`, `role=` and `scoped=true` |
| `GET /api/v1/role-bindings/{id}` | admin | One binding; 404 if unknown |
| `PUT /api/v1/role-bindings/{id}` | admin | Change its role in one step: `{"role": "publisher"}`. No `If-Match`. Audited as `role_binding_update`; the role it has already changes nothing. 200 with the binding; 409 `disabled` with the key off, `conflict` when its repository is gone; 404 if unknown |
| `DELETE /api/v1/role-bindings/{id}` | admin | Delete it, also with the key off. Audited as `role_binding_delete`. 204; 404 if unknown |
| `GET /api/v1/roles`, `GET /api/v1/roles/{name}` | admin | The roles a binding can name (ADR 0139): `name`, `description`, `actions`, `built_in` |
| `POST /api/v1/roles` | admin | Create a custom role: `{"name", "description", "actions"}`, actions among `read`, `write`, `annotate`, `promote`, `delete`, `audit`. Audited as `custom_role_create`. 201; 400 for a name that is taken by a built-in or global role, no `read`, or `write` without `annotate` and `promote`; 409 `exists`, `disabled` with the key off |
| `PUT /api/v1/roles/{name}` | admin | Change its `description` and `actions`; every binding that names it follows at once. Audited as `custom_role_update`. 400 for a built-in role |
| `DELETE /api/v1/roles/{name}` | admin | Delete it, also with the key off. Audited as `custom_role_delete`. 204; 409 `in_use` while a binding names it |
| `GET /api/v1/user-groups?name=&external_id=&after=&limit=`, `GET /api/v1/user-groups/{id}` | admin | Groups of users by id: `id`, `name`, `description`, `external_id`, `mappings` (`issuer`, `claim_value`), `members` (how many were added) |
| `POST /api/v1/user-groups`, `PUT /api/v1/user-groups/{id}` | admin | Create one, or replace everything but its members: `{"name", "description", "external_id", "mappings"}`. Audited as `user_group_create` and `user_group_update`. 409 `exists` for a name or external id that is taken, `disabled` with the key off |
| `DELETE /api/v1/user-groups/{id}` | admin | Delete it with its members and the role bindings on it, also with the key off. Audited as `user_group_delete`. 204 |
| `GET /api/v1/user-groups/{id}/members?after=&limit=` | admin | The users added to it, by user id |
| `PUT /api/v1/user-groups/{id}/members/{user_id}`, `DELETE` of the same | admin | Add or remove a user; no body, idempotent. Audited as `user_group_member_add` and `user_group_member_remove`. 204; removing works with the key off |
| `GET /api/v1/hosted/{repo}/packages?prefix=&after=&limit=` | any, reader | Package names of a hosted repository in byte order (a generic file's name is its path); paged as cached packages. 404 if `repo` is not a hosted repository |
| `GET /api/v1/hosted/{repo}/packages/{name}/versions` | any, reader | Every stored version of the package, oldest first, including versions the policy refuses: `version`, `deprecated`, `created_at`, `created_by`, the stored `metadata` and its `files` (`path`, `size`, `sha256`, `sha1`, `sha512`, `content_type`, ...); the package's `files` without a version (generic); npm `dist_tags`; `downloads` and `last_downloaded` per version or generic file, and `downloads_since` (ADR 0081). `{name}` is one path segment: send a scoped npm name's `/` as `%2F` (`@acme%2Fwidget`). 404 if unknown |
| `GET /api/v1/hosted/{repo}/packages/{name}/latest?prerelease=&prefix=&file=&arch=&distribution=&classifier=&extension=` | repository token | The newest version of the package in its format's order and the files to choose from (ADR 0094): `repository`, `format`, `name`, `version`, `prerelease`, `deprecated`, `created_at`, `files` (`name`, `path`, `url`, `size`, `sha256`, and `architecture`, `distribution`, `component`, `classifier`, `extension` where the format has them). The credentials are the repository's (none where it is read anonymously), not a session's, and it is served with the UI off. Policy is not asked. ETag. 400 for a parameter the format does not have, or a generic or OCI repository; 404 for no such package, version or file, or a repository that is not hosted. See [operations.md](operations.md#the-latest-version-of-a-package) |
| `GET /api/v1/hosted/{repo}/packages/{name}/latest/download` | repository token | As above, for its one file: 302 to the file's path in the repository, relative, where policy judges the download. 400 naming the files when there are several |
| `GET /api/v1/hosted/{repo}/packages/{name}/versions/{version}/properties` | repository token, `read` | The version's custom properties (ADR 0098): `repository`, `format`, `name`, `version` and `properties`, an object of texts. The credentials are the repository's (none where it is read anonymously), not a session's, and it is served with the UI off. 400 for an OCI or generic repository; 404 if unknown. See [operations.md](operations.md#custom-properties) |
| `PATCH /api/v1/hosted/{repo}/packages/{name}/versions/{version}/properties` | repository token, `write` | Set and, with `null`, remove properties: `{"build": "4711", "draft": null}`. Those not named stay. 200 with all of them (left out for a token without `read`); 400 for a key, value or number of them past the limits, and nothing is changed; 405 in a `read_only` repository. Audited as `hosted_properties`, with the keys |
| `GET`, `PATCH /api/v1/hosted/{repo}/properties/{path}` | repository token | The same for a file of a generic repository, by its path |
| `DELETE /api/v1/hosted/{repo}/packages/{name}/versions/{version}` | admin, maintainer | Delete the version with its files and the dist-tags naming it, whatever the policy and deployment policy say; audited as `hosted_delete`. 200 with the `deleted` files; 404 if unknown |
| `GET /api/v1/trash?repo=&package=&deleted_by=&cause=&since=&until=&before=&limit=` | admin; maintainer, with `repo` naming the repository | What deletes left in the trash (ADR 0137), newest first: `id`, `repository`, `kind` (`version` or `file`), `package`, `version`, `deleted_at`, `deleted_by`, `cause` (`admin`, `client`, `retention`), `expires_at`, `files`, `size`. `package` and `deleted_by` match exactly; `since` and `until` are RFC 3339 times or dates. `limit` default 100, at most 500; pass `next_before` as `before`. `usage` is what each repository holds (`repository`, `entries`, `size`), or the one named. 400 for a bad filter |
| `GET /api/v1/trash/{repo}/{id}` | admin, maintainer | One entry with its `contents`: `version_deleted`, the `files` as the hosted listing gives them, and `dist_tags`. 404 if unknown or of another repository |
| `POST /api/v1/trash/{repo}/{id}/restore` | admin, maintainer | Put the entry back as it was published and remove it from the trash; audited as `trash_restore`. 200 with `restored` and `skipped_dist_tags` (dist-tags that exist again and were left). 409 `exists` if the version or path is there again, 409 `conflict` over the repository's quota, 409 `unsupported` if the repository is gone, is no hosted repository or is a replication target; the entry stays in each case |
| `DELETE /api/v1/trash/{repo}/{id}` | admin, maintainer | Purge the entry: it cannot be restored after that, and garbage collection may free its blobs. Audited as `trash_purge`. 200 with `purged`; 404 if unknown |
| `DELETE /api/v1/trash/{repo}` | admin, maintainer | Purge every entry of the repository. 200 with `repository`, `purged` (entries) and `size` |
| `GET /api/v1/hosted/{repo}/files?prefix=&after=&limit=` | any, reader | Files of a hosted repository by path, paged; pass `next_after` as `after`. A generic file has `downloads` and `last_downloaded` (ADR 0081) |
| `GET /api/v1/hosted/{repo}/tree?path=&after=&limit=` | any, reader | One folder of a hosted repository (ADR 0103): `path`, its `folders` (`name`, `path`, `file_count`, and `file_count_more` when there are more than the 1000 counted) and its `files` as above. `path` is the root without a value; the final "/" is optional. Pass `next_after` as `after`: a page holds the next entries in the order of their paths, folders and files together. 400 for an OCI repository, 404 for a folder without files |
| `GET /api/v1/hosted/{repo}/claims?prefix=&after=&limit=` | any, reader | Package names the repository has claimed (published once; kept when every version is deleted), paged: `package`, `claimed_at`, `claimed_by`; pass `next_after` as `after` |
| `DELETE /api/v1/repositories/{name}/cache` | admin | Make a proxy's cached upstream metadata expired, so the next request on any replica revalidates it, and forget cached 404s (ADR 0064); with `?package=` only of the packages that name or pattern matches (not for apt and rpm). 200 with the counts `expired` and `negatives_removed`; 404 if there is no proxy of that name; audited as `cache_invalidate` |
| `DELETE /api/v1/hosted/{repo}/claims/{name}` | admin | Release a claimed name so groups may serve a public package of that name again (ADR 0019); audited as `hosted_claim_release`. 200 with the `released` claim; 404 if unknown; 409 while the package still has versions or files, or the image name manifests, blobs or upload sessions |
| `GET /api/v1/held-names?state=&rule=&sort=&before=&after=&limit=` | any | Names dependency-confusion rules held as possible typosquats (ADR 0032), newest first: `id`, `rule`, `ecosystem`, `name`, `repository` (the proxy that last held it), `similar_to`, `reason`, `first_held_at`, `last_held_at`, `state` (`pending`, `approved`, `refused`), `decided_by`, `decided_at`, `note`, `version`. `state` defaults to `pending`; `all` lists every state. Pass `next_before` as `before`; with `sort=created`, the oldest first, `next_after` as `after` |
| `GET /api/v1/held-names/{id}` | any | One held name. 404 if unknown |
| `POST /api/v1/held-names/{id}/approve` | admin | Approve it, with an optional `{"note": "..."}`: the rule that held it serves it, on this replica at once and on the others within the poll interval; audited as `held_name_approve`. Internal names and hosted claims stay refused. A repeat of the stored decision answers 200 and writes nothing. No `If-Match`. 404 if unknown |
| `POST /api/v1/held-names/{id}/refuse` | admin | Refuse it, the same way: the rule denies it; audited as `held_name_refuse` |
| `GET /api/v1/approvals?state=&after=&limit=` | any | The runtime policy approvals (ADR 0052), in `id` order: `id`, `repository`, `ecosystem`, `package`, `versions`, `rules`, `advisory` and `known_exploited` (of a waiver, ADR 0101), `reason`, `expires`, `state` (`active`, `expired`, `revoked`), `created_by`, `created_at`, `updated_by`, `updated_at`, `revoked_by`, `revoked_at`, `revoke_note`, `version`. `state` defaults to `active`; `all` lists every state. Pass `next_after` as `after`. The approvals of the configuration file are not listed |
| `GET /api/v1/approvals/{id}` | any | One runtime approval. 404 if unknown |
| `POST /api/v1/approvals` | admin | Add one: `id`, `repository` (or `"*"`), optional `ecosystem`, `package` (a pattern), optional `versions`, `rules`, or for a waiver (ADR 0101) `advisory` and optional `known_exploited`, `reason`, and `expires` (RFC 3339) or `expires_in` (`"7d"`), in the future. Without `versions` it bypasses only `min-age`; a waiver covers every version. Applies on this replica at once and on the others within the poll interval, at most 30 seconds; audited as `approval_add`. 201 with `Location`; 409 `exists` for an `id` any approval has or had, the file's included. No `If-Match` |
| `PUT /api/v1/approvals/{id}` | admin | Replace its content, the same body without `id`; also extends an expired one. Audited as `approval_change`; a body equal to the stored approval answers 200 and writes nothing. 404 if unknown; 409 `conflict` if revoked. No `If-Match`: the last write wins |
| `POST /api/v1/approvals/{id}/revoke` | admin | Revoke it, with an optional `{"note": "..."}`: the rules refuse again; audited as `approval_revoke`. 200 with the approval, also when it was already revoked. An expiry is audited once as `approval_expire` with the principal `system` |
| `GET /api/v1/sboms?repo=&format=&source=&sort=&offset=&limit=` | any, reader | The stored SBOMs (ADR 0036) that describe bytes the repositories you may read hold, newest first, without components: `repository`, `id`, `package`, `version`, `format`, `spec_version`, `name`, `tool`, `file`, `artifact_digest`, `document_digest`, `document_size`, `media_type`, `component_count`, `source` (`upload`, `attestation`, `oci-referrer`, `oci-upstream`), `created_at`, `created_by`. An SBOM is listed once under each repository that holds its bytes. `repo` narrows to one repository (a group: its members); `format` is `cyclonedx` or `spdx`. `sort` is `-created` (default), `name`, `version` (the package's) or `repository`, each also the other way round. Pass `next_offset` as `offset`. 400 for an unknown format, source or sort; 404 for an unknown repository |
| `GET /api/v1/sboms/coverage?repo=` | any, reader | Per repository that holds content (groups are left out), by name: `repository`, `format`, `type`, `versions` (stored versions; in an oci repository, manifests not attached to another), `versions_with_sbom`, `percent` (rounded down; 0 when nothing is stored). 404 for an unknown repository |
| `GET /api/v1/components?name=&version=&purl=&repo=&sort=&offset=&limit=` | any | The stored versions whose SBOM lists a component (ADR 0036), in the repositories you may read, newest SBOM first: `repository`, `format`, `package`, `version`, `file`, `artifact_digest`, `sbom_id`, `component` (`name`, `version`, `purl`, `licences`). `name` (whole, or its start followed by `*`, at least 3 bytes) or `purl` (type, namespace, name and version compared normalised; qualifiers and subpath ignored) is required; what is given must all match, ignoring ASCII case. A component listed several times by one SBOM comes once. Only versions with a stored SBOM are searched: an empty answer is not proof of absence. `sort` is as for the SBOMs, with the component's `name` and `version`. Pass `next_offset` as `offset`, at most 100000. 400 for a missing or malformed search, or one that ran over 10 seconds; 404 for an unknown repository |
| `GET /api/v1/packages/{repo}/{name}/{version}/sbom` | any, reader | The version's SBOMs (ADR 0036) that describe bytes the repository holds, oldest first: `format`, `spec_version`, `name`, `tool`, `file`, `artifact_digest`, `document_digest`, `document_size`, `media_type`, `component_count`, `source`, `created_at`, `created_by`, `components` (`name`, `version`, `purl`, `licences`), and `scans` (ADR 0042: per scanner `scanner`, `driver`, `scanner_version`, `db_version`, `scanned_at` (absent until a scan succeeds), `attempted_at`, `error` (a viewer gets "the last scan failed; an admin can see why"), and `findings`: `id`, `aliases`, `package`, `version`, `purl`, `severity`, `fixed_versions`). `{name}` is one path segment (`@acme%2Fwidget`, `acme%2Fapp`); an oci version is a manifest digest. 400 for a group (`field: repo`); 404 for an unknown repository. Uploads go through `PUT /api/v1/hosted/{repo}/sboms/{name}/{version}`, authenticated by repository token, not the admin API (see operations.md) |
| `DELETE /api/v1/hosted/{repo}/files/{path...}` | admin, maintainer | Delete one file (generic or PyPI); a PyPI release goes with its last file. 200 with the `deleted` file; 404 if unknown; 409 for an npm tarball, which goes with its version |
| `GET /api/v1/jobs` | any | The background jobs of all replicas (ADR 0116): `id`, `description`, `enabled`, `setting`, `interval`, `mode`, `deletes`, `running` (null for a job without a lock), `runnable` and else `reason`, `last_run` (`trigger`, `started_at`, `finished_at`, `outcome`, `error`), `last_success_at`, `next_run_by` |
| `GET /api/v1/jobs/{id}` | any | One job. 404 if unknown |
| `POST /api/v1/jobs/{id}/run` | admin | Start a job ahead of its schedule, in its configured mode. 202 with `id` and `Location`; 404 if unknown; 409 `disabled`, `busy` or `unsupported`. Audited as `job_run` |
| `GET /api/v1/webhooks` | any | The webhooks of the configuration file (ADR 0068): `name`, `target` (the URL's scheme and host), `events`, `repositories` (empty for all), `min_severity`, `allow_private_addresses`, `pending`, `dead`, `oldest_pending_at` |
| `POST /api/v1/webhooks/{name}/test` | admin | Queue a `webhook.test` event. 202 with its `event_id`; 404 if unknown; 409 while the outbox is full. Audited as `webhook_test` |
| `GET /api/v1/webhook-deliveries?webhook=&state=&event=&sort=&before=&after=&limit=` | any | Deliveries newest first (`limit` default and at most 100; `before` an id), or with `sort=created` the oldest first (`after` an id): `webhook`, `event_id`, `event`, `state` (`pending`, `delivered`, `dead`), `attempts`, times, `status_code` and `error` (for a viewer only "the attempt failed; an admin can see why") |
| `GET /api/v1/webhook-deliveries/{id}` | any | One delivery with its `payload`. 404 if unknown |
| `POST /api/v1/webhook-deliveries/{id}/redeliver` | admin | Send a finished delivery again, with the same event id. 202 with the delivery; 404 if it or its webhook is gone; 409 while it is pending. Audited as `webhook_redeliver` |
| `POST /api/v1/gc/runs` | admin | Start a blob garbage collection run (ADR 0038): `{"mode": "dry-run"` (default) or `"delete", "force": N}`. 202 with the run's `id` and `Location`; 400 for an unknown mode, or `force` without delete mode; 409 while a run is in progress. See docs/operations.md, "Blob garbage collection" |
| `GET /api/v1/gc/runs?limit=` | any | Garbage collection runs newest first (`limit` default and at most 100): `mode`, `trigger`, `principal`, times, `listed`, `eligible` (the N for `force`), `marked`, `deleted`, bytes, `skipped` by reason, `forced` and `error` (for a viewer only "the run failed; an admin can see why": the text can name database details) |
| `GET /api/v1/gc/runs/{id}` | any | One run's report; `finished_at` is null while it runs. 404 if unknown |
| `DELETE /api/v1/gc/pins?owner=` | admin | Release every blob pin of one owner (ADR 0038 as amended by REPL-4): those a stopped replication round, bundle import or export left behind. 200 with `owner` and `released`; 400 without an owner. See docs/operations.md, "Pins" |
| `GET /api/v1/replication/config/status` | any | How taking over another installation's runtime configuration goes (ADR 0125): `source_url`, `generation`, `last_success`, `failing`, `last_error` (admins only) and `refused`, each with `kind`, `name`, `reason`, `message` and `since`. 404 without `replication.config` |
| `POST /api/v1/retention/runs` | admin | Start a retention run (ADR 0040): `{"dry_run": true` (default) or `false, "force": false, "repo": ""}`; `force` overrides the brake and arming, `repo` runs one repository. 202 with the run's `id` and `Location`; 400 for an unknown field, `force` on a dry run, or a `repo` without a retention block; 409 while a run is in progress. See docs/operations.md, "Retention policies" |
| `GET /api/v1/retention/runs?limit=` | any | Retention runs newest first (`limit` default and at most 100): `mode`, `trigger`, `principal`, `state`, times, `forced`, and a `summary` per repository (`hash`, `armed`, `armed_since`, `dry_run`, `brake`, `considered`, `delete`, `deleted`, `protected`, `kept_on_recheck`, `bytes`), with error texts hidden from viewers as for GC |
| `GET /api/v1/retention/runs/{id}` | any | One run's report; `finished_at` is null while it runs. 404 if unknown |
| `GET /api/v1/retention/runs/{id}/items?repo=&action=&after=&limit=` | any | The run's units in order: `repo`, `kind`, `name`, `version`, `action` (`deleted`, `would_delete`, `protected`, `kept_on_recheck`), `reason`, `bytes`, `age`, `last_used`; `limit` default and at most 1000; pass `next` as `after` until it is 0 |

"any" is a signed-in viewer or admin, or a token with the `admin` scope
(the admin role) or the `viewer` scope (the viewer role). "reader" and
"maintainer" are signed-in users with that role on the repository (see
"Roles on single repositories"): lists and counts then cover only the
repositories they have a role on.

`/api/v1/promotions` ([ADR 0035](adr/0035-promotion.md)) sits beside the
admin API but is not part of it: it is mounted with or without the web
UI, and takes the credentials repositories take (configuration and robot
tokens, workload identity tokens), authorized per repository, so a CI job
promotes without the admin scope. A request without an `Authorization`
header is identified by its session cookie.

| Method and path | Who | What |
|---|---|---|
| `POST /api/v1/agent-runs` | a token repositories take; no session, and no run's token | With `auth.agent_runs`: make a token for one run of an agent: `{"agent_name", "run_id", "repositories", "scopes", "paths", "expires_in"}`, the first two required. 201 with the run and `token`, shown only this once; 400 invalid (with `field`); 403 what the caller's token does not hold; 429 too many ([operations.md](operations.md#tokens-for-agent-runs)) |
| `GET /api/v1/agent-runs?agent_name=&run_id=&active=&before=&limit=`, `GET /api/v1/agent-runs/{id}` | the token that made them; a session or token that sees robot tokens, those of the tokens it sees | The runs, newest first, never their tokens; 404 for another's |
| `DELETE /api/v1/agent-runs/{id}` | the token that made it, an admin, or its owner's session with `auth.repository_roles` | Revoke a run; idempotent |
| `POST /api/v1/promotions` | `read` on the package in `from`, `write` in `to` (and `delete` in `from` to move); a signed-in admin, or a reader of `from` (to move, its maintainer) who is a publisher of `to` | Promote a version: `{"from", "to", "package", "version", "move"}`. 201 with the promotion (`id`, `files`, `promoted_by`, ..., `superseded`, `removed`, `dry_run_findings`); 400 invalid or unsupported pair of repositories; 401; 403; 404 unknown repository or version; 409 the target holds the version without `allow_redeploy`, the source changed, or a move from a read-only source; 422 refused by the target's policy, with `rule`, `reason` and `stage` |
| `POST /api/v1/promotions/files` | the same, for the path of every file | Promote a generic file, or a folder with `/` at its end: `{"from", "to", "path", "to_path", "move"}`. 200 when every file is in the target, with the `status` of each in `files`; otherwise the status of the first failure, as above, or 503 after 5 minutes ([operations.md](operations.md#promoting-generic-files)) |
| `GET /api/v1/promotions?repo=&package=&before=&limit=` | any credential; any signed-in user | The promotions log, newest first, limited to promotions of packages the caller may read in both `from` and `to`; `limit` default 50, at most 500; a page may hold fewer rows than `limit` (even none) and still have a `next_before`: pass it as `before` until there is none |

`/api/v1/builds` ([ADR 0112](adr/0112-build-records.md)) is mounted the same
way and takes the same credentials, but no session cookie and nothing
anonymous. See [operations.md](operations.md#build-records).

| Method and path | Who | What |
|---|---|---|
| `PUT /api/v1/builds/{name}/{number}` | `write` on every artifact named, and on the package the build name belongs to | Record a build: `{"started_at", "url", "revision", "artifacts": [{"repository", "package", "version", "path", "sha256"}]}`. 201 with the build; 200 when the same document was recorded before; 400; 403; 404 for an artifact that is not stored; 409 recorded with other contents, or a file with another `sha256`; 413 over 512 KiB. Audited as `build_record`, once per artifact |
| `GET /api/v1/builds?name=&repository=&package=&version=&path=&before=&limit=` | any credential, `read` on one of the artifacts | Builds, newest first, of a name or of what a repository holds; `limit` default 20, at most 50; a page may hold fewer and still have a `next_before` |
| `GET /api/v1/builds/{name}/{number}` | the same | One build with its artifacts: `state` (`present`, `changed`, `gone`) and `files` as recorded; `hidden_artifacts` counts those the caller may not read. 404 if unknown or none is readable |
| `GET /api/v1/builds/{name}/{number}/diff?from=` | the same, for both builds | `added`, `removed`, `changed` and the number `unchanged` since the build numbered `from` |
| `POST /api/v1/builds/{name}/{number}/promotions` | as for a promotion, for every version | Promote its versions: `{"promotions": [{"from", "to"}], "skip": []}`. `versions` has the `status` of each. 200 when all are promoted or were there; otherwise the status of the first failure |
| `DELETE /api/v1/builds/{name}/{number}` | `delete` on every artifact named | Delete the record, not the artifacts. 204; 403; 404. Audited as `build_delete`, once per artifact |

`/api/v1/releases` ([ADR 0127](adr/0127-releases.md)) is mounted the same way,
for the same credentials. See [operations.md](operations.md#releases).

| Method and path | Who | What |
|---|---|---|
| `PUT /api/v1/releases/{name}/{version}` | `write` on every entry named, and on the package the release name belongs to | Make a release: `{"entries": [{"repository", "package", "version", "path", "sha256"}]}`. 201 with the release; 200 when it is there with the same entries; 400; 403; 404 for a version that is not stored; 409 there with other entries. Audited as `release_create`, once per repository |
| `GET /api/v1/releases?name=&before=&limit=` | any credential, `read` on one of the entries | Releases, newest first; `limit` and `next_before` as for builds |
| `GET /api/v1/releases/{name}/{version}` | the same | One release: `entries` with `state` and `files`, `signed`, and its latest 100 `promotions`; `hidden_entries` counts those the caller may not read |
| `GET /api/v1/releases/{name}/{version}/manifest`, `.../signature` | `read` on every entry | The manifest's exact bytes, and its signatures (404 when it is not signed) |
| `POST /api/v1/releases/{name}/{version}/promotions` | as for a promotion, for every version | Promote all of it or nothing: `{"promotions": [{"from", "to"}]}`. 200 when every version is in its target, with the `status` of each in `versions`; otherwise the status of the first failure |

`POST /api/v1/policy/evaluate` ([ADR 0091](adr/0091-policy-evaluation.md))
is mounted the same way and takes the same credentials, but no session
cookie: `{"repo", "coordinates", "fetch"}`, for a token that may read the
repository. It answers what a download of each version would be told
([Asking policy](operations.md#asking-policy)). No page of the UI uses it.
`POST /api/v1/policy/nearest` ([ADR 0133](adr/0133-mcp-server.md)) is mounted and
authenticated the same way: `{"repo", "coordinates", "fetch"}` with one version, and
the answer is the nearest version the policy allows.

The page of a hosted npm or PyPI repository has a **Promote a version**
form for admins and for publishers of another repository of the format:
package, version, the target (one of those they may promote into) and
whether to move. A hosted OCI repository's form asks
for the image and a tag or digest instead, and offers no move, which OCI
promotion does not support. A generic repository's asks for a file or folder
and, if wanted, its new path. The outcome, including a policy
refusal with its rule, is shown on the next page; the promotion is
authorized, judged and audited as one through the API.

Examples, with the token in an environment variable and sent to curl as a
header on its standard input (never on a command line, where it would
land in shell history and `ps`):

```sh
export STOWHOUSE_ADMIN_TOKEN=...   # from your secret manager; scopes [read, admin]
api() { printf 'Authorization: Bearer %s\n' "$STOWHOUSE_ADMIN_TOKEN" | curl -fsS -H @- "$@"; }
S=https://stowhouse.example.com

api "$S/api/v1/repositories"

# Create an npm remote
api -X POST -H 'Content-Type: application/json' "$S/api/v1/repositories" -d '{
  "name": "npm-mirror", "format": "npm", "type": "proxy",
  "upstream": {"url": "https://registry.npmjs.org", "timeout": "60s"},
  "policy": ["osv-malicious", "min-age"]
}'

# Change it: read its version (the ETag) and send it back in If-Match
etag() { api -o /dev/null -D - "$S/api/v1/repositories/$1" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}'; }
api -X PUT -H 'Content-Type: application/json' -H "If-Match: $(etag npm-mirror)" \
  "$S/api/v1/repositories/npm-mirror" -d '{
  "name": "npm-mirror", "format": "npm", "type": "proxy",
  "upstream": {"url": "https://registry.npmjs.org", "timeout": "30s"},
  "policy": ["osv-malicious", "min-age"], "dry_run": true
}'

api "$S/api/v1/repositories/npm/packages?prefix=%40types%2F&limit=100"
api "$S/api/v1/audit?repo=npm&decision=deny&limit=20"
api "$S/api/v1/audit?format=csv&principal=ci&since=2026-12-01" -o audit.csv
api "$S/api/v1/export/repositories" >> runtime-repositories.yaml
api -X DELETE -H "If-Match: $(etag npm-mirror)" "$S/api/v1/repositories/npm-mirror"

# Create a runtime rule and name it from a remote
api -X POST -H 'Content-Type: application/json' "$S/api/v1/rules" -d '{
  "name": "min-age-3d", "type": "min-age", "min_age": "72h", "on_error": "fail-closed"
}'
api -X POST -H 'Content-Type: application/json' "$S/api/v1/repositories" -d '{
  "name": "npm-strict", "format": "npm", "type": "proxy",
  "upstream": {"url": "https://registry.npmjs.org"},
  "policy": ["osv-malicious", "min-age-3d"]
}'

# Restore a rule's first version: find the change, look at its diff, restore it
api "$S/api/v1/rules/min-age-3d/history"
api "$S/api/v1/rules/min-age-3d/history/12"
rule_etag() { api -o /dev/null -D - "$S/api/v1/rules/$1" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}'; }
api -X POST -H "If-Match: $(rule_etag min-age-3d)" "$S/api/v1/rules/min-age-3d/history/12/restore"
# A deleted repository or rule is restored without If-Match (201)
api -X POST "$S/api/v1/repositories/npm-mirror/history/9/restore"

# Page through the changes log, rules only
page=$(api "$S/api/v1/changes?kind=rule&limit=100")
echo "$page"
next=$(printf '%s' "$page" | jq -r '.next_before // empty')
[ -n "$next" ] && api "$S/api/v1/changes?kind=rule&limit=100&before=$next"

api "$S/api/v1/export/rules" >> runtime-rules.yaml

# A hosted npm repository and a group in front of it and the npm proxy
api -X POST -H 'Content-Type: application/json' "$S/api/v1/repositories" -d '{
  "name": "npm-internal", "format": "npm", "type": "hosted",
  "hosted": {"deployment": "disable_redeploy"}, "policy": ["osv-malicious"]
}'
api -X POST -H 'Content-Type: application/json' "$S/api/v1/repositories" -d '{
  "name": "npm-all", "format": "npm", "type": "group",
  "group": {"members": ["npm-internal", "npm"], "writable_member": "npm-internal"}
}'

# Its content: packages, one package's versions, then delete one version
api "$S/api/v1/hosted/npm-internal/packages?prefix=%40acme%2F"
api "$S/api/v1/hosted/npm-internal/packages/@acme%2Fwidget/versions"
api -X DELETE "$S/api/v1/hosted/npm-internal/packages/@acme%2Fwidget/versions/1.1.0"
api -X DELETE "$S/api/v1/hosted/files/files/releases/app/1.4.0/app-1.4.0.tar.gz"
```

A browser session can call the API too: send the session's `csrf_token`
(from `/api/v1/me`) in `X-CSRF-Token` on writes, from the same origin.
