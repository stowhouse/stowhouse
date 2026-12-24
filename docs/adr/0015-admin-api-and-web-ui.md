# 0015 Admin API and server-rendered web UI

Date: 2026-11-23
Status: Accepted

## Context

M3 adds a web UI: people sign in, look at repositories, cached packages,
each version's policy decisions, the OSV feed state and the audit log, and
admins manage runtime repositories (ADR 0014). Automation (end-to-end
tests, later a Terraform provider) needs the same operations without a
browser.

A web UI is new attack surface (XSS, CSRF, session theft), and the usual
way to build one brings a JavaScript build chain with hundreds of npm
packages, which ADR 0006's supply-chain rules would have to cover. Two
front doors to the same state also risk two sets of authorization checks
that drift apart.

## Decision

- **Opt in.** `ui.enabled` (default false) mounts the admin API under
  `/api/v1` and the UI under `/ui/`, and makes `/` redirect to `/ui/`. Off,
  neither is mounted and both answer 404.
- **One service layer, one place for authorization.** A Go service layer
  implements list, read, create, update, delete and export of repositories
  and the read-only views. The JSON API and the UI handlers both call it in
  process; the UI never calls the API over HTTP and has no path around it.
  Authorization (admin or viewer) is decided once, in the API layer that
  both use.
- **Two roles.** Admins may change runtime repositories; viewers may only
  read. A viewer sees no edit controls and gets 403 if it posts anyway.
- **Who.** A person signs in with OIDC (ADR 0016) and is identified by a
  session cookie. Automation uses a bearer token with the new `admin` scope,
  which requires repositories `["*"]`; a token without it gets 403 from the
  admin API. Bearer requests carry no cookie, so CSRF checks do not apply
  to them.
- **API shape.** JSON under `/api/v1`: `me`, repositories (list, get,
  create, replace with `If-Match`, delete with `If-Match`, export as YAML,
  history), cached packages and versions with their latest decisions, the
  audit log with filters and the OSV feed state. Errors are
  `{"error": ..., "field": ...}` with a matching status and never carry SQL
  or secrets. Bodies are limited to 64 KiB, unknown JSON fields are
  refused and responses are `Cache-Control: no-store`. Lists use keyset
  pagination. The export is `GET /api/v1/export/repositories`, outside
  `/api/v1/repositories/`, where it would shadow a repository named
  `export`; for the same reason no fixed path segment is ever added
  directly under `/api/v1/repositories/` or `/ui/repositories/`.
- **Versions and statuses.** A runtime repository's version is its strong
  `ETag` (`"3"`); a replace or delete without `If-Match` (or with `*`) is
  428, one whose version is no longer current is 412, and a create of an
  existing name is 409. A name taken by a repository in the file is a 400
  on field `name`, reported by the same merged validation as every other
  field. Writes to file repositories, and writes while runtime
  repositories are disabled, are 409.
- **No JavaScript build chain.** Pages are server-rendered `html/template`,
  with forms for every action. HTML forms can only GET and POST, so an
  edit or delete is a POST to its own page (`/ui/repositories/<name>/edit`,
  `.../delete`) carrying the session's CSRF token in the `csrf` field and
  the version the form was rendered from in a `version` field, which plays
  `If-Match`'s part: a stale version is refused with a conflict message.
  A new remote is created at `/ui/remotes/new`. Amended for #190: admins
  get a "Create repository" button in the top bar while runtime
  repositories are on, leading to a chooser at `/ui/new` of the remote
  form and two more create forms, `/ui/new/hosted` and `/ui/new/group`.
  These are under `/ui/new` rather than `/ui/repositories/` or
  `/ui/hosted/`, where a fixed segment would shadow a repository's name.
  They add no API: each builds a repository specification and calls the
  same service operation as `POST /api/v1/repositories`, behind the same
  role check and CSRF middleware as the remote form. CSS is embedded in the binary with `embed`.
  No inline script, no third-party assets, no web fonts, no CDN. Light and
  dark follow `prefers-color-scheme`.
- **Script is an enhancement, never a requirement.** A page may load a
  hand-written script embedded in the binary and served from
  `/ui/static/`, with no build step and no dependency. Every action must
  still work as a form or link with script off. Three scripts exist: the
  search shortcut on every signed-in page (Cmd+K on Apple platforms,
  Ctrl+K elsewhere, focuses the top-bar package search; it makes no
  request, and the form still submits to `/ui/search`), the
  Promotions selectors, which query the API, and the Copy buttons of CLI
  setup, which make no request.
- **Headers on every UI response:** `Content-Security-Policy: default-src
  'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action
  'self'; frame-ancestors 'none'; base-uri 'none'`, `X-Content-Type-Options:
  nosniff`, `Referrer-Policy: same-origin` and `Cache-Control: no-store`.
  `script-src 'self'` admits only this origin's script files: inline
  script, inline event handlers and `eval` stay blocked. Promotions alone
  adds `connect-src 'self'`, because only its script fetches; no other
  page's script may make a request without amending this bullet.
- **CLI setup** is built from `server.base_url` and the repository's
  settings; it never shows a token, only a placeholder. Its Copy buttons
  come from a script that makes no request, and the configuration is
  selectable text without them.
- **Status footer** (added for issue 192). Every signed-in page ends with
  a footer: this replica's readiness as a word with a dot, the time of
  the check, a link to the overview for the details, and the line
  `/version` answers. The footer shows the node's latest readiness check
  (a serving node checks every 10 seconds, and every `/readyz` probe is a
  check) and does not probe the stores for a page: a page stays as cheap
  as before, and a hanging store does not hold every page for the
  check's timeout. A node with no result yet runs one check that the
  pages rendered meanwhile share. Only the overview runs a check of its
  own and lists the problems. The footer shows no replica count: nodes are stateless
  and do not know each other (ADR 0004), so a count would need a
  membership table that exists for nothing else, and "this replica" is
  the only health a page can state truthfully; the cluster's view belongs
  to the load balancer and `stowhouse_ready`. The account (name, role,
  sign out) stays in the top bar, where sign-out is in reach without
  scrolling. Pages with nobody signed in have no footer.

## Consequences

- The UI adds no module dependency and no npm package; its supply chain is
  the Go standard library.
- Without JavaScript the UI is plain: full page loads, no live updates. That
  is enough for an admin console; anything richer must keep the CSP above.
- Allowing same-origin script on every page (it was Promotions only)
  weakens the CSP as a second line of defence. `'self'` is the whole
  origin, and repositories on the same origin serve uploaded files with
  the uploader's content type, so markup injected into a UI page could
  load an uploaded file as script. Nothing in the UI allows such
  injection: `html/template` escapes every value and there is no inline
  script. A CSP source cannot be `'self'` plus a path; scoping scripts to
  `<server.base_url>/ui/static/` would close this and is left open.
- Whatever the UI can do, the API can do, so automation and the future
  Terraform provider need no new authorization rules.
- `/ui` and `/api` become reserved paths when the UI is on; `metrics.path`
  may not be under either.

## Amendment: self-hosted IBM Plex fonts (2026-12-17)

The design system sets the UI in IBM Plex Sans and IBM Plex Mono. The
decision above ruled out web fonts, so the UI named them first in its font
stack and got them only where they happened to be installed; everyone else
saw the system face (issue #193). What the rule was protecting is that a
browser showing the UI talks to no other origin and that the UI needs no
build chain. Fonts served by stowhouse itself keep both.

This replaces "no web fonts" in the decision's "No JavaScript build chain"
bullet and the policy in "Headers on every UI response":

- **Fonts are embedded and served by this origin.** The binary embeds, with
  `embed`, IBM Plex Sans in 400, 500 and 600 and IBM Plex Mono in 400 and
  500, upright only, as WOFF2 in the Latin 1 subset: the five faces the
  stylesheet uses and nothing more. They are the unmodified files of IBM's
  own npm packages (`@ibm/plex-sans`, `@ibm/plex-mono`,
  `fonts/split/woff2/*-Latin1.woff2`), vendored by hand and pinned by
  SHA-256 in a test; no font tool, npm package or module dependency joins
  the build. "No third-party assets, no CDN" still holds in the sense it
  was meant: nothing is fetched from another origin, by the server or by
  the browser. Italic is synthesised by the browser, and text outside
  Latin 1 falls back to the system faces that follow in the font stack.
- **Stylesheet.** One `@font-face` rule per file with `font-display: swap`,
  so text is drawn at once in the fallback face, a relative
  `url("fonts/...")`, and the subset's `unicode-range`. There is no
  `local()` source: every browser renders the same files.
- **Route.** `GET /ui/static/fonts/{file}` serves the embedded `.woff2`
  files as `font/woff2` and `LICENSE.txt` as text, without sign-in, like
  the stylesheet, because the sign-in pages use them. They are public
  files. Any other name is a 404.
- **Caching.** Fonts are the one exception to `Cache-Control: no-store`:
  they carry `public, max-age=31536000, immutable`. That is safe because a
  font file's bytes never change under its name; a newer font is vendored
  under a new file name (the stylesheet, still `no-store`, names it), and
  the checksum test fails if a file changes in place. The other security
  headers are unchanged on font responses.
- **Content-Security-Policy** gains `font-src 'self'`, after `img-src`:
  `default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self';
  font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri
  'none'`. Without it
  `default-src 'none'` makes browsers refuse the fonts. It allows no other
  origin and no `data:` URLs.
- **Licence.** IBM Plex is under the SIL Open Font License 1.1, which
  allows embedding and redistribution provided the copyright notice and
  licence travel with the fonts and the fonts are not sold by themselves.
  The licence text is kept beside the files, embedded with them and served
  at `/ui/static/fonts/LICENSE.txt`, and the README's licence section
  names it. The files are not modified, so the Reserved Font Name clause
  does not come into play.

Consequences: the binary grows by about 115 KiB (102 KiB of fonts and the
licence). A first visit fetches up to five more files, about 100 KiB,
once per browser. The repository now carries binary files that review
cannot read; their source, version and checksums are recorded in
`internal/ui/static/fonts/README.md` and checked by the test.

## Amendment: a read-only view of global settings (2026-12-17)

The decision above gives the API and the UI repositories, and later ADRs
add rules, tokens and federation rules, each with an ADR for its runtime
writes (0014, 0017, 0020, 0023). Everything else in the configuration
file, the global settings, could only be read by someone with the file.
An operator in the UI could not see whether `policy.dry_run` or
`auth.anonymous_read` was on.

- **`GET /api/v1/settings` and `/ui/settings` show the effective global
  configuration**, for a viewer as for an admin: every key of the file
  outside `repositories`, with defaults applied, each with its file key
  and its source. The source is `file`, except for a value a command-line
  flag replaced, which is `flag`: today only `server.listen` under
  `stowhouse serve -listen`. The configuration records the override so
  that the view does not call a flag's value the file's.
- **Read-only.** ADR 0007 keeps global settings in the file, and this
  amendment does not change that: there is no write operation and no form.
  Editing a global setting at runtime needs an ADR of its own first
  (versioning and restore as in ADR 0017, precedence between file and
  runtime, every replica within one poll interval).
- **Nothing that leads to a secret is served.** Secrets are not in the
  configuration (ADR 0007), but the view also withholds the names of the
  environment variables that hold them (every `_env` key), a scanner's
  `args` and `env`, and the credentials, query and fragment of any URL.
  It fails closed: a value under a URL key, or one that looks like a URL
  under any key, is served only when it parses as an absolute URL with a
  scheme and a host, and is withheld whole otherwise. Validation does not
  check the URLs of a section that is off, so the view may not rely on it.
  Keys are withheld by name, whatever kind of value or block they hold,
  so a `_env` key added to the schema later is withheld without a change
  here. `auth.tokens`, `auth.federation` and
  `policy.rules` are served as counts: static tokens are shown nowhere,
  and the other two have their own operations.
- **The view follows the schema.** It walks the configuration structs by
  their YAML keys rather than listing fields, so a setting added later
  appears without a second edit, in the General tab unless a tab claims
  its section.
- Of the fields the design mock-up shows, instance name and region have no
  counterpart and are not invented; stowhouse does not terminate TLS, so
  there is no minimum TLS version. The registry domain is
  `server.base_url`, the default policy mode `policy.dry_run`, anonymous
  pulls `auth.anonymous_read`.
- The navigation keeps its "Storage" group; the page is its last entry,
  "Global settings".
