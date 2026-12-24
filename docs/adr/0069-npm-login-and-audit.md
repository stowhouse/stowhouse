# 0069 npm login and npm audit

Date: 2026-12-23
Status: Accepted (issue #346). Amends ADR 0026 (npm search through a proxy).

## Context

A person who uses npm with stowhouse creates a token in the web UI and pastes
it into `.npmrc`. `npm login` and `npm logout` fail, `npm audit` fails, and
`npm whoami` and `npm search` do not work on a proxy.

What npm sends was read from npm 10.9.9 and tried with it:

- `npm login` is `--auth-type=web` by default since npm 9: `POST /-/v1/login`,
  answered with a `loginUrl` for the person and a `doneUrl` npm asks until it
  answers with a token.
- `npm login --auth-type=legacy` asks for a name and a password and sends both
  to `PUT /-/user/org.couchdb.user:<name>`.
- **npm falls back from the first to the second** when the login request or a
  poll gets any 4xx or a 500: it then asks for the password by itself. A 501
  or 503, or a poll answered 200 without a token, ends the login instead.
- npm sends the token it has in `.npmrc`, perhaps expired, with all of these.
- `npm audit`, and every `npm install`, sends the names and versions of the
  whole tree to `POST /-/npm/v1/security/advisories/bulk`, and when that fails
  the lockfile's tree, project name included, to `.../security/audits/quick`.
  pnpm (tried with 10.28) uses `.../security/audits`. yarn 1 sends its audit to
  the public registry whatever registry it is configured with.

## Decision

### Login

1. **The web flow only.** It serves people of local and single sign-on
   accounts alike (the second have no password here), and no password passes
   through npm, a terminal or a CI log. The password request answers 403 with
   what to do instead; its body is not read. So there is no second place that
   checks passwords: sign-in, with its lockout, its cap on concurrent argon2id
   hashes and its audit record, happens in the web UI as always.
2. **The token is a personal token** (ADR 0062) made by the call the tokens
   page uses, with its caps, its limit of tokens per person and its audit
   event. It is named `npm-login-<random>`, works for 90 days (what the tokens
   page suggests) and reads the one repository npm was pointed at. The
   approver may tick a box, off by default and shown only to those who hold
   it, that lets it publish too: to the repository or, through a group, to the
   group's writable member. It never deletes or administers. Who may not have
   a personal token (without `auth.repository_roles`, everyone but admins)
   cannot approve.
3. **State in Postgres**, table `npm_logins`, since npm and the browser may
   reach different replicas. A login lives 10 minutes. The two URLs carry
   independent 256-bit values, stored as SHA-256 only: who sees the approval
   URL cannot collect the token. Approving and collecting are each one
   statement that at most one request wins. The token is minted when npm
   collects it, so its secret is never stored, and the approver's rights are
   checked again then. Whatever ends all sessions of a person (a password
   reset or change, a role change, disabling, enabling, deleting) also drops
   the logins they approved that npm has not collected, in the same
   transaction: a stolen session's approval does not outlive the reset.
4. **Against approving someone else's login.** An attacker can start a login
   and send the link to a victim; no server can tell that from a colleague's
   help. So opening the link does nothing, the form has the session's CSRF
   token, and the page says what is asked for, from which address and client,
   that whoever started it acts as the approver, and to approve only what one
   started oneself. When the login was started at another address than the
   approver's, approving takes a second tick. Approvals are logged with both
   addresses.
5. **Closed when it cannot work.** With `ui.enabled` off, a login answers 501.
   Starts are limited per client and per replica as sign-in starts are, and
   answer 503. No answer makes npm ask for a password.
6. **`npm logout`** (`DELETE /-/user/token/<token>`) revokes the token it
   authenticates with, if a person owns it. It cannot name another, and a
   service or configuration token, which others may be using, is refused. npm
   puts the token in the path, so the access log leaves out what follows
   `/-/user/`.

### Audit

7. **Pass through to the upstream**, not answered from the OSV data stowhouse
   has: that holds malicious packages only, so nearly every audit
   would be a false "found 0 vulnerabilities".
8. **Names that are internal do not leave.** A proxy leaves out of the
   question every name a hosted npm repository of the node holds or has
   claimed, whether or not a dependency-confusion rule is on; every name that
   matches `internal_names` of a rule of the repository; and every name its
   `upstream.include` and `upstream.exclude` refuse. If the claims cannot be
   read, nothing is sent and the audit fails. stowhouse writes the question
   itself and always in the bulk form, so the older form's project name,
   ranges and git URLs stay here too.
9. **An audit that skipped something says so**, in an `npm-notice` header npm
   prints, with a count and no names. Callers without credentials are not
   told, as they are not told of claims (ADR 0070).
10. **A failed audit is a failure.** Upstream errors are 502 or 503. An
    upstream without an audit endpoint, and a hosted repository, answer 404
    with the reason. An audit's failures do not open the circuit breaker:
    installs do not depend on it.
11. **A group** asks each proxy member and merges the advisories by id. It
    needs read on the group, though it is a POST. Names of
    `group.exclusive` go to no member. A member that fails, or is not served,
    fails the audit; one whose upstream has no audit is passed over.
12. **Bounds**: 8 MiB of request, sent and unpacked, 100,000 versions, 16 MiB
    of upstream answer.

### Whoami and search

13. `npm whoami` works on a proxy, as on hosted repositories and groups.
14. `npm search` on a proxy answers from the index of what the proxy has
    fetched, never from the upstream. It leaves out what the upstream patterns
    refuse and internal names, and a group now applies each proxy member's
    patterns as well. **It needs a token even where anonymous read is on**:
    reading a package says nothing about others, while the index says what the
    organisation uses. As ADR 0026 decided for hosted repositories and groups,
    versions policy refuses are not left out; installing one shows the reason.

## Consequences

- A name nobody published here and no pattern covers is sent, as `npm install`
  would send it: a private workspace package in the tree, for one. List such
  scopes in `upstream.exclude` or `internal_names`.
- A token made by `npm login` works at once on the replica that answered npm,
  and on others within `runtime_repositories.poll_interval`, as any token.
- A login needs a browser. CI uses service tokens or workload identity.
- Search through an open group stays open, as before. An operator who wants
  the index closed closes the group.
- During a rolling upgrade a replica of the previous release answers a login
  with 404 or 405, and npm asks for a password; stowhouse stores nothing of
  what is then typed, but finish the rollout before announcing `npm login`.

## Alternatives

- **Password login through the existing sign-in.** It would work for local
  users only and teach people to type their password into npm.
- **Audit from OSV's full npm data.** It keeps every name here, but needs a new
  feed, its storage and a matcher that must agree with the registry's
  advisories. It can come later behind the same endpoints.
