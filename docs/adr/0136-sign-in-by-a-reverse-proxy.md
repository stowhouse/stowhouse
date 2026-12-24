# 0136 Sign-in by a header that a reverse proxy sets

Date: 2026-12-24
Status: Accepted (issue #395, the rest of it). Decides what ADR 0114 left out.
Builds on ADR 0016 (sessions), 0061 (the frozen configuration schema), 0062
(users), 0063 (role bindings), 0085 (sign-in audit events) and 0087 (LDAP).

## Context

Some companies have a reverse proxy that authenticates everybody in front of
all their internal sites, and tells the site who it is in a header such as
`X-Remote-User`. Where that proxy can hand out OpenID Connect, or talks to a
provider that does, `ui.oidc` is the better way. Some cannot.

It is the most dangerous sign-in there is. The header is a plain claim, and
anybody who can send it to the server and have it believed is an admin. The
known failures are: the server can be reached past the proxy; the proxy passes
on the client's own header; it passes on another spelling (`X_Remote_User`),
which the server takes for the same; the trust is tied to `X-Forwarded-For`,
which the client writes; a list of proxies made for another purpose is reused.

## Decision

`ui.proxy_sign_in`, off unless the block is there.

### Two proofs, both required

- **The address.** The TCP connection must come from one of `allowed_peers`.
  The list is its own: `server.trusted_proxies` says whose word counts for a
  client's address, which is much less, and an operator who filled it years ago
  must not find that it now makes admins. `X-Forwarded-For` has no say. `/0`
  is refused.
- **A secret** in `secret_header`, from the variable `secret_env`. An address
  alone is not proof: on a bare host every local process has 127.0.0.1, and in
  a cluster the proxy's address is one of a range of pods. At least 32
  characters, at least 8 of them different; the server does not start with a
  weaker one or none. The hashes are compared, in constant time.

A client certificate would be the stronger proof, but the server's own TLS
(ADR 0093) does not ask for one.

### What is refused

Headers that fail either proof, that are there twice (even with one value), or
that are there in another spelling (case aside, `_` for `-`) are refused with
403 and audited as `user_sign_in_refuse` with the reason, never the header's
content. They are not taken for an anonymous request, so that a broken or
attacked set-up shows. The page does not say which check failed.

### Read in one place

The outermost handler takes the headers, in any spelling, out of every request.
What is behind it, the access log and every upstream included, cannot see them.
Only the session package finds them again.

They sign somebody in at `/ui/auth/proxy` only, and what begins is an ordinary
session, with the limits, the idle timeout, CSRF tokens and audit events of all
others. Without the outermost handler nobody is believed.

Elsewhere the headers give nothing, on the API as on repositories. Refusing
there too was considered: a proxy that sets them on all paths would break
package clients, and a header that has no effect needs no refusal.

### A click, not a silent sign-in

`GET /ui/auth/proxy` shows a button; its `POST` signs in, with the pre-session
CSRF cookie and the origin check of the local form. A sign-in on `GET` would let
another site start or replace a session (login CSRF), and would undo a sign-out
with the next page.

### Another person, and signing out

If the headers, with both proofs, name somebody else than the session of a
person of the proxy, that session ends, audited as `user_sign_out`. Two people
at one browser are then never one in the audit log. Headers without the proofs
do nothing, so nobody can end a session with them. The sessions of local,
directory and single sign-on users are not compared: they signed in here as who
they are.

Signing out ends the session here. The proxy goes on knowing the person, and
only it can change that, so the page says so and links to `sign_out_url`.

### Who they are

- The issuer is `proxy:<name>`, which no URL and no directory is; the principal
  is `proxy:<name>:<user>`. Nobody is linked to a user of another issuer, also
  not one of the same name or email.
- The principals of `ui.oidc` and `ui.ldap` are bare subjects. One that begins
  with `proxy:<name>:` is refused while this is on.
- The user is printable ASCII without spaces and commas, at most 255 bytes, in
  lower case. Many proxies pass on the name as it was typed, and somebody
  disabled as `ada` must not come back as `Ada`.
- Roles come from the groups in `groups_header`, by `admin_groups`,
  `viewer_groups` and role bindings, at each sign-in. No role: refused, and the
  user is disabled, as with the other kinds. A missing header is no groups: nginx
  does not send an empty one. More than 1000 groups: refused, nothing changed.
- Disabled and deleted users stay out. The last-admin rule counts the proxy's
  admins while `ui.proxy_sign_in` has their issuer.
- Two-step sign-in is for local users (ADR 0120) and stays so. The proxy's
  people have what the proxy asks of them. A local user cannot use the proxy to
  get past their second factor, since the proxy's person of that name is another
  user.

Package clients have no part in this. They use tokens.

## Decisions for the owner

Each is the careful choice, and can be loosened later without breaking a file.

1. The secret is mandatory, also on loopback. Optional would be easier to set
   up, and would be left out.
2. A click to sign in, instead of entering without one.
3. User names are folded to lower case. A proxy whose identifiers differ only
   in case would join two people; none is known.
4. A person whose groups header is missing is disabled and loses their tokens,
   as with OIDC and LDAP. A proxy that stops sending groups does that to
   everybody who signs in meanwhile.
5. Headers on other paths than the sign-in page are ignored, not refused.

## Consequences

- Whoever has the secret and a listed address is anybody they like. That holds
  for the proxy, its configuration and its backups.
- The secret crosses the network in each request to the web UI. Off loopback,
  use `server.tls`.
- A session goes on after the proxy has shut somebody out, until its idle
  timeout or lifetime, and its cookie works past the proxy too if the server can
  be reached there.
- Without the proxy in `server.trusted_proxies` the audit log has its address
  for everybody, and there is no limit of sign-ins per client, only the one for
  all. `check-config` says so.
- The previous release refuses a file with the key.

## Alternatives

- **The header on every request, without a session.** CSRF protection, idle
  timeouts and the list of sessions all hang on the session.
- **A signed token from the proxy** (as some cloud proxies send). Better proof,
  but each vendor has its own, and one that speaks JWT mostly speaks OpenID
  Connect.
- **Reusing `server.trusted_proxies`.** See above.
