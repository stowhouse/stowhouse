# 0130 Source address ranges of tokens

Date: 2026-12-24
Status: Accepted (issue #420, its first half). Adds to ADR 0012 (tokens), 0020
(robot tokens), 0023 (workload identity and token exchange) and 0097 (download
links).

## Context

A token is a bearer secret. One that leaks, in a build log or an image, works
for whoever finds it, from anywhere, until somebody notices and revokes it. Many
tokens are only ever used from a few networks: the CI runners, the clusters.

## Decision

1. **`allowed_cidrs`**, an optional list of IPv4 and IPv6 ranges, on tokens in the
   configuration and the tokens file, on robot tokens (API and web UI) and on
   workload identity rules. Without it a token works from every address, as before.
   Personal tokens can have it, since they are made by the same form and request.
   Sessions of the web UI and tokens of `npm login` have none.
2. **The list is strict.** Host bits are refused, as in `server.trusted_proxies`. So
   is an empty list, which a script that found no addresses would send: it must not
   mean "everywhere". IPv4-mapped ranges are refused too, since an IPv4 client is
   always compared as IPv4. At most 32 ranges, because a download link carries them.
3. **The address is the one in the audit log**: the TCP peer's, or what a proxy in
   `server.trusted_proxies` reports. No other header counts. An address that does
   not parse is in no range.
4. **Checked where a credential becomes an identity**, in `internal/auth`. Every
   endpoint that takes a token goes through one of three functions there, so none can
   forget it. A test asks every mounted endpoint.
5. **What is derived from a token keeps its ranges.** An exchanged token
   takes them from its rule at every request, and the exchange itself is
   checked. A download link carries them, signed. A signed URL of the object store
   (ADR 0126) works without stowhouse, so a token with ranges gets none: stowhouse
   sends the bytes itself.
6. **Refused as an unknown token is**: the same 401, and it counts as a failed
   authentication. Whoever found the token does not learn that it is a real one.
   A link from elsewhere is answered as a forged one.
7. **The operator is told.** `stowhouse_auth_failures_total` has the reason
   `address`. A warning in the log and `token_refuse` in the audit log name the token,
   the client's address and the ranges, at most once a minute for a token and an
   address. This is the one refused credential in the audit log, because
   the token is known, and may be stolen.
8. **Set when the token is made.** A robot token's ranges cannot change, as
   nothing else it was given can. A rotation keeps them.

## Alternatives

- **403 with the reason.** Easier to debug for a client that moved, but it confirms
  to a thief that the token is good and that another address is all it needs.
- **Not counting it as a failure.** Whoever tries would see the difference: an
  unknown token leads to 429, this one would not.
- **Ranges for a repository, or for all tokens.** A firewall or the proxy does that.
- **Storing the ranges so that the previous release refuses the token**, as grants
  are (ADR 0063). It would close the gap during a rolling upgrade. But the token
  would show there as one without repositories, for a gap that ends with
  the upgrade and that waiting avoids.
- **Client certificates**, the other half of #420. Behind an ingress that ends TLS,
  stowhouse can learn of a certificate only from a header that it must trust the
  ingress to set and to strip. That needs a decision of its own; the issue stays
  open for it.

## Consequences

- Behind a proxy that is not in `server.trusted_proxies`, every client has the
  proxy's address. If that setting covers clients as well, they choose their address,
  and the ranges protect nothing.
- A client that moved gets a 401 that does not say why. Its operator finds it in the log.
- Clients that share an address share its budget of failures. One with a
  misplaced token can lock out the others, as one with a wrong token can.
- Whoever may read `/metrics` sees that some token was refused for its address.
- A token with ranges and the scope `admin` can create tokens without any. An admin
  may do that, and the audit log shows it. An admin token is worth giving no more
  than it needs.
- During a rolling upgrade a replica of the previous release accepts a robot token
  from everywhere, as it does not read the column; none of its writes loses it. It
  refuses a configuration with the key, and leaves out a runtime rule that has it.
- Tokens and workload identity rules are not replicated (ADR 0125), so no site can
  take one over without its ranges. A bundle's rule keeps them, and an older release
  refuses it.
- Downloads from the object store cost stowhouse the traffic again for these tokens.
