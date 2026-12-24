# 0065 Package lists: a rule that allows or denies named packages and version ranges

Date: 2026-12-22
Status: Accepted (issue #352)

## Context

No built-in rule refuses a package by name. Keeping one compromised
release out, banning a package or limiting a repository to a chosen set
needed a WASM plugin (ADR 0033; `examples/policy-plugin` is one). The
`dependency-confusion` rule (ADR 0032) matches names, but it applies to
proxies only, says "dependency confusion" in every refusal and knows no
versions. Commercial registries offer allow and deny lists as a basic
control.

A name list is easy to write and easy to get wrong in the direction that
matters: a deny entry that matches nothing looks like protection. The
registries also differ in which spellings are one package, and in whether
versions have an order stowhouse knows (`internal/version` has SemVer, PEP
440 and Maven).

Signals from outside (OpenSSF Scorecard, popularity, end of life) are not
part of this: they need feeds and are a decision of their own.

## Decision

1. **One rule type, `package-list`**, registered as ADR 0024 describes,
   with a `package_list:` block of two lists, `allow` and `deny`. An entry
   has an `ecosystem` (a repository format), `packages` (patterns in
   `MatchPathPattern` syntax), optional `versions` and an optional
   `reason`. `ecosystem` is required: how a name is spelled and how a
   version is ordered depend on it, so an entry for "any" could be
   validated for neither.
2. **Deny beats allow.** Order in the file does not matter, and a narrow
   allow entry does not reopen a wide deny. An exception to a deny is an
   approval (decision 8), which has an expiry and a reason.
3. **An allow list is exhaustive.** Where a rule has one, a version no
   entry matches is refused. "Allow" in the sense of "exempt" was
   rejected: it would let an entry here silently weaken another rule. The
   engine combines rules by severity (ADR 0003), so an allow here never
   overrides another rule's refusal, and two package-list rules with allow
   lists let through only what both name.
4. **A repository whose format has no allow entry cannot name a rule with
   an allow list.** Refusing everything there would be the strict reading
   and ignoring the list the lenient one; both surprise, so it is a
   validation error. The rule itself, if ever reached, refuses. A deny-only
   rule may be named by any repository, so one list serves a fleet.
5. **Names.** Spellings that a registry resolves to one package are one
   name for both lists: PEP 503 for PyPI, lowercase with `-` for `_` for
   crates.io, and on a proxy of Docker Hub `<name>` for `library/<name>`
   (ADR 0041). Beyond that the lists differ. **Deny ignores case in every
   ecosystem**, because an upstream may resolve another case to the same
   content (`github.com/Acme/lib` on a case-insensitive host) and the cost
   of a false match is a refusal that names its entry. **Allow does not**,
   because npm's legacy names, Go module paths and Maven coordinates that
   differ in case are different packages, and allowing one must not allow
   the other. ADR 0032's proxy rule folds npm only; it is unchanged.
   Go major version suffixes and Maven relocations are different packages,
   not spellings, and need their own entry or a `**`.
6. **A pattern that can never match is refused at validation**: a PyPI or
   crate name not in normalized form, a Maven name without its group, an
   npm scope without `/*`, an image with a tag, a name with a version in
   it, a Go path in `!` escapes. An image name that starts with a registry
   host is accepted, since a mirror can really hold one, and matches only
   there.
7. **Versions are intervals in the ecosystem's order**
   (`version.ParseRange`): comma-separated `=`, `<`, `<=`, `>`, `>=`
   bounds, any of an entry's ranges. One syntax for all ecosystems was
   chosen over npm's, pip's and Maven's own: three parsers with three
   treatments of pre-releases would be more to get wrong. Pre-releases are
   ordered like any version, as OSV ranges are. A bare version is an
   error, because Cargo reads it as a caret range. A range nothing can be
   in is an error.
   - **An ecosystem without an order** (`oci`, `apt`, `rpm`) refuses
     `versions` at validation.
   - **A version that does not parse** is refused when an entry with
     `versions` names its package: a deny entry applies, an allow entry
     does not. This is an outcome, not a rule error, so `on_error:
     fail-open` does not turn an odd version string into a way past a
     deny, and the decision is cached.
   - **PyPI local versions**: denying `1.0` denies `1.0+cu118`, as pip's
     `==1.0` includes it; allowing `1.0` does not allow it.
8. **Approvals.** The type is not `NameApprovable`. ADR 0052 keeps name
   approvals for rules that judge time or trust; a deny entry judges the
   artifact, so only an approval listing the exact version passes it.
9. **Every stage, one answer.** The rule judges listings, downloads,
   publishes and promotions, and is stage-invariant: its answer depends on
   the coordinates and its parameters alone, which the rule set hash
   covers, so any parameter change misses the decision cache.
10. **`generic` is refused as an ecosystem.** Generic reads are not
    evaluated by policy, so a deny entry would stop uploads and not
    downloads.

## Consequences

- Runtime rules, the admin API, the web UI's *Parameters (JSON)* field,
  bundles and dry-run take the type with no code of their own (ADR 0024).
- An allow list refuses the dependencies of what it lists until they are
  listed too. Dry-run first.
- apt indexes are served as signed and OCI tags are not filtered (as for
  every rule), so there a refusal shows at the download, not in the
  listing.
- Pre-release handling differs from what npm and pip users expect of
  `>=2.0.0`; the operations guide says how to write it.
- Debian and RPM version ranges, and lists of OCI digests, are not
  possible. The first needs those orders in `internal/version`.
- The configuration gains keys only inside a new rule type (ADR 0061).
  A release without the type refuses a file that uses it, so upgrade
  before adding one.
