# 0095 API clients from the OpenAPI document, and one way to sort lists

Date: 2026-12-23
Status: Accepted. Issue #376. Builds on ADR 0046 (the contract) and
ADR 0006 (dependencies).

## Context

The admin API has a document that tests hold it to (ADR 0046), and whoever
automates against it writes a client by hand: this repository did for
`stowhouse policy explain`, and the Terraform provider did. A generated client
is only worth having if it is right for the whole document, matches the server
it came with, and costs the project little to keep.

Of the paged lists only the file search (ADR 0075) could be sorted.

## Decision

### The clients

1. **Go, TypeScript and Python, each with a generator that takes this OpenAPI
   3.1 document**, which was tried, not assumed (`type: [object, 'null']`,
   `anyOf`, several content types). Every version was more than two weeks old:

   | Language | Generator | What the client then needs |
   |---|---|---|
   | Go | oapi-codegen v2.9.0 | `oapi-codegen/runtime`, and through it two small modules |
   | TypeScript | openapi-typescript 7.13.0 | openapi-fetch, a small wrapper of `fetch` |
   | Python | openapi-python-client 0.30.0 | httpx2 and attrs |

   ogen v1.26.0 refused the document ("multiple types are not supported").
   openapi-generator was not tried: it needs a Java runtime for all three.
2. **The document is not bent for them.** Three edits were made, none of which
   changes a byte on the wire: two component schemas have names that no longer
   collide with those generators derive (`UserRoleChange`,
   `RoleBindingRoleChange`), and one array says `items: {}`.
3. **What a generator cannot do well is left out and said.** The Python
   generator makes of the SBOM upload, which has five content types, a
   function that always sends one of them. That operation is not in the Python
   client; its README shows the request through the client's own HTTP client.
   In the Go client the YAML answers are bytes. The generation fails when the
   Python generator warns that it skipped anything else.
4. **The generated code is not committed.** It is 39,000 lines of Go alone,
   and every change of the document would carry its diff. `make clients`
   generates and packages all three into `clients/dist` in about 15 seconds.
   There is then no committed copy to be out of date: CI generates from each
   commit's document, and an end-to-end test publishes the packages to a node's
   hosted repositories, installs them from there and runs the same program in
   each language. The same commit gives the same files.
5. **They are release assets, and nothing is published to a registry.** The
   release workflow builds them in a job of its own, which can only read the
   repository, and hands the files to the job that signs and publishes; that
   one restores no cache, which the first could have written. GoReleaser attaches them and lists them
   in `checksums.txt`, whose signature covers them. No credential is new. They
   have no SBOM of their own: they contain no third-party code, and each
   declares its dependencies in its own metadata. An installation publishes
   them to its own hosted repositories
   ([api-clients.md](../api-clients.md)).
6. **The Go client is a module of its own**, `clients/go`, so that the server's
   `go.mod` gains nothing and importing the client brings none of the server's
   dependencies. The repository holds that module without its generated file,
   so it is used from the released module zip, not from a commit.
7. **A client has the version of the release it is in**, not the contract's:
   two releases with one contract can differ in the generator. The contract's
   version is in the npm package's `stowhouse.contract`. The Go module's path
   needs `/v2` from v2.0.0 on; without it the build refuses the version, so
   the release stops before it publishes anything.
8. **What is promised is the wire, not the names.** `/api/v1` only grows, so a
   client works with every server of its version or later; an older server
   answers 404 to an operation it does not have and may ignore a parameter it
   does not know. Names and types in the generated code follow the generator
   and may change with a release: pin the version.

### Sorting

9. **One spelling, that of the file search**: `sort` is a key, with `-` before
   it for the reverse, and anything else is a 400 on `sort`. Without it each
   list has the order it had.

   | List | Keys | Default |
   |---|---|---|
   | `/search` | `name`, `repository`, `updated` | best match |
   | `/sboms` | `name`, `version`, `repository`, `created` | `-created` |
   | `/components` | `name`, `version`, `repository`, `created` | `-created` |
   | `/held-names` | `created` | `-created` |
   | `/webhook-deliveries` | `created` | `-created` |
   | `/search/assets` | as before (ADR 0075) | `name` |

10. **Only orders that cost nothing more.** The first three find every match
    before they cut a page, in any order, and the component search has a time
    limit. The next two are read by id, whose index serves both directions. No
    index and no migration is needed.
11. **Every order is total.** Ties fall back to the list's own order, which
    ends in something unique, so pages neither repeat nor skip a row while
    nothing changes.
12. **A cursor belongs to its order.** The lists read by id continue
    `-created` with `before` and `created` with `after`; the other one is a
    400, not a filter. The file search's cursor carries its order. An offset
    cannot tell: send the same `sort` with every page.
13. **Text is compared by bytes**, versions too, so `10` comes before `9`. A
    version order differs by format and could not be an SQL `ORDER BY`.

## Not done

- **Lists without a sort.** The audit log: the oldest first within a time range
  would walk the largest table from its start or need another index; the export
  and forwarding (ADR 0077) serve whoever wants it in order. The
  vulnerabilities: their order lets the query stop early, and another would
  read every finding. Promotions and changes are histories, read from the
  newest. Users, role bindings, approvals and the lists by name (packages,
  hosted files, claims) are paged by the id or the name itself. Repositories,
  rules and tokens come whole, for the caller to sort.
- **The web UI** has no new controls; the API was asked for.
- **npm, PyPI and a public Go module.** They need accounts, names and a
  decision that are the maintainer's:
  [api-clients.md](../api-clients.md#publishing-to-the-public-registries).
- **The Terraform provider and `policy explain` keep their own clients.** They
  use a few operations, and the provider is released on its own.

## Consequences

- A change of the document that one of the generators cannot take fails CI.
  The way out is another name or a dropped operation in that client, not a
  change of the API.
- The generators run code from npm, PyPI and the Go module proxy in CI and in
  the release workflow, there without a credential that can publish. What they
  make is still signed and released, so they are pinned, the first two
  by lock files with hashes, npm's install scripts are off, and the age rule
  applies.
- CI's end-to-end job takes about 15 seconds longer, plus the build of
  oapi-codegen when the tool cache is cold.
- `make vuln` scans `clients/go` like every module here, without its generated
  file; the npm and Python dependencies are not scanned. Dependabot watches all
  three.
