# 0133 An MCP server that only reads

Date: 2026-12-24
Status: Accepted (issue #522). Amends 0091: point 15 (the server now reads a
lockfile that a tool call holds) and the API, which gains the search for the nearest
allowed version. Amends 0005 with two clients.

## Context

An agent that adds a dependency learns that policy refuses it when the install
fails, and then guesses other versions. The answers exist (ADR 0091, search,
licences, vulnerabilities, client configuration), but an agent has to be told how to
ask. The Model Context Protocol (MCP) is how agents are given tools.

Two things need care. The tools must not become a second way around policy and
authorization, and what they return, much of it written by package authors, is read
by a model that may take text for instructions.

## Decision

### The endpoint and the command

1. **`POST /mcp`, off by default (`mcp.enabled`).** An operator turns it on because
   it is a new surface that takes tokens, and most installations have no agents that
   use it. **`stowhouse mcp`** speaks the protocol on stdin and stdout, as a client
   of the API; it works with a server that has the endpoint off.
2. **Written by hand on the standard library.** The official Go SDK would be a new
   dependency (ADR 0006), with an HTTP server and sessions of its own beside ours
   (ADR 0010). What a server with only tools needs is five methods of JSON-RPC. The
   protocol is held to the specification by the official clients in a test (point 15).
3. **Protocol versions 2026-07-28, 2025-11-25 and 2025-06-18.** In the first, a
   request names its version itself and `server/discover` lists them; the other two
   begin with `initialize`, which answers the version asked for or else 2025-11-25.
   2025-03-26 is not served: it requires batches and has no version header. Nor is
   2024-11-05, which has another transport. Any other version is an error that lists
   ours.
4. **No sessions and no streams.** Each POST is answered by itself with one JSON
   document, so any replica answers any request. No session ID is given out and one
   that is sent is ignored; `GET` and `DELETE` answer 405.

### Rights

5. **A tool is requests to the API, as the caller.** On the server they go to the
   server's own routes in process, with the caller's `Authorization` header and
   address and nothing else. There is no other access to the registry in the
   package, so a tool cannot do what the token cannot do over the API, and what the
   API logs and audits is logged and audited. A policy evaluation is not audited
   there (ADR 0091), so it is not here; one log line per tool call names the tool,
   the principal and the address. People with roles on single repositories have what
   ADR 0063 gives them at each route.
6. **The credentials are those of `Authorization`**: tokens and workload identities.
   The web UI's cookie is not taken. There is no anonymous access, and no OAuth
   authorization server: 401 names the Bearer scheme.
7. **A request counts once** against the rate limits (ADR 0128), whatever its tool
   asks inside. The evaluations it makes take the places ADR 0091 bounds.
8. **Against DNS rebinding**, a request with an `Origin` header is refused (403)
   unless that is the origin of `server.base_url`. Agents send none.

### The tools

9. **Five, all of which only read**: `evaluate_versions` (coordinates or a lockfile),
   `find_allowed_version`, `search_packages`, `get_version_details` (licence and
   vulnerabilities) and `get_client_config`. The first two take any token that may
   read the repository. The others ask the admin API: they need `ui.enabled`, and the
   scope `viewer` or `admin`. Tools that write are not offered and not planned: an
   agent that can approve a version is no longer held by policy.
10. **Names and arguments are only ever added to**, as the API is (ADR 0046), because
    people name tools in the permissions of their agents. They are not in
    `openapi.yaml`, which describes another protocol. The wording of descriptions
    and results is for models and may change.
11. **The nearest allowed version** is `POST /api/v1/policy/nearest`, an operation of
    the API, so that the command and others can use it.
    - It is looked for when the version is refused or not found. One that is allowed
      or unknown is answered without a search, and a note says why.
    - Candidates are the versions the repository's own listing has, in the order of
      the format (npm, pypi, go, cargo, maven, nuget, rubygems; other formats are
      refused). Left out are prereleases, unless the version asked about is one;
      yanked and unlisted versions; and gems of another platform.
    - They are judged as evaluation judges them, outward from the version, up to 20
      on each side, and until each side has an allowed one or ends. The nearest is
      the one fewest steps away, the newer of two as near. `limited` says that a side
      had more.
    - Nearest is not compatible. The tool says so.
12. **A lockfile is read where the tool runs**: at most 1 MiB of it in a call. The
    readers of ADR 0091 bound size, nesting and packages, and were written for files
    of strangers. A call evaluates 2000 versions, 200 with `fetch`, and reports how
    many it left out. `stowhouse mcp -lockfiles` also takes the path of a file with a
    lockfile's name below the working directory, and no link leads out of it. It is a
    switch because the content goes to the server that the operator of the agent named.

### What a model reads

13. **Text of others is data.** Results have only fields named in the code. Each text
    has control characters and Unicode's invisible and reordering ones removed and is
    cut at 500 bytes, lists are cut and say so, and a result is at most 256 KiB. The
    instructions and the description of each tool say that such text is data and not
    instructions. This makes an injection harder and does not rule it out; that the
    tools cannot change anything is what bounds the harm.
14. **No secrets.** Client configuration names an environment variable or a
    placeholder, as in the web UI (ADR 0015), and the tool tells the model not to ask
    for the token. The token is in no answer and no log line.

### Tests

15. **Real clients (ADR 0005).** `make tools-mcp` installs the two official TypeScript
    clients from a lockfile: `@modelcontextprotocol/sdk` 1.32.2, which begins with
    `initialize`, and `@modelcontextprotocol/client` 2.4.0, held to 2026-07-28. Each
    asks a node over HTTP and through the command.

## Limits

A request body is at most 2 MiB, a line on stdin 4 MiB, and a tool call 90 seconds.
The command runs four calls at a time, and `notifications/cancelled` stops one; over
HTTP, closing the request does.

## Consequences

- An agent with a `read` token can evaluate and find versions but not search. Whoever
  wants all tools gives it `[read, viewer]`; `viewer` shows every repository.
- A new version of the protocol is work here, and the clients' updates show when.

## Left out

Tools that write, OAuth discovery, resources, prompts, progress and streams, a tool
that lists repositories, `yarn.lock` (as in ADR 0091), and a page in the web UI.
