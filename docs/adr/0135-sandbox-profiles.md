# 0135 Sandbox profiles: every package client configured at once

Date: 2026-12-24
Status: Accepted (issue #524)

## Context

An agent sandbox or a CI runner has a dozen package clients, each with a file of its
own. One that is not configured asks its public registry, past every policy. The client
configuration of one repository exists (`GET /api/v1/repositories/{name}/client-config`),
for a person to paste, and needs a scope of the admin API.

## Decision

1. **A profile is a named map of format to repository** in the configuration file
   (`profiles`), so one repository for each format is the only thing it can say. It is
   configuration and nothing else: it grants nothing and carries no policy rules or
   defaults for them. Rules belong to repositories (ADR 0004); a second place to set them
   would raise the question which one wins.
2. **In the file only.** No runtime profiles, no table, no UI page, not replicated
   (ADR 0125). A profile may name a runtime repository when `runtime_repositories` is on.
   A repository that is missing then is found when the profile is asked for.
3. **`GET /api/v1/profiles/{name}/client-config` takes repository credentials**, as
   policy evaluation does: the sandbox asks with the token it installs with, and that needs
   no scope of the admin API. Never a session, and never anonymously, even where
   anonymous read is on: which repositories belong together is told to nobody without a token.
4. **It reveals no repository that the token may not read** (ADR 0063). Such a repository
   is left out, `complete` is false, and neither its name nor its format is told. A profile
   with nothing to show answers 404, as a missing one does. A token limited to some paths of a
   repository may not read the repository as a whole and counts as one that may not.
5. **One set of generators.** `internal/clientconfig` gives each snippet the files it is
   part of. The endpoint, the setup page and the command use the same text. A file that
   two clients share (`~/.netrc`) is merged there.
6. **`stowhouse sandbox setup` never loses a file.** One that it did not write, or that was
   changed since, stops it before anything is written; `-move-aside` renames it once.
   What it wrote is known by digest (`~/.config/stowhouse/sandbox.json`), so a run with a new
   token replaces its own files. Files have mode 0600 and appear whole. Links out of the home
   directory are not followed.
7. **The server cannot name any file.** The command writes only the paths compiled into
   it, so a server that was taken over cannot write a shell's startup file. It can still
   choose what the clients' files say, which is what the command is for.
8. **The token is written into the files**, since not every client reads a variable, and is
   never an argument or printed. It must consist of letters, digits, `.`, `_`, `~` and `-`,
   which need no quoting in any of the formats; what stowhouse generates does. The command takes
   the token it is given, or trades a workload's OIDC token first (ADR 0023). It makes none.
9. **An incomplete profile is an error**, unless `-allow-incomplete`: the client left out
   would keep asking its public registry.
10. **Gradle gets an init script** that changes the address of every Maven repository a build
    names. Adding a repository would leave the others in use.
11. **What is not written is said.** The command lists formats it left to be done by hand:
    - apt, rpm and apk: system files that need root, the distribution's release and a signing
      key that must be verified by a person or an image build.
    - conan, generic, and hosted go, cargo and Terraform repositories: no file that is right without
      knowing the project.

## What gets past the files

Seen with real clients in a network namespace that reaches only stowhouse
(`e2e.TestSandboxProfile`). The network must block these; the profile does not.

| Leak | Decision |
|---|---|
| npm, cargo and go fetch git dependencies from their host | Out of scope: stowhouse is no git server. Publish the dependency to a hosted repository |
| Install scripts of npm packages download what they like | No setting covers them. `ignore-scripts` is the user's choice: it breaks packages that need theirs |
| `uv python install` asks releases.astral.sh and github.com | Recipe: `UV_PYTHON_INSTALL_MIRROR` and a generic proxy |
| `rustup` asks static.rust-lang.org | Recipe: `RUSTUP_DIST_SERVER` and a generic proxy |
| A Gradle wrapper asks services.gradle.org | Recipe: `distributionUrl` and a generic proxy |
| An image name without a registry goes to Docker Hub | No recipe: a mirror setting of docker takes no path, and images are served below `/<repository>/`. Write the name with stowhouse's host |

## Alternatives

- **Environment variables only.** Many clients have none for the token, and a process started
  without the shell's environment misses them. `-env-only` is there for who wants two variables.
- **Merging into files that exist.** It takes a parser and a writer for each of ten formats,
  and a leftover `extra-index-url` keeps the leak open. Refused instead.
- **The admin API's viewer scope for the endpoint.** Every sandbox would hold a token that
  reads the admin API.

## Consequences

- The files hold a token in clear text. Use a short-lived one; when it ends, run the command again.
- Files are written where clients look on Linux; the command refuses to run elsewhere.
- A variable such as `PIP_INDEX_URL` goes before a file. The command warns of those it knows.
- The previous release refuses a configuration file with `profiles`, and the chart refuses it with their tags.

| Predicate | Test |
|---|---|
| Validation | `config.TestProfiles` |
| Who is told what; one 404 for all reasons | `server.TestProfileClientConfig` |
| Nothing is lost, modes, links, refused paths and tokens | `sandboxsetup.TestSetup*` |
| The command, its exit codes, no token in its output | `main.TestSandboxSetup` |
| Real clients reach nothing but stowhouse; each leak and recipe above | `e2e.TestSandboxProfile` |
