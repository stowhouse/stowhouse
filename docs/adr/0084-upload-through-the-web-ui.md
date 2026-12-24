# 0084 Upload packages through the web UI

Date: 2026-12-23
Status: Accepted (issue #365). Amends ADR 0015 (the UI now writes
content, not only configuration) and ADR 0063 (a session can publish,
through this form alone).

## Context

Publishing takes a package client and a token. Somebody who has one file to
store, such as a vendor's jar or an installer, has neither set up.
Nexus and Artifactory have an upload form for that. ADR 0063 states that a
session cannot publish; the form needs that changed without opening the
repositories to cookies.

The danger is a second publish path that checks less than the first, and a
file upload is the one form whose body is too large to read before deciding.

## Decision

**The form makes the client's request.** `/ui/hosted/<repo>/upload` turns
each file into the `PUT` a client would have sent and hands it, in process,
to the repository's own handler, behind the same guard and metrics.
Validation, publish-stage policy, deployment policy, name claims, quota, the
size limit, audit, webhooks and counters are therefore the client's, and the
form shows the text the repository answered with. It never shows the text of
a server failure, and reasons go through the redaction of ADR 0063.

**Formats: those where files are the whole publish.**

| Format | What the form asks for |
|---|---|
| generic | Files, an optional folder, and a name when there is one file |
| maven | groupId, artifactId, version and the version's files; `pom.xml` is stored as the POM |
| pypi | Wheels and sdists |
| helm | Charts (`.tgz`), each followed by its `.tgz.prov` if it has one |
| apt | `.deb`, with distribution and component when the repository has several |
| rpm | `.rpm` |

- **PyPI needed one addition.** twine sends the metadata as form fields next
  to the file. Here the repository reads it from the stored file, as
  `python -m build` wrote it, and refuses a file whose metadata and name
  disagree. The rest is the code twine's upload runs. This `PUT` exists for
  the form only: a client that sends one gets the answer it got before. The
  long description and attestations are not recorded.
- **Not npm, Cargo, Go or OCI.** `npm publish` and `cargo publish` send a
  document they derive from the package, Go needs a zip built by its rules,
  and an image is many blobs. Building those here would be a second
  implementation of each client. Apt source packages and rpm `comps` and
  `updateinfo` stay with `PUT`.

**A session has the rights of its owner's token.** The publish carries
`auth.OwnerRights`, the rule that already caps a personal token (ADR 0063),
so a person can do in the form what they could do with a token of their own
and no more. The audit principal is the signed-in user, with the address of
the browser. The cookie is not passed on, and repository URLs still take no
cookie. Somebody who may read but not publish sees no button and gets 403;
a repository they may not read is 404. A bearer token on the form is
403: it has the repository's URL.

The session and its rights are checked again before each file and at the end
of each file, before it is published. A large file can take longer than it
takes to disable a user.

**Nothing of a file is read before the request is trusted.** The session
cookie is `SameSite=Lax`, and the middleware checks `Origin` or `Referer`.
It then reads the first part of the body, which must be the CSRF token. The
form puts it first. A token anywhere else would mean buffering or
publishing files before knowing who sent them. The right to publish is
checked next, then the text fields, then the first file is streamed.

**Limits.**

- All fields together: 64 KiB and 15 seconds.
- A file: the repository's `max_upload_bytes`, and 16 files per form. There
  is no limit on the total time, since a slow line is not an attack, but a
  body that sends nothing for a minute is cut off.
- After a refusal the rest of the form is read and thrown away for at most
  30 seconds. A browser shows an answer only once it has sent its request;
  closing earlier shows a connection error instead of the reason.

These are constants, not settings: nobody has asked for another value.

**Several files are several publishes.** They are published in the form's
order, and the first refusal stops the rest. Files before it stay, and the
page lists what was published, what was refused and what was not tried.
Undoing them would mean deleting, which a publisher may not do and clients
may already have downloaded. `mvn deploy` and twine leave the same state. A
truncated body never publishes its last file: the part has no closing
boundary.

**Names are data.** The browser's file name loses any directory, and one
with spaces, `/`, `\` or control characters is refused, not repaired.
Folders and Maven coordinates are validated before a file is read, and the
repository's own path parser has the last word. Whether a file may be
replaced is `hosted.deployment`, as for clients. The browser's content type
is stored for generic files and never sniffed; downloads are already
sandboxed with `nosniff`.

**Which repositories.** Hosted ones that are not `read_only`; replicated
targets are read-only, so they are excluded too. A group's page links to the
form of its writable member, for those who may publish there.

**No JavaScript.** It is a plain multipart form with one file input. A
browser clears that input after an error, so the files have to be picked
again while the text fields keep what was typed.

## Consequences

- A publisher sees the repository's upload limit, whether it allows
  redeploying, and an apt repository's distributions, which ADR 0063 hides
  as settings. A client learns the same from the answers.
- A reverse proxy with a body limit refuses large uploads before stowhouse
  sees them (operations.md, "Uploads through the web UI").
- An upload ends when its replica shuts down, like any client's.

## Not done

- Upload progress and drag and drop: both need a script.
- An upload endpoint in the admin API. Automation has the repository URL.
- Generating a POM for a jar that has none.
