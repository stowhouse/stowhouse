# 0090 Licences from Maven POMs and SBOMs

Date: 2026-12-23
Status: Accepted (issue #371). Extends ADR 0031 (licence rules), ADR 0027 and
ADR 0049 (Maven) and ADR 0036 (SBOMs).

## Context

The licence rule of ADR 0031 judges the licence a version's metadata states.
It knows none for Maven, OCI, Go, apt and generic versions, so there the rule
does nothing (`on_unknown: warn`) or refuses everything (`deny`). Two
documents could tell it more:

- A Maven version's POM has `<licenses>`: free-text names and URLs, inherited
  from a parent POM when the POM has none. Nothing checks them, and they are
  spelled in many ways.
- An SBOM (ADR 0036) states a licence per component. ADR 0031 promised it as
  a later source.

A wrong reading is worse than none: a guess can turn a licence the operator
denies into one the operator allows.

## Decision

### Opt-in, per rule

`licence.sources` lists the further places a rule looks: `pom`, `sbom`. The
default is none, and a rule without it decides exactly as before (only the
reason for an unknown Maven licence now names the setting). `sources` on a
rule used by a format it says nothing about has no effect.

Sources are asked in a fixed order, metadata, POM, SBOM, and a later one only
when the earlier **declares nothing**. A licence that is declared but not
understood stays unknown: an SBOM must not overrule what the publisher wrote.

They are asked at download, publish and promotion, **never for a listing**. A
listing would cost one or more fetches per version it names. It shows the
version, and the download is refused, as for PyPI and Cargo (ADR 0031).

### The declaration of a Maven version

- **Which file.** The version's own POM; for a timestamped build of a
  SNAPSHOT, that build's. A proxy reads it from its cache, or fetches,
  verifies and stores it exactly as when a client asks for it (`.sha512`,
  `.sha256`, `.sha1`; `maven.require_checksums`).
- **Parents.** Followed only when the POM has no `<license>`, as Maven
  inherits the element whole. At most 10 parents. A cycle, a version range, a
  property, `LATEST`, `RELEASE` or an incomplete coordinate ends the search
  with "unknown": what it stands for depends on the build.
- **Where parents are looked for.** In the same repository only: a proxy's
  upstream, within its `upstream.include`/`exclude` and version policy; a
  hosted repository's own files; for a promotion or an import, the **target**
  repository's. A group is not consulted, because a repository's decision must
  not depend on which groups name it. A parent that is elsewhere makes the
  licence unknown, and the reason names the parent. The remedies are to
  declare the licence in the POM, to store or promote the parent first, or an
  exception.
- **Properties** (`${...}`) in a name or a URL are not resolved: unknown.
- **Several `<license>` elements are a choice**, as Maven's POM reference says
  ("the user can choose any of them"). One allowed licence is enough. If every
  one that is understood is refused, the version is refused even when others
  are not understood. Some projects list licences that all apply; the POM
  cannot say so, and they are judged by what the format defines. This differs
  from several PyPI classifiers, which must all be allowed. Who disagrees for
  a package can deny it with a `package-list` rule.
- **Bounds.** 1 MiB, 100 levels, 16 licences, 512 bytes per name, URL or
  coordinate. A DOCTYPE or any other directive is refused, so no entity can be
  declared; the named HTML entities are known, as POMs use them. UTF-8,
  US-ASCII and ISO-8859-1. An element given twice is refused. A POM outside
  these bounds is "unknown", not an error, and no other source stands in for
  it.

### Names to SPDX

`internal/licence/names.go` holds hand-reviewed tables from names and URLs to
SPDX expressions. A name matches **whole**, ignoring only letter case, runs of
white space and a leading "the"; a URL ignoring case, `http`/`https`, `www.`
and a trailing slash. There is no fuzzy or substring match. The tables cover
the spellings found in a sample of widely used Maven Central POMs.

- A name that is itself an SPDX expression is used as such.
- The name decides. A URL stands in for a missing name, and completes a name
  that leaves the version open ("The BSD License" with the BSD-2-Clause page).
  "BSD License" alone is unknown.
- A name and a URL of different licences are unknown. For a GNU licence they
  agree when they name one version, since `-only`, `-or-later` and an added
  exception share a page; the name's form counts, so a URL never adds a
  permission.
- Pages whose text changes (`gnu.org/licenses/gpl.html`) or that hold several
  licences without versions are not in the tables.
- A GNU licence named by version alone is read as `-only`, as for PyPI
  classifiers.

SBOM licence texts go through the same names. The package is shared, so that
other features (a licence inventory) read names the same way. npm, PyPI, Cargo
and rpm declarations do **not** use the tables: that would change what
existing rules decide.

### A POM stays downloadable

With `sources` set, a version's POM, its checksums and its signatures
(`.asc`, `.sig`, `.sigstore`, `.sigstore.json`) are served whatever the licence. Maven reads the POMs of versions it then does not
use (mediation, parents, imported BOMs), so refusing one would fail builds
that never touch the refused jar. The POM is metadata, not the licensed work.
Every other file of the version is judged. Publishing, promoting or importing
a POM is judged.

### Cost, caching and outages

A build fetches the POM and all its parents before a jar, so the rule finds
them in the cache: a test shows the same upstream requests with and without
it. If they are not cached, a version costs its POM and each parent once, with
their checksums. Parsed POMs are kept in memory by digest (2048), and the
decision is cached per version (`policy.decision_cache_ttl`), so a build with
500 dependencies costs one evaluation each, over parents they mostly share.

What depends on another document may change without the version changing: a
parent that is missing or moves (a SNAPSHOT), any POM of a hosted repository,
which can be deleted, and SBOMs. Such a decision is cached for 30 seconds only.

A POM that cannot be fetched is an error of the rule, not a licence:
`on_error` decides, and nothing is cached. When `fail-closed` refuses for this
reason, the proxy answers with the upstream's failure (502 or 503), not 403.
A POM that upstream does not have (404) is unknown.

### Publishing before the licence is known

`mvn deploy` sends the jar before the POM, and an SBOM is uploaded after the
version it describes. At the publish stage a licence whose document is still
to come is therefore let through, also under `on_unknown: deny`, with a reason
that says so. The download applies `on_unknown` until the document is there.
A stored POM drops the version's cached decisions at once. Promotion makes no
such allowance: there is nothing later.

If the POM is refused, the jar sent before it stays stored without one. Under
`deny` it cannot be downloaded; under `allow` or `warn` it can, as any version
of unknown licence.

### SBOMs

- **Which ones.** Those stored (uploaded, attached by attestation or
  referrer) for the version's coordinates and the **SHA-256 of the file
  judged**. stowhouse and its scanners generate none. All of them count: each
  is a statement about the same bytes, and all must be allowed.
- **The version's own licence** is that of the component that *is* the
  version: its package URL names it, or without one its name and version.
  CycloneDX describes the subject in `metadata.component`, which is not
  indexed; it is read from the stored document. An apt or rpm package URL
  carries a distribution that coordinates lack, so those are not matched.
- **Components are a separate setting**, `sbom_components`, off by default and
  valid only with `sbom`. Every component must then be allowed, and one with
  no known licence makes the version unknown. For an image, whose components
  are what matters, they stand for the image's licence; for other formats the
  package's own is still required. The reason counts and names up to five
  components. Entries that are no package (a scanned directory, the operating
  system, the image itself) are left out when they state no licence and the
  document says what they are: by an image's package URL, or without a package
  URL by the CycloneDX `type` or the SPDX `primaryPackagePurpose`. That is not
  indexed, so the stored document is read again when it matters. Everything
  else without a licence is a package nobody could judge, and unknown; an
  image that states a licence is judged by it.
- **Exceptions** match the version judged, not its components; the licences an
  exception grants apply to its components too.
- **Who is believed.** SBOMs are kept by coordinates and digest, not by
  repository (ADR 0036), and nobody verified them. Whoever may publish the
  same bytes under the same coordinates to any hosted repository can state a
  licence for them. This is the trust the vulnerability rule already places,
  and it matters only for versions whose metadata declares none.
- A proxy that does not know a file's SHA-256 before it fetches it (Maven,
  npm) finds no SBOM. An OCI index has none unless one is attached to the
  index itself.

## Rejected

- **On by default.** It would refuse builds that pass today.
- **Reading properties from the POM or its parents.** Profiles, the command
  line and settings can change them.
- **Matching names by likeness, or by the text behind the URL.** See Context.
- **Judging a jar by its `META-INF`.** It is not the declaration, and needs
  the jar before the decision.
- **Per-component exceptions.** Useful for images; left until asked for.

## Consequences

- One licence rule can gate Maven, and images that carry SBOMs.
- In-house artifacts that inherit from a parent on Maven Central and declare
  no licence are unknown in a hosted repository.
- With `on_unknown: deny`, images need care: an index, a signature and an SBOM
  artifact are manifests too, and without an SBOM of their own they are
  refused on download. A deny list with `on_unknown: warn` avoids that.
- The previous release refuses a rule with the new keys: set them when every
  replica runs this one. No migration.
- The licence report (ADR 0089) does not read these sources for its `policy`
  column: where a rule's SBOM source decides, it has no answer.
- `HostedPublish.ForgetAdded` lets a publish drop cached decisions although it
  only adds a file.
