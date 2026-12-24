# 0072 Known vulnerabilities of proxied versions, from OSV

Date: 2026-12-23
Status: Accepted (issue #340); amended by
[0099](0099-vulnerability-rule-conditions.md) (conditions beside the
severity: CVSS score, KEV, EPSS, a grace period) and
[0101](0101-vulnerability-waivers-and-vex.md) (waivers of single advisories). Uses the threshold of ADR 0042 and the listing
of ADR 0055 for versions that have no SBOM.

## Context

The OSV sync downloads each ecosystem's whole export and keeps the `MAL-`
records. The `vulnerability` rule (ADR 0042) reads scan results, which exist
only for hosted versions with an SBOM. A proxied version with a published
critical CVE is therefore served without a word, although the record that
names it is in the archive the server has just thrown away.

## Decision

1. **A rule type of its own, `osv-vulnerability`.** It refuses a version that
   a non-`MAL-` OSV record above `max_severity` covers, with `ignore` and
   `fixable_only` as in the `vulnerability` rule: one threshold type decides
   both. Extending `vulnerability` was rejected. That rule judges what an SBOM
   lists, at download only, with `on_unscanned`; this one judges the
   version's own name and number, in listings too. One rule doing both would
   change what existing configurations mean.

   It runs at the metadata, artifact and promotion stages, not at a publish,
   as `osv-malicious` does, and on the same formats: npm, PyPI, Go, Cargo and
   Maven. A resolver so settles on a version that is not affected. Like that
   rule it is not one a name approval bypasses; an approval must list the
   exact version (ADR 0052).

2. **Opt in twice.** `osv.vulnerabilities: true` makes the sync keep the
   records, and a rule uses them; validation refuses a repository whose rule
   has none to use. Without the key the sync, its tables and every decision
   are what they were.

3. **Tables of their own.** `osv_vulnerabilities` and
   `osv_vulnerability_feeds` stand beside the malicious ones, because a
   replica of the previous release replaces `osv_malicious` whole during a
   rolling upgrade. One download fills both, each in one transaction. When
   the key is turned on, or the second write failed, the feeds' validators
   differ and the next download is unconditional, so a 304 always means that
   both are current.

4. **Severity is settled at the sync.** In this order: the affected package's
   own rating in words, the record's (`database_specific.severity`, which
   GitHub's reviewers set), the package's CVSS vectors, the record's; the
   highest of several vectors. v2.0, v3.x and v4.0 are scored by
   `internal/cvss`, written from FIRST's specifications (no dependency, ADR
   0006); the v4.0 score table is FIRST's, transcribed from the MIT-licensed
   `github.com/pandatix/go-cvss`, whose licence is kept beside it. v2.0 has no critical, as at the NVD. A score of 0.0 is
   `negligible`. Without any of these the severity is `unknown`, the lowest,
   which only `max_severity: none` refuses. A change of these rules in a
   later release has to reset the feed state, or stored severities stay until
   the export changes (it does daily).

5. **Records that share an identifier are one vulnerability.** The same CVE
   comes as a GHSA record and as a PYSEC, GO or RUSTSEC one. They are one
   finding, `ignore` matches any of their identifiers, and an unrated record
   takes the severity of the others. That matters: 2,747 of 15,623 PyPI
   records have no rating, and 172 of 8,550 vulnerabilities after this.
   Where the identifiers connect two records of the *same* database, one of
   them stands for several (RUSTSEC-2020-0014 names seven CVEs), and none are
   merged: ignoring one CVE must not ignore the rest.

6. **Matching follows OSV and the ecosystem's order,** as for `osv-malicious`:
   listed versions, SEMVER and ECOSYSTEM ranges with introduced, fixed,
   last_affected and limit. Withdrawn records and GIT ranges are left out.
   A timestamped build of a Maven SNAPSHOT is affected when either spelling
   is covered ([0078](0078-maven-version-policy.md)), in the report too.
   Two things differ, for this rule only:
   - A PyPI local build (`2.0+cu118`) is affected when the release it was
     built from is listed or is the last affected one.
   - An event a reviewed record wrote outside its grammar is read as it was
     meant: `13.0` and `17.06.0-ce` in SemVer, `2.7.1-NA` in PEP 440. Left as
     errors, a handful of these make every version of next, torch and
     docker undecidable.

7. **What cannot be decided goes to `on_error`,** `fail-closed` by default:
   records never synced, a failed read, and a version or range that has no
   order, the last only when the gate would refuse the record. This is what
   `osv-malicious` does. Stale records stay in use however old, and
   `stowhouse_osv_last_success_timestamp_seconds` is the older of the two
   feeds. `/readyz` waits for the first sync of the records an enforced
   fail-closed rule needs. An export without a single vulnerability is a
   failed sync, not an empty feed: a mirror of only the `MAL-` records would
   otherwise pass everything.

8. **A listing costs one read.** An engine keeps the prepared records of the
   last 128 packages until the feed changes, with concurrent readers sharing
   a load. Every version in the records is parsed once, not once per version
   judged. The feed's token is part of the decision cache's key, so new
   records take effect within 30 seconds and a 304 invalidates nothing.

9. **Findings.** `GET /api/v1/vulnerabilities/proxied` and
   `/ui/vulnerabilities/proxied` list the cached versions a record covers,
   judged when asked, with the gate status of ADR 0055. They are apart from
   the scan findings, whose fields (SBOM, scanner, component) these do not
   have and whose clients would have to learn that. A page examines at most
   1,000 versions. The state of the feeds is in `GET /api/v1/osv`.

Measured on the exports of 2026-12-23, on a 4-core machine:

| Export | Vulnerability records | Sync without | Sync with | Peak heap without | with |
|---|---|---|---|---|---|
| npm | 8,793 | 8.0 s | 12.8 s | 283 MB | 328 MB |
| PyPI | 15,623 | 0.6 s | 3.9 s | 23 MB | 139 MB |

All five ecosystems take 36 MB in Postgres. The package with most records,
tensorflow with 860, costs 33 ms to read and prepare and then 2.2 ms per
version; jenkins-core, with 259 records, 0.17 ms per version. The CVSS code
agrees with an independent implementation on every v2 and v3 base vector,
every v4 base vector and two million random v4 vectors, and with GitHub's own
rating on 96.7 % of the records that have both.

## Consequences

- An operator can keep versions with known critical vulnerabilities out of
  builds without an SBOM or a scanner. Dry-run first: on a busy
  proxy the rule refuses much more than `osv-malicious` does.
- A record published today refuses a version that was served yesterday, and a
  lockfile that pins it fails. `ignore` and an approval of the version are
  the ways past; a withdrawn record ends the refusal by itself.
- The rule is only as good as the records. GitHub's
  `last_known_affected_version_range` is not read, so an advisory without a
  fix can cover later versions that have one. Go records are matched by
  module, not by the packages a build imports. RUSTSEC's notices about
  unmaintained crates have no severity and count as `unknown`.

### Not done

- Dependencies of a version are not judged when it is requested; each is
  judged when it is requested itself.
- Bundles (ADR 0039) do not carry the records. An air-gapped installation
  points `osv.url` at a mirror of the exports.
- NuGet, RubyGems and the other ecosystems OSV has and stowhouse does not
  proxy or match.
- Records of an ecosystem that is no longer synced, or from before the key
  was turned off, stay in the table unread.
