# 0102 Composer (PHP) repositories: proxy, hosted, groups

Date: 2026-12-24
Status: Accepted (issue #383)

## Context

Composer 2 reads a repository in three steps. `packages.json` says where the
rest is. `p2/<vendor>/<package>.json` lists a package's releases and
`p2/<vendor>/<package>~dev.json` its branches, in a minified form
(`composer/2.0`) in which each version states only what differs from the one
before. Each version names a `dist`, a zip, and usually a `source`, a git
repository.

Packagist, the public repository, holds no code. What that means for a
registry was checked against 23 of its largest packages (over 10,000
versions), with Composer 2.8.12 and in its source:

- A `dist` is a zip that GitHub makes when it is asked for
  (`api.github.com/repos/.../zipball/<commit>`, redirected to
  `codeload.github.com`), and its `shasum` is empty. GitHub does not promise
  the same bytes twice. The only identity is `reference`, the git commit.
- `source` lets a client clone the repository itself, by option
  (`--prefer-source`) or when the zip fails.
- Branches (`dev-main`, `2.x-dev`) are versions whose content changes.
- Composer reads credentials by host, and sends them for metadata and zips.

## Decision

### Paths, names and versions

1. **The Composer 2 protocol only.** A proxy, a hosted repository and a group
   all answer `packages.json` (`metadata-url`, `available-packages` or
   `available-package-patterns`) and `p2/`. A Composer 1 repository
   (`provider-includes`) and one with its packages inside `packages.json` are
   refused with an answer that says so.
2. **Zips are linked at stowhouse,** as absolute URLs below `dists/`. A client
   therefore needs one entry in `auth.json`, `http-basic` or `bearer`, for the
   metadata and the zips alike.
3. **Coordinates are `composer:<vendor>/<package>@<version>`,** the name in
   lowercase and the version as the repository spells it, which is how
   `composer.lock` does.
4. **A proxied branch is one version for each commit:**
   `composer:acme/web@dev-main#<commit>`. So a decision, an approval, a cached
   file and an audit line are about code that does not change.
5. **Versions are normalized and ordered as Composer does,** in
   `internal/version`, for ranges, OSV and "latest". 60,000 random pairs gave
   what composer/semver gives. A version whose `version_normalized` is not what
   its `version` gives is left out: a client would judge one and install
   another. A branch without a number has no place in the order, so a rule with
   a range or an advisory's range cannot tell, and refuses or takes its
   `on_error`.

### Proxy: what is verified and pinned

6. **The zip is held to what there is.** An upstream's `shasum` (SHA-1) must
   match when it states one. GitHub writes the commit in the zip's comment;
   when a zip has a commit there, it must be the `reference`. A failure is a
   502, audited as a denial by `composer:digest` or `composer:reference`. A
   zip without either is taken on the word of the upstream and TLS.
7. **The first download pins a release.** Its commit is recorded with the
   cached file. When the upstream later names another commit for the same
   version (a moved tag), in whichever spelling, the new one is a 502 by
   `composer:reference`, and the old one is still served to lock files that
   name it. The bytes that were
   cached are the ones served, so a second build by GitHub does not matter. The
   pin lasts as long as the cached file: after retention has removed it, the
   commit then listed is taken.
8. **`source` is removed from every version, refused or not,** and with it
   `transport-options`, `notification-url` and mirrors. A client with a git URL
   would pass every rule by it. `--prefer-source` therefore installs the zip.
   A version that has no zip is left out, except a metapackage, which has no
   content.
9. **Artifact hosts of Packagist are `api.github.com`, `codeload.github.com`
   and `packagist.org`.** A version on another host stays listed and fails with a
   502 that names the host. Listing is not silent about it, and adding
   `gitlab.com` stays a decision. GitHub's API allows 60 requests an hour
   without a token, so its zipball URLs are fetched from `codeload.github.com`,
   where they lead anyway.
10. **Commits no longer listed.** A branch's lock file names a commit that the
    metadata forgets with the next push. The cached zip is served; one never
    cached is a 404 that says to update the lock file. A URL to fetch it from
    could be guessed for GitHub, but nothing would say that the commit was ever
    on that branch.

### Rules

11. **Judged in the metadata and at the zip.** Refused versions are left out
    of the metadata, and each zip is judged again. When nothing is left the
    list is empty and has a `warning`, which Composer prints. It is a 200, not
    a 404: after a 404 Composer asks the next repository.
12. **`min-age` counts from `published-time`,** when Packagist first saw the
    version, or from `time` when that is later. `time` alone is the commit's
    date, which its author chooses. So where a repository states no
    `published-time`, the rule counts from the later of `time` and the first
    time this repository saw the version. A missing date is never taken as old.
13. **Licences** are those of the metadata. Composer defines a list as a
    choice, so `["MIT", "GPL-2.0-only"]` is `MIT OR GPL-2.0-only`.
14. **OSV's ecosystem is `Packagist`.** Drupal's own
    (`Packagist:https://packages.drupal.org/8`) is about another repository's
    packages of names that Packagist does not have, and is not read.
15. **`replace` and `provide` can take a name's place.** A public package that
    says `"replace": {"corp/db": "*"}` satisfies a requirement of `corp/db`.
    Such entries are removed when they name what the dependency-confusion rule
    or a group's `exclusive` calls internal. Others stay: Symfony is one
    package that replaces fifty.
16. **`composer audit` works.** `api/security-advisories/` is passed on, without
    the names that are internal or that `upstream` patterns exclude. How many
    were held back is in the answer's `warning` and in the log, since a clean
    audit must not look complete when it is not. The client does not print it.
17. **`notify-batch` is not offered,** so clients report no installs to
    anybody. Stowhouse counts downloads itself.

### Hosted and groups

18. **An upload is a `PUT` of a zip** to
    `dists/<vendor>/<package>/<version>.zip`, or `<package>.zip` when its
    `composer.json` has the version. Composer has `composer archive` and no
    command that publishes. `composer.json` is at the root or in the single
    top directory; its name must be the path's, and its version, if any, the
    same version. The zip is read to its end for paths and links that lead out
    of it and for its unpacked size. Nothing is unpacked to disk.
19. **Only known members of `composer.json` are published,** without
    `repositories`, `config` or `scripts`, which Composer reads in the root
    project alone. The `reference` is the zip's SHA-256 and `shasum` its SHA-1,
    the one digest that Composer checks.
20. **One release, one version.** `1.0` and `v1.0.0` are the same to Composer,
    so the second is a 409, also when it is promoted. A branch can be uploaded
    again only with `allow_redeploy`, and is never promoted.
21. **A group takes a name from one member,** hosted ones first (ADR 0019).
    Composer does the same with a list of repositories. So the first proxy
    that has a name answers for it alone, also with a 404 for a version or
    for branches it lacks. One that does not answer may have the name, so its
    failure is the answer too, and later ones are not asked.

## Consequences

- No migration, no new dependency.
- A `composer.lock` written before has GitHub's URLs, and an install follows
  them past stowhouse. `composer update --lock` has to run once; it keeps the
  versions. A project also has to turn `packagist.org` off, which Composer adds
  by itself and asks for packages stowhouse does not have. Only a network rule
  makes either impossible.
- A moved tag stays refused while the old file is cached. That is the intent;
  there is no API yet that removes one cached version for an administrator who
  has looked and agrees.
- Packagist's own lists of malware (`filter`) are not passed on.
  `osv-malicious` is the rule for that; its Packagist part had one record in
  December 2026.
- Composer 1, `search`, `list`, tar dists and quotas by vendor are not
  supported.
