# 0100 RubyGems repositories: proxy, hosted and group

Date: 2026-12-24
Status: Accepted (issue #382)

## Context

Ruby projects install from rubygems.org with Bundler and `gem`. The server's
*compact index* has three kinds of file:

- `/versions` lists every gem with every version, and with each line the MD5
  of the gem's info file. On the day of this decision it was 25.4 MB: 200,501
  gems, 1,892,891 versions. rubygems.org appends to it and rebuilds it once a
  month, and clients fetch what is new with a `Range` request.
- `/info/<gem>` has a line for each version: dependencies, the gem file's
  SHA-256, the Ruby it needs and, by now for every version, `created_at`.
- `/names` lists the names.

Bundler fetches an info file only when the MD5 in `/versions` is not that of
its copy. `gem install` reads `/info` and a marshalled gemspec
(`quick/Marshal.4.8/`), and `gem list -r`, `outdated`, `update` and `search`
read marshalled lists of all versions (`specs.4.8.gz` and two more).

The hard part is `/versions`. It names every version of every gem, and policy
cannot be asked about 1.9 million versions on a request. It has no publish
times and no licences either.

## Decision

### Repositories and names

1. **Coordinates are `rubygems:<name>@<version>[-<platform>]`,** as the index
   writes them: `rubygems:nokogiri@1.18.0-x86_64-linux-gnu`. A gem for a
   platform is another file with other content, often with compiled code. `ruby`,
   the platform of a gem built for none, is left out. Names are
   case-sensitive: rubygems.org has 178 pairs that differ in case only.
2. **Ranges and advisories compare the version without its platform,** in the
   order of `Gem::Version`. OSV's ecosystem is `RubyGems`. Advisories that spell
   a prerelease as SemVer does (`4.0.0-beta.2`) are read as the gem's version
   `4.0.0.beta.2`.
3. **A file name can be of several gems:** `a-2-1.0.gem` is version `1.0` of
   `a-2` or `2-1.0` of `a`. The index decides which one exists. A hosted
   repository refuses a gem whose file name another gem has.

### What a proxy refuses, and where it shows

4. **`/info/<gem>`, the gemspec and the gem are where policy decides.** An
   info file is judged version by version with every metadata rule, and lists
   only what is allowed. When nothing is left it is an empty list, not a 403: Bundler
   gives up at a 403 even if the gem is only an optional choice. A refused gem
   or gemspec asked for by URL is a 403 with the reason.
5. **`/versions` leaves out what coordinates alone condemn:** the versions that
   `package-list`, `osv-malicious`, `osv-vulnerability` and
   `dependency-confusion` refuse, and gems that `upstream.include` and `exclude`
   keep out. The rules first say which *names* they could refuse at all, so
   only those gems' versions are judged. The result is kept until the file, the
   rules, the approvals or the feeds change, for 10 minutes at most.
6. **Versions refused by `min-age`, `licence`, `wasm` and the like stay in
   `/versions`.** What they need is in 200,000 info files, or in the gems. Bundler and
   `gem install` do not mind: they choose from `/info`.
7. **`/names` and the three marshalled lists are made from the served
   `/versions`,** so the four agree. The lists therefore show the versions of
   point 6 too. `gem outdated` may name one, and `gem update` then finds
   nothing to update, even if an older allowed version is newer than the
   installed one; `gem install` takes that.
8. **The served file is a function of the upstream's file and what is
   refused.** It holds the same lines in the same order, so replicas and
   restarts give the same bytes, and what a client has stays a prefix when the
   upstream appends. A line whose gem lost versions gets an MD5 made from the upstream's MD5 and
   the refused versions, since the info file's own MD5 is not known without
   fetching it. It changes when the upstream's does. The cost is one
   conditional request for such a gem in each Bundler run, answered by 304.
   A version refused later changes earlier lines; the digest header then makes
   Bundler fetch the file again whole.
9. **A catalog that policy cannot decide on is a 503** (a feed that never
   synced under a fail-closed rule), not a file with everything or nothing.
10. **Refusals in `/versions` are not audited one by one.** Those of an info
    file are, once for each content and verdict, and those of a download always.

### Proxy

11. **The upstream's `/versions` is revalidated with a `Range` request** for
    its tail, as Bundler does. The joined file must have the SHA-256 the
    upstream states (`Repr-Digest` or `Digest`), or it is fetched whole.
12. **An info file is fetched again before its time** when `/versions` has
    another MD5 for it than the cached copy. Without this a client would be
    told of a version that `/info` does not have for up to `metadata_ttl`.
13. **Every gem is checked against the SHA-256 of its info line.** A mismatch
    is a 502, audited by the built-in rule `rubygems:checksum`. A version not in the
    info file, such as a yanked one, is a 404, cached or not.
14. **`min-age` reads `created_at`.** Of a version without one, as an
    older gem server may send, the age counts from the first time this repository saw it.
15. **`licence` reads the gemspec inside the verified gem,** since no index
    states licences. A version is thus refused at its download, not left out
    of `/info`. A gem that states none has none, for the rule's `on_unknown`.

### Hostile input

16. **Ruby Marshal is read by a decoder of our own, which knows the classes a
    gemspec and a list have and no other:** strings, arrays, hashes, times,
    `Gem::Version`, `Requirement`, `Dependency`, `Platform` and
    `Specification`. An unknown class, a type byte outside that set, more than
    200,000 values, 32 levels, or bytes left over are an error. Nothing is instantiated and nothing runs. It is
    needed because no index has a checksum for a quick gemspec: the proxy
    passes on the upstream's bytes only if they are of that gem, version and
    platform and hold nothing else a client's Marshal would load.
17. **The YAML gemspec in a gem is read as a tree, with an allow-list of
    tags,** 8 MiB and 400,000 values at most, aliases counted where they are
    used. An upload is refused when the gemspec, names, versions or
    dependencies are not of the form rubygems.org accepts, when a file comes
    twice, or when a checksum in the gem is wrong.
18. **What stowhouse writes, it writes itself:** the gemspecs of hosted gems
    and the lists are generated, never re-encoded from an upload.

### Hosted

19. **`gem push` and `gem yank`,** with the token as API key in the
    `Authorization` header, as the client sends it. `gem signin` is not supported: it
    trades a password for a key, and the token is the key.
20. **`gem push` has no name in its path.** The gemspec is read from the
    front of the upload, and the token's `paths` are checked against its name
    before the rest is stored. Current `gem build` writes the gemspec
    first. For an old gem that has it last, `PUT gems/<file>.gem` works.
21. **A yank deletes the version** and takes the `delete` scope. rubygems.org
    keeps the file and hides it, for lockfiles that name it; stowhouse has one meaning of delete for all formats.
22. **A version is published once.** `1.0` and `1.0.0` for the same platform are equal to a
    client, so the second is a 409, also when it is promoted.
23. **A gem index can show no more than the reader may read:** a token limited
    by `paths` gets `/versions`, `/names` and lists of those gems.

### Group

24. **A gem comes from one member, with all its versions:** the first that has it,
    hosted ones first. A name that a hosted member holds or has claimed, or that
    `group.exclusive` matches, never comes from a proxy (ADR 0019). A gem
    that a member refuses whole, or keeps out by pattern, is not taken from the next.
25. **A failing member fails the lists,** as for Helm and conda.
26. **Hosted lines come first, then each proxy's.** What the last proxy's upstream
    appends is appended for clients too. After a publish to a hosted member, or
    an append to an earlier proxy, clients fetch the file whole.

### The root

27. **A request of the repository's own URL is a 200.** RubyGems 3.4 and older
    (Ruby 3.1 and 3.2 bring one) use the compact index only if it is. Otherwise they resolve
    with the marshalled lists, and fail at a version of point 6 instead of taking
    an older one.

## Consequences

- Measured with rubygems.org on a busy machine with 4 cores: the first
  `/versions` took 2.2 seconds without rules, 3.9 with `osv-malicious`,
  `osv-vulnerability` and `min-age`, and a group of it 1.2 more; the next ones 0.02 to 0.2.
  The names and lists take about 2.8 seconds once for each content, and with
  them the process peaked at 505 MB (210 MB some time later). They are made
  only when asked for.
- Those rules left 25.34 of 25.42 MB. Bundler resolved a Rails project through
  the group in 9 seconds with an empty cache and in 3 after that.
- Our lists have 0.02% more versions than rubygems.org's: tokens like
  `0.0.2-1c790582`, which `/versions` has and its lists do not.
- When upstream had appended 1,579 bytes, the next `/versions` of the proxy was byte for byte
  the upstream's again, and Bundler, through the filtered group, fetched 1,580 bytes with a 206.
- Temporary files, unlinked: about 40 MB for a proxy and 65 MB for a group
  with one, and up to twice that while a newer index is made.
- A client that has an info file from before a rule was tightened is not
  told until that gem changes, if the rule is one of point 6. The download
  is refused. Deleting Bundler's `compact_index` cache directory cures it.
- `internal/live` (loads shared by clients, taken out of conda, which uses
  it too) and the append mode of `internal/upstream` are of general use.
- No migration and no new dependency. A release without this format refuses a
  file with `format: rubygems`.
- `provenance` and `signature` find no evidence for gems and refuse them.
  rubygems.org has attestations for some gems, with an API of its own; that
  can follow.

## Alternatives rejected

- **Judging every version for `/versions`.** For `min-age` and licences this is 200,000 info
  files, and their change rate afterwards.
- **Leaving `/versions` as the upstream has it.** Bundler would work, but the
  malware would be listed by every `gem list` and search.
- **An append-only log of our own,** which records when a version became
  allowed. It would be state that replicas must share and that clients depend on
  byte for byte, to hide versions that `/info` hides already.
- **First-seen times for the tail of `/versions`.** They would hide new
  versions of the last hours from the lists, but the first start of a proxy
  has no tail, and two sources of age would disagree.
- **Fetching the info file of each gem with refused versions,** to state its
  true MD5. With OSV's rules these are hundreds of requests at each start.
- **The old dependency API** (`/api/v1/dependencies`). rubygems.org removed it.
