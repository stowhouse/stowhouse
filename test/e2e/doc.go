// Package e2e is the M1 exit test (docs/ROADMAP.md), extended in M2 to the
// Go and Cargo formats: real package managers (npm, uv, go, cargo) install
// real projects through a booted stowhouse, and for each format a
// known-malicious version and a version under the minimum age are both
// refused, with the rule and reason in the audit log. Go's min-age counts
// from the first time stowhouse saw a version (ADR 0011 as amended), so
// its refusal is firstseen_test.go's: TestGoFirstSeenAcrossReplicas boots
// two replicas on one metadata store, has a real go command refused a
// module with a backdated commit time through one, still refused through
// the other halfway through a 20-second min-age, and served through the
// other once the age has passed since the first saw it, though the other
// first saw it more recently; an apt .deb, which has no publish time, goes
// the same way over HTTP.
//
// The tests are behind the e2e build tag and run with `make e2e`. The
// offline variant always runs: it proxies fake registries and a fake OSV
// bucket (internal/testutil/fakeupstream) built from recorded fixtures plus
// synthetic packages with a dependency tree. With STOWHOUSE_TEST_POSTGRES_DSN
// set (CI), it builds the stowhouse binary and runs `stowhouse serve`
// against that Postgres, exactly as an operator would; without it, it runs
// the same server in-process on an in-memory metadata store, so the real
// clients still run on a developer machine. STOWHOUSE_E2E_ONLINE=1 adds the
// online variant, which proxies registry.npmjs.org, pypi.org,
// proxy.golang.org (verified against sum.golang.org), index.crates.io and
// static.crates.io and the live OSV feed, with the projects under npm-app
// and uv-app, a cobra build and a serde_json crate graph (CI runs it
// weekly). The go and cargo clients reach the server through a
// TLS-terminating reverse proxy, because the go command sends credentials
// over https only (see gocargo_test.go).
//
// The offline tests run in parallel (t.Parallel), which each can because it
// boots its own nodes on its own Postgres schema, ports, directories and
// client caches. A new test must keep to that and must not use t.Setenv,
// which panics in a parallel test: use setenv with a variable of its own.
// TestHANodeLoss and the online tests run one at a time, before the rest.
//
// oci_proxy_test.go pulls a multi-platform image with crane (pinned in the
// Makefile) through an oci proxy of a fake registry behind a bearer realm,
// with stale serving and a min-age refusal; its online variant pulls from
// Docker Hub and ghcr.io.
//
// oci_clients_test.go drives containerd's registry client (as a library,
// built from test/containerd, a module of its own) and skopeo (containers/
// image, pinned in the Makefile): each pushes a two-platform image to a
// hosted repository and through a group, and pulls it by tag and by digest
// from both and from an oci proxy of them on a second node, with the same
// digests.
//
// oci_redirect_test.go has a node redirect blob downloads to signed URLs of a
// fake S3, which checks the signature and its expiry, and pulls through a
// hosted repository, a proxy and a group with crane, skopeo, oras, helm and
// containerd's client.
//
// ui_test.go is the web UI part of the M3 exit test: two replicas on one
// metadata store (one Postgres schema in CI, one in-memory store locally)
// with the UI and runtime repositories on, a fake OIDC provider
// (internal/testutil), an admin who signs in through the real redirect flow
// and adds an npm remote with the UI's form on one replica, and a real npm
// install through the other replica within the poll budget, while a viewer
// is refused by the form and by the API. It also has the admin create a
// runtime policy rule, edit it and restore an earlier version, and checks
// each change on both replicas. Both have ui.title and ui.banner set
// (ADR 0096), which every page shows and no API or client error does.
//
// token_rotation_test.go rotates a robot token on one replica while npm and
// crane use it on the other (ADR 0083): they keep working through the
// overlap, are refused after it and work with the new secret.
//
// tls_test.go has npm, crane, the web UI and large files go through the
// server's own TLS listener, whose certificate, of a private CA, is replaced
// while the node runs (ADR 0093), and through nginx and Caddy with
// examples/reverse-proxy, where they are on PATH.
//
// proxy_sign_in_test.go signs people in by the headers of a reverse proxy
// (ADR 0136): made-up headers, headers without the secret, and the secret from
// an address that is not listed are refused and audited, and package clients
// go on with tokens. Where nginx is on PATH, it also does so through nginx
// with examples/reverse-proxy/nginx-sign-in.conf.
//
// signin_audit_test.go signs in and out, fails and is locked out on two
// replicas over plain HTTP, with a password and through the fake OIDC
// provider, and finds each in the audit log (ADR 0085).
//
// apt_test.go is the apt proxy's test (ADR 0037): a node in front of a
// fake signed archive serves its verified InRelease, indexes and .debs,
// and refuses a tampered .deb (audited under apt-checksum) and an InRelease
// that does not verify. When apt-get is on PATH, real apt then runs
// unprivileged on a private root: apt-get update verifies the passed-through
// InRelease with the archive key and apt-get download fetches a .deb.
// Without apt-get those steps are skipped with a log line
// (STOWHOUSE_REQUIRE_APT=1 makes that a failure).
//
// rpm_test.go is the rpm proxy's test (ADR 0047): a node in front of a
// fake signed repository serves a repomd.xml rewritten to list a primary
// without the version under the minimum age, serves the other .rpm,
// refuses that one and a tampered one (audited under rpm-checksum) and a
// repomd.xml whose signature does not verify. When dnf (or dnf5) is on
// PATH, real dnf then reads the repository into a private installroot and
// downloads a package; without it those steps are skipped with a log line
// (STOWHOUSE_REQUIRE_DNF=1 makes that a failure).
//
// TestRPMPaths, in the same file, covers ADR 0047's amendment: one
// repository in front of an upstream tree serves the rpm repository below
// rpm.paths' "$releasever/$basearch", a mirrorlist and a metalink naming
// itself, and a resumed download by Range; real dnf then reads it by
// baseurl with its own variables, by mirrorlist= and by metalink=.
//
// nuget_test.go is the NuGet repositories' test (ADR 0073): the real dotnet
// restores from a proxy that leaves out a version under the minimum age and
// refuses a package that is not what the feed says, packs, pushes and
// unlists in a hosted repository, and restores from a group of both, in
// which a hosted package's id is never the upstream's.
//
// pub_test.go is the pub repositories' test (ADR 0150): a proxy that leaves
// out what policy refuses and checks each archive against the SHA-256 its
// upstream states, a hosted repository and a group of both, over HTTP. When
// dart is on PATH it then runs dart pub get through the proxy, dart pub
// publish to the hosted repository and through the group, and dart pub get
// through the group; without it those steps are skipped with a log line
// (STOWHOUSE_REQUIRE_DART=1 makes that a failure, as in CI). `make tools-dart`
// installs the pinned SDK into ./bin.
//
// swift_test.go is the Swift registries' test (ADR 0149): a proxy, a hosted
// registry and a group of both, asked over HTTP what SwiftPM asks, with its
// media types: the releases, a manifest, a release with its checksum, the
// source archive, a lookup by a source repository's URL, a login, a publish,
// and the promotion of a cached release. When swift is on PATH it then
// resolves and builds a package against an open hosted registry; no
// toolchain was at hand when that part was written, so it has not run
// (STOWHOUSE_REQUIRE_SWIFT=1 makes its absence a failure; CI does not set it).
//
// helm_test.go is the Helm chart repositories' test (ADR 0067): the real
// helm adds, searches, pulls and renders charts of a proxy, verifies a
// signed chart uploaded to a hosted repository and takes dependencies from
// a group of both, in which a hosted chart's name is never the upstream's.
//
// conda_test.go is the conda channels' test (ADR 0092): a proxy that
// leaves out what policy refuses, a hosted channel and a group of both, over
// HTTP. When micromamba is on PATH it then creates environments from each;
// without it those steps are skipped with a log line
// (STOWHOUSE_REQUIRE_MICROMAMBA=1 makes that a failure, as in CI).
// `make tools-conda` installs the pinned one into ./bin.
//
// rubygems_test.go is the RubyGems repositories' test (ADR 0100): a proxy, a
// hosted repository and a group of both, over HTTP. When ruby, gem and
// bundle are on PATH, Bundler then installs and updates through the group as
// the mirror of rubygems.org, and gem installs, pushes, lists, updates and
// yanks; without them those steps are skipped with a log line
// (STOWHOUSE_REQUIRE_RUBY=1 makes that a failure). CI has no ruby yet, so
// these steps run on a developer's machine only.
//
// terraform_registry_test.go is the test of the terraform format (ADR 0097),
// not of the provider that manages stowhouse: a proxy of a provider registry,
// a hosted repository of providers and modules and a group of both, over
// HTTPS and closed to anonymous readers. It runs init with each of terraform
// and tofu that is on PATH; without them those steps are skipped with a log
// line (STOWHOUSE_REQUIRE_TERRAFORM_REGISTRY=1 makes that a failure).
//
// composer_test.go is the Composer repositories' test (ADR 0102): a proxy, a
// hosted repository and a group of both over HTTP, closed to anonymous
// readers. When composer is on PATH it then updates, installs and audits
// projects from them; without it those steps are skipped with a log line
// (STOWHOUSE_REQUIRE_COMPOSER=1 makes that a failure). CI has no composer
// yet, so these steps run on a developer's machine only.
//
// conan_test.go is the Conan repositories' test (ADR 0110): a proxy, a
// hosted repository and a group of both over HTTP, closed to anonymous
// readers. When conan is on PATH it then logs in, installs, builds, uploads,
// searches, lists and removes; without it those steps are skipped with a log
// line (STOWHOUSE_REQUIRE_CONAN=1 makes that a failure).
//
// apk_test.go is the test of Alpine's apk repositories (ADR 0118): a proxy, a
// hosted repository and a group of both over HTTP, closed to anonymous
// readers, whose indexes have two signatures. When apk is on PATH (make
// tools-apk) it then updates, searches, installs and upgrades with either
// key; without it those steps are skipped with a log line
// (STOWHOUSE_REQUIRE_APK=1 makes that a failure).
//
// huggingface_test.go is the test of the Hugging Face repositories (ADR
// 0147): huggingface_hub, installed with uv into a venv, downloads snapshots
// and files through a proxy of a fake Hub, a hosted repository filled by PUT
// and a group of both, and the client's cache has the layout it would have
// from the Hub. It skips without uv or the package index
// (STOWHOUSE_REQUIRE_HF=1 makes that a failure).
//
// gitlfs_test.go is the test of the Git LFS repositories (ADR 0148): git and
// git-lfs track, commit and push the large files of a Git repository, a
// second person clones and pulls them with a token that only reads, and a
// file is locked and unlocked. It skips without git or git-lfs
// (STOWHOUSE_REQUIRE_GITLFS=1 makes that a failure).
//
// aptrpm_group_merge_test.go is the test of ADR 0123: apt-get reads
// packages and source packages of a hosted, a distribution and a flat
// repository through one group, and dnf the advisories, package groups and
// packages of a hosted repository and both paths of a proxy.
//
// asset_search_test.go is the test of the search for stored files (ADR
// 0075): curl and crane fetch files through a maven, an oci, an apt and an
// rpm proxy, and curl finds them by checksum, name, group and version, and
// their packages by what the files say of them.
//
// rpm_hosted_test.go is the hosted rpm repository's test (ADR 0050): an
// .rpm built in the test is uploaded by PUT, and the node serves a
// repomd.xml whose repomd.xml.asc verifies with the key it publishes, the
// metadata files it lists and the package. When dnf is on PATH, real dnf
// reads the repository with repo_gpgcheck=1 and downloads the package;
// without it those steps are skipped the same way.
//
// gocargo_hosted_test.go is the hosted Go and Cargo repositories' test
// (ADR 0053). Module zips built with the go command's own library
// (golang.org/x/mod/zip) are published by PUT, and the real go command,
// with GOPROXY listing the hosted repository before a proxy and GONOSUMDB
// naming the hosted modules, gets, builds and verifies them (go.sum holds
// the h1: hashes the publish answered), is refused a public version of a
// hosted name by the proxy's dependency-confusion rule and a version
// under min-age, and no longer lists a deleted version. Real cargo
// publishes two crates (one with a renamed, optional dependency behind a
// "dep:" feature), resolves and builds them, is refused a republish and
// a second spelling of a name, and yanks and unyanks a version. A third
// test mirrors both repositories into a second installation and reads
// them there with go and cargo (ADR 0045).
//
// cargo_search_test.go searches hosted cargo repositories with the real
// cargo (ADR 0132): with a token, with one limited to some crates, without
// one in a private and in an open repository, under min-age, and at a proxy,
// which has no search.
//
// migrate_test.go is the migration's test (ADR 0074): `stowhouse migrate`
// plans and applies the move of npm, PyPI, Go, image and plain file
// repositories from a fake Nexus and a fake Artifactory into a running
// node, from which npm, uv, go and crane then install them; a repeat finds
// everything held. TestMigrateBeside is the stage before it in
// docs/migration.md: npm through a proxy of the old server, and the version
// promoted out of the proxy's cache.
//
// maven_test.go is the Maven proxy's real-client test (ADR 0027): mvn
// resolves a parent version range and a build extension through a maven
// repository in front of a fake repository, and a malicious extension
// fails the build. It needs mvn and a JDK; without them it checks the same
// node over plain HTTP and skips the mvn steps (STOWHOUSE_REQUIRE_MAVEN=1,
// set in CI, makes that a failure).
//
// promote_formats_test.go is PROMO-2's exit test (ADR 0035): a Maven, an
// apt and an rpm version published to staging is promoted into a
// read-only prod repository, and mvn, apt-get and dnf resolve it from
// prod's generated metadata, without the newer version left in staging; a
// licence rule's refusal names the rule, and a Maven SNAPSHOT is refused.
// The real-client steps skip as above when a client is missing.
//
// maven_gradle_test.go is the Gradle real-client test (ADR 0049): gradle,
// with core plugins only, publishes releases and SNAPSHOT builds through a
// maven group and resolves them, a proxied dependency and a version range
// through it, and a version under the minimum age fails the build. It
// needs gradle and a JDK and skips without them
// (STOWHOUSE_REQUIRE_GRADLE=1 makes that a failure).
//
// maven_snapshot_test.go is the SNAPSHOT and maven.version_policy test (ADR
// 0078): mvn resolves an upstream SNAPSHOT through a proxy, a newer build
// of it once the metadata expires, and no build under the minimum age, and
// hosted and upstream SNAPSHOTs through a group; gradle's publish of a
// SNAPSHOT into a repository of releases fails (with
// STOWHOUSE_E2E_ONLINE=1, mvn deploy's too, whose plugin is on Central).
//
// workload_test.go is the workload identity part (ADR 0023): with no stored
// token at all, npm publish and uv publish authenticate with a GitHub
// Actions-shaped OIDC token and installs with a Kubernetes-shaped one, both
// signed by fake issuers (internal/testutil) and verified against their
// JWKS, while another branch, a package outside the rule's paths and the
// pod's token are refused writes. workload_exit_test.go is the workload
// identity part of the M3 exit test: two replicas on one store and no
// stored token at all; npm publishes on one replica with a GitHub-shaped
// token and installs through a group on the other with a Kubernetes-shaped
// one; another branch, an expired token, a wrong audience and an HS256
// forgery are refused; a runtime federation rule created through the admin
// API (by a workload whose rule grants the admin scope) admits its workload
// on both replicas within the poll interval, and its deletion takes effect
// as fast. Its oci part (crane push and pull) skips until oci push exists.
// With STOWHOUSE_E2E_ONLINE=1 in GitHub Actions it also publishes and
// installs with the job's real ID token (e2e-online.yml).
//
// npm_provenance_online_test.go runs the npm provenance checks that need
// the public-good sigstore root (ADR 0034), with STOWHOUSE_E2E_ONLINE=1:
// npm audit signatures through a proxy of registry.npmjs.org, which reads
// the proxied /-/npm/v1/keys and attestations, and npm publish
// --provenance-file of a real signed tarball into a hosted repository
// whose provenance rule pins the workflow that signed it.
//
// scan_online_test.go runs the real Trivy and Grype (ADR 0042, pinned in
// the Makefile, installed by make tools-scan), with STOWHOUSE_E2E_ONLINE=1:
// each downloads its database, the node rescans the CycloneDX SBOMs of two
// hosted npm versions with both, and the vulnerability rule refuses the
// version whose SBOM names a lodash with high-severity advisories, which
// the stored scan of each scanner (read from the admin API) must hold,
// while the other, with two stored scans that hold none, installs.
//
// osv_vulnerability_test.go is the osv-vulnerability rule's test (ADR
// 0072): npm and PyPI proxies refuse the versions an OSV export has a
// critical vulnerability for, real npm and uv settle on one that is not
// affected or fail on a pin, an approval of the exact version lets the pin
// through, and the admin API lists what the proxies cached with its known
// vulnerabilities.
//
// exploit_conditions_test.go is the test of that rule's other conditions
// (ADR 0099): with stand-ins for CISA's KEV catalog and the EPSS scores,
// npm fails at once on a version with a known exploited vulnerability,
// installs one with a severe vulnerability only until its grace period
// ends, and fails on one whose CVE enters the catalog.
//
// policy_explain_test.go is the test of `stowhouse policy explain` (ADR
// 0091): lockfiles that real npm and uv wrote against the upstreams are
// explained against a node that has cached nothing, nothing of which is
// audited, and npm ci through the node then fails on the version it called
// refused, with the same reason, and works once an approval makes it say
// allowed.
//
// latest_version_test.go is the test of the latest version's routes (ADR
// 0094): real npm and uv publish versions out of order, and curl alone finds
// and downloads the newest with a read token, a prerelease only when asked,
// the wheel of a release by a pattern, and policy's refusal as npm gets it.
//
// properties_test.go is the test of custom properties (ADR 0098): a pipeline
// publishes with real npm and describes the version with curl, a read token
// reads that and cannot change it, a promotion takes it along, and those of
// a generic file go when its content is replaced.
//
// builds_test.go is the test of build records (ADR 0112): a pipeline publishes
// two packages with real npm and a file with curl, records them as one build
// and promotes it in one call, after which another token installs both from
// the target; another team neither sees the build nor takes its name, and the
// record outlives a deleted file.
//
// releases_test.go is the test of releases (ADR 0127): two packages published
// with real npm, an image pushed with crane and a file are made a release with
// the stowhouse command, whose signed manifest is verified without the server;
// a rule that refuses one of them keeps all of them out of the targets, and
// once it lets them through npm installs and crane pulls them from there.
//
// terraform_test.go is the Terraform provider's acceptance test (ADR 0046
// as amended, TF-3): the real terraform CLI, with the provider built from
// a checkout of stowhouse/terraform-provider-stowhouse behind a development
// override, applies examples/terraform/main.tf to a node, plans with a
// viewer token, corrects a change and a deletion made outside Terraform,
// imports both objects by name and destroys them, and then the provider's
// own acceptance tests run against a second node. It needs that checkout
// (STOWHOUSE_E2E_TERRAFORM_PROVIDER_DIR) and terraform on PATH (make
// tools-terraform) and skips without them (STOWHOUSE_REQUIRE_TERRAFORM=1
// makes that a failure); `make e2e-terraform` runs it alone, as
// terraform-acceptance.yml does weekly.
//
// auditlog_test.go is the audit log's retention, forwarding and CSV export
// (ADR 0077): the events of a publish, a read and a refused delete reach an
// HTTP and a syslog receiver, also those from while the receiver was down and
// the node restarted, the export has them, and a restart with audit.retention
// deletes the aged ones and says so. It needs Postgres.
//
// jobs_test.go is the background jobs' API (ADR 0116): with two replicas on
// one database, curl starts jobs on one and reads their outcome from the
// other; garbage collection stays the dry run its configuration says, and a
// disabled job and a token without the admin scope are refused. It needs
// Postgres.
//
// licence_report_test.go is the licence report (ADR 0089): real npm and uv
// publish to hosted repositories and install through proxies, an SBOM lists
// components of its own, and the report counts the licences of all of it by
// repository with what the licence rule makes of each, as JSON and as CSV,
// beside the CSV of the proxies' known vulnerabilities. The names a
// spreadsheet would run as a formula come out harmless.
//
// sso_providers_test.go signs people of two identity providers in (ADR 0114):
// they choose one, one subject or group name at each is two people or two
// groups, and an answer of one is refused at the other's callback.
//
// backup_restore_test.go is the backup and restore runbook of
// docs/operations.md: each installation has a database of its own, which
// pg_dump dumps, the test drops with the blob directory, and pg_restore
// restores. Content is read back by digest with the blob store newer than
// the database, older than it, and swept by garbage collection in between,
// and the target of a restored replication source is re-seeded. It needs
// Postgres, and pg_dump and pg_restore of the server's major version: it
// skips without them, and fails with STOWHOUSE_REQUIRE_CLIENTS=1.
//
// licence_sources_test.go is licence.sources (ADR 0090): the real mvn builds
// through a maven proxy whose rule reads POMs, with an extension of an allowed
// and one of an inherited licence, and fails on one denied and one unknown;
// npm versions and images are promoted, or not, by what their uploaded SBOMs
// state. It needs Postgres, mvn and crane.
//
// api_clients_test.go is the generated API clients (ADR 0095): what `make
// clients` left in clients/dist is published to a node's own npm, pypi and go
// repositories, taken from there with npm, uv and the go command, and one
// program in each language (testdata/api-clients) makes the same calls and
// gets the same answers. It skips when the clients have not been built from
// this document, and fails with STOWHOUSE_REQUIRE_CLIENTS=1.
//
// mcp_test.go is the MCP server (ADR 0133): the two official TypeScript
// clients, one for each generation of the protocol, ask a node over HTTP and
// through `stowhouse mcp` about a version its policy refuses, and npm then
// installs the one they are told to take instead. The clients are
// testdata/mcp-client, installed by `make tools-mcp`; it skips without them,
// and fails with STOWHOUSE_REQUIRE_CLIENTS=1.
//
// replication_formats_test.go replicates one package of every hosted format
// the older replication tests do not cover (ADR 0143) between two
// installations whose target pulls on the source's notification, and fetches
// each from the target through the format's protocol, with mvn, gem,
// composer and conan where they are on PATH (STOWHOUSE_REQUIRE_RUBY,
// _COMPOSER and _CONAN make a missing one a failure).
package e2e
