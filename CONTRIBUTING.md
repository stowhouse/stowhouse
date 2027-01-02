# Contributing to stowhouse

Bugs, feature requests and planned work are
[GitHub issues](https://github.com/stowhouse/stowhouse/issues). Report
vulnerabilities privately, as the [security policy](SECURITY.md) describes.

## Build

You need the Go version in `go.mod`. `make tools` installs every other tool at a
pinned version into `./bin`.

```sh
make build            # dist/stowhouse (CGO_ENABLED=0 in releases)
make build-fips       # dist/stowhouse-fips, in FIPS 140-3 mode (docs/fips.md)
make check            # vet, lint, race tests with a coverage report, vulnerability scan
make clients          # the Go, TypeScript and Python API clients into clients/dist (needs npm and uv)
make fuzz             # every fuzz target for FUZZTIME each (weekly in CI: .github/workflows/fuzz.yml)
make cover            # race tests with a coverage report
make e2e              # exit test: real npm, uv, go and cargo through a booted server
make tools-dotnet     # the .NET SDK of the NuGet tests, into ./bin
make tools-dart       # the Dart SDK of the pub tests, into ./bin
make tools-chart chart-lint chart-config-check   # Helm chart: lint, kubeconform (vendored schemas), check-config
```

## Run from source

You need PostgreSQL (CI tests against 18) and a directory for blobs. This makes a
token and a configuration file with an npm and a PyPI proxy, and starts the server:

```sh
make build
export STOWHOUSE_POSTGRES_DSN='postgres://stowhouse:PASSWORD@localhost:5432/stowhouse?sslmode=disable'
# stowhouse is closed by default: make a token. Line 1 is the token (shown
# once; keep it), line 2 its sha256, the only part the config holds.
set -- $(./dist/stowhouse token new); TOKEN=$1 DIGEST=$2
cat > stowhouse.yaml <<YAML
version: 1
file_definitions_enabled: true
server:
  listen: ":8080"
storage:
  blob: {type: fs, fs: {path: /var/lib/stowhouse/blobs}}
  metadata:
    type: postgres
    postgres: {dsn_env: STOWHOUSE_POSTGRES_DSN}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}, policy: [osv-malicious, min-age]}
  - {name: pypi, format: pypi, type: proxy, upstream: {url: "https://pypi.org"}, policy: [osv-malicious, min-age]}
policy:
  rules:
    - {name: osv-malicious, type: osv-malicious, on_error: fail-closed}
    - {name: min-age, type: min-age, min_age: 7d, on_error: fail-open}
auth:
  tokens:
    - {name: me, sha256: "$DIGEST", repositories: ["*"]}
YAML
./dist/stowhouse check-config -config stowhouse.yaml   # validate; prints the effective config
./dist/stowhouse serve -config stowhouse.yaml
```

`serve -listen ADDR` overrides `server.listen`. Logs are JSON on stderr. The audit
log goes to `audit.output`, which is stderr by default.
[examples/stowhouse.yaml](examples/stowhouse.yaml) documents every setting. The
[README](README.md#quickstart) shows how to point clients at the server.

## Test

`make cover` runs the race tests, writes a coverage profile to
`dist/coverage.out` and prints the total. CI runs the same target. It does not
fail on low coverage.

Tests that need Postgres read `STOWHOUSE_TEST_POSTGRES_DSN` and skip when it is
unset, so local coverage is then lower than CI's. Without it, `make e2e` runs the
server in-process on an in-memory metadata store, so the real clients still run.

A missing client, such as cargo, skips its tests locally. These variables,
among others, make a missing client a failure:

| Variable | Clients | Set in CI |
|---|---|---|
| `STOWHOUSE_REQUIRE_CLIENTS=1` | All without a variable of their own | Yes |
| `STOWHOUSE_REQUIRE_MAVEN=1` | Maven | Yes |
| `STOWHOUSE_REQUIRE_DNF=1` | dnf | Yes |
| `STOWHOUSE_REQUIRE_GRADLE=1` | Gradle | Yes |
| `STOWHOUSE_REQUIRE_MICROMAMBA=1` | micromamba | Yes |
| `STOWHOUSE_REQUIRE_CONAN=1` | Conan | Yes |
| `STOWHOUSE_REQUIRE_APK=1` | apk | Yes |
| `STOWHOUSE_REQUIRE_RUBY=1` | gem and Bundler | Yes |
| `STOWHOUSE_REQUIRE_COMPOSER=1` | Composer | Yes |
| `STOWHOUSE_REQUIRE_DART=1` | dart | Yes |
| `STOWHOUSE_REQUIRE_SWIFT=1` | swift | Yes |
| `STOWHOUSE_REQUIRE_APT=1` | apt-get | Yes |
| `STOWHOUSE_REQUIRE_GITLFS=1` | git and git-lfs | Yes |
| `STOWHOUSE_REQUIRE_R=1` | R | Yes |
| `STOWHOUSE_REQUIRE_MIX=1` | mix, with Hex installed | Yes |

The backup and restore tests need `pg_dump` and `pg_restore` of the test server's
major version. They count another version as missing.

To run the blob store tests on S3, Azure or GCS, real or emulated, set
`STOWHOUSE_TEST_BLOB_CONFIG` to a stowhouse configuration file that names the
store. Then run `go test -run TestLiveStore ./internal/blob`. The tests write
under a random prefix.

## Design records and pull requests

[docs/adr](docs/adr/README.md) records why past design decisions were made. A
few rules apply to every change:

- **Pure Go, no cgo** ([ADR 0006](docs/adr/0006-pure-go-no-cgo-and-dependency-age.md)):
  prefer the standard library; new dependencies must be at least two weeks old
  and use Apache-2.0-compatible licences.
- **Real-client tests for formats** ([ADR 0005](docs/adr/0005-formats-ship-with-real-client-tests.md)):
  format handlers ship with integration tests driving the real package manager
  against recorded upstream fixtures.
- **Additive config and API contracts** ([ADR 0046](docs/adr/0046-admin-api-contract.md),
  [ADR 0061](docs/adr/0061-configuration-freeze-and-upgrade-policy.md)): update
  `internal/config/testdata/schema.golden` or `internal/api/openapi.yaml` when
  those surfaces change.
- **No JavaScript build step in the web UI** ([ADR 0015](docs/adr/0015-admin-api-and-web-ui.md)).

Run `make check` locally before marking a pull request ready for review (draft
pull requests do not trigger CI). All contributions are licensed under the
Apache License 2.0 ([LICENSE](LICENSE)).
