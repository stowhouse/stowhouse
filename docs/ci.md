# CI integrations

A CI job can use stowhouse with no stored secret: it presents the OIDC
token its platform issues it ([ADR
0023](adr/0023-workload-identity-federation.md)). The integrations in
[`integrations/`](../integrations) do that and write the configuration of
the package clients, so that `npm ci`, `uv pip install`, `docker push` and
the rest work in the steps that follow.

| Platform | What it is | Where |
| --- | --- | --- |
| GitHub Actions | A composite action | [`integrations/setup-stowhouse`](../integrations/setup-stowhouse/action.yml) |
| GitLab CI/CD | A component: a hidden job to extend | [`integrations/gitlab`](../integrations/gitlab/templates/setup-stowhouse.yml) |
| Jenkins | A shared library with one step, `withStowhouse` | [`integrations/jenkins`](../integrations/jenkins/vars/withStowhouse.groovy) |

All three run the same script,
[`setup.sh`](../integrations/setup-stowhouse/setup.sh), which needs `sh`
and, to exchange a token, curl 7.55 or later. They download nothing. Linux
and macOS runners are supported, Windows ones are not.

## The server

Each platform needs a rule in `auth.federation` ([Workload
identity](operations.md#workload-identity)); the sections below give one
each. GitHub and GitLab jobs also need [token
exchange](operations.md#token-exchange) on, since the action and the
component trade the platform's token for a stowhouse token by default. If
it is off, set their `exchange` input to `false`: the job then uses the
platform's token, for as long as that lives.

A job needs the scopes of what it does and no more: `read` to install,
`read` and `write` to publish. The integrations never call the admin API,
so no rule needs the `viewer` or `admin` scope for them.

## Settings

| Setting | Configures |
| --- | --- |
| `url` | The server: `server.base_url`. Must be https. |
| `npm` | npm repositories, separated by spaces. The first is the default registry; the token is sent to each. |
| `pypi` | The repository pip and uv install from. |
| `go` | go repositories, separated by spaces, in `GOPROXY` order: a hosted one first, then a proxy. |
| `cargo` | cargo repositories, separated by spaces. Each is a registry of its name, with `-` for `.`. |
| `maven` | The repository Maven uses as the mirror of everything. Needs Maven 3.9 or later: an older `mvn` ignores the setting and fetches from Maven Central, so the step fails if it finds one. It cannot check a Maven that is installed after it, or the one a project's `mvnw` downloads. |
| `oci` | `true` signs docker, crane, oras and helm in. |

The step sets these environment variables for the commands after it:

- `STOWHOUSE_TOKEN` and `STOWHOUSE_URL`, always. The publish commands of the
  [client configuration](operations.md#client-configuration) take the
  token from there, as do Gradle and curl.
- `NPM_CONFIG_USERCONFIG`, `NETRC`, `MAVEN_ARGS` and `DOCKER_CONFIG`, which
  point the clients at files in a private directory. Your own `~/.npmrc`,
  `~/.netrc`, `~/.m2/settings.xml` and `~/.docker/config.json` are left as
  they are and **not read** while these are set. So log in to other
  registries *after* this step: the logins are then kept together.
- `PIP_INDEX_URL`, `UV_DEFAULT_INDEX`, `GOPROXY`,
  `CARGO_REGISTRIES_<NAME>_INDEX` and `_TOKEN`.

Two clients need something in the project itself:

- **cargo** takes no source replacement from the environment. To fetch
  crates.io through a proxy repository named `crates`, commit a
  `.cargo/config.toml` with `[source.crates-io]` and
  `replace-with = "crates"`.
- **go** looks every module up in the public checksum database. For modules
  of a hosted repository set `GONOSUMDB` to their path prefix.

## GitHub Actions

```yaml
auth:
  federation:
    - name: acme-release
      issuer: https://token.actions.githubusercontent.com
      audience: https://stowhouse.example.com
      claims:
        repository_id: "123456789"      # gh api repos/acme/app --jq .id
        ref: refs/heads/main
      repositories: [npm-all, npm-internal]
      scopes: [read, write]
  token_exchange: {key_file: /etc/stowhouse/exchange/key}
```

```yaml
jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@<commit>
      - uses: stowhouse/stowhouse/integrations/setup-stowhouse@<commit>
        with:
          url: https://stowhouse.example.com
          npm: npm-all npm-internal
      - run: npm ci
      - run: npm publish --registry "$STOWHOUSE_URL/repository/npm-internal/"
```

- Pin the action by commit. While this repository is private, only
  repositories that its *Actions* > *General* > *Access* setting admits can
  use it.
- `audience` defaults to `url` without a trailing slash.
- After `actions/setup-node` with a `registry-url`, this step's npm
  configuration is the one in effect.
- The ID token and the exchanged one are masked before any other command
  runs. Every later step of the job can read the token, third-party actions
  included, so put this step after the ones that do not need it.
- The exchanged token lives `auth.token_exchange.token_lifetime` (15 minutes
  by default). Run the step again, with the same inputs, before a step that
  starts later than that.
- The files are in `RUNNER_TEMP`, which the runner empties when the job
  ends. A pull request from a fork gets no ID token, and the step fails.

## GitLab CI/CD

A component is included from a project on the same GitLab instance. Create
one, copy the content of `integrations/gitlab` to its root with a
`README.md`, and tag it. Then:

```yaml
include:
  - component: $CI_SERVER_FQDN/acme/stowhouse-component/setup-stowhouse@<commit>
    inputs:
      url: https://stowhouse.example.com
      audience: https://stowhouse.example.com
      npm: npm-all npm-internal

publish:
  extends: .setup-stowhouse
  image: node:24
  timeout: 1h
  script:
    - npm ci
    - npm publish --registry "$STOWHOUSE_URL/repository/npm-internal/"
```

```yaml
auth:
  federation:
    - name: acme-gitlab
      issuer: https://gitlab.com          # or your instance's URL
      audience: https://stowhouse.example.com
      claims:
        project_id: "42"
        ref_path: refs/heads/main
        ref_protected: "true"
      repositories: [npm-all, npm-internal]
      scopes: [read, write]
```

- **Pin the project** with `project_id` (or the group, with
  `namespace_id`): anyone with an account on the instance can get a token
  with any audience, and stowhouse does not refuse a rule for gitlab.com
  that leaves this out.
- **Keep the job's timeout within the rule's `max_token_lifetime`.** A
  GitLab ID token lives as long as its job may run, and a rule refuses one
  that lives over an hour unless it says otherwise. Set `timeout: 1h` on
  the job, as above, or raise `max_token_lifetime`.
- The image needs curl: `node:24` and `python:3.13` have it, their `-slim`
  and `-alpine` variants do not.
- A job with its own `before_script` or `after_script` replaces the
  component's. Put `- !reference [.setup-stowhouse, before_script]` first in
  it, and the same for `after_script`.
- A job can change a setting with its own `variables`: `STOWHOUSE_NPM`,
  `STOWHOUSE_PYPI` and so on.
- GitLab masks the ID token, but **cannot mask the exchanged one**: nothing
  can add a mask while a job runs. The component never prints it and turns
  command tracing off for the job; do not print it yourself (`env`, `set
  -x`). With `exchange: false` the job uses the masked ID token instead,
  which then has the job's timeout as its lifetime.
- The files are beside the checkout, where no artifact or cache takes them
  from, and `after_script` deletes them.

## Jenkins

Jenkins issues OIDC tokens with the [OpenID Connect
Provider](https://plugins.jenkins.io/oidc-provider/) plugin, which must be
installed with Credentials Binding. Jenkins must have an https URL that
stowhouse can reach; if it has none, give the rule the keys in a
`jwks_file`.

1. Add a credential of the kind **OpenID Connect id token**, with the ID
   `stowhouse` and the audience `https://stowhouse.example.com`. Its page
   then shows its issuer.
2. Trust it on the server:

   ```yaml
   auth:
     federation:
       - name: acme-jenkins
         issuer: https://jenkins.example.com/oidc
         audience: https://stowhouse.example.com
         claims: {sub: "https://jenkins.example.com/job/app/job/main/"}
         repositories: [npm-all, npm-internal]
         scopes: [read, write]
   ```

3. Copy the content of `integrations/jenkins` to the root of a repository
   and add it as a global or folder shared library named `stowhouse`, with a
   commit as its version. Then:

   ```groovy
   @Library('stowhouse') _
   pipeline {
     agent { label 'linux' }
     stages {
       stage('Publish') {
         steps {
           withStowhouse(url: 'https://stowhouse.example.com', credentialsId: 'stowhouse', npm: 'npm-all npm-internal') {
             sh 'npm ci'
             sh 'npm publish --registry "$STOWHOUSE_URL/repository/npm-internal/"'
           }
         }
       }
     }
   }
   ```

- `sub` is the job's URL, with its trailing slash. In a multibranch
  pipeline a pull request is a job beside the branches
  (`.../job/app/job/PR-7/`), so `.../job/app/job/*/` lets pull requests in
  too. The plugin's default `build_number` is a number, which no rule can
  match; add string claims, such as the branch, under *Claim templates*.
- The step uses the plugin's token as it is and has no `exchange`: the token
  lives an hour by default (*Security* > *OpenID Connect*, and no longer
  than the rule's `max_token_lifetime`), and Credentials Binding masks it,
  which it would not do for an exchanged one.
- The variables are set and the files exist inside the block only.

This is a shared library, not a plugin: there is nothing to install from the
Jenkins update centre.

## Checking a lockfile

An install stops at the first version policy refuses. To see all of them, with
the reasons, and before anything is installed, ask first ([Asking
policy](operations.md#asking-policy)). The step needs the `stowhouse` binary of
your server's release and uses the variables that the integration sets:

```sh
stowhouse policy explain -url "$STOWHOUSE_URL" -repo npm -fetch -allow-unknown -lockfile package-lock.json
```

It exits with 4 if a version is refused. The `read` scope is enough. It is
quick feedback and no replacement for installing through stowhouse: a lockfile
that names another registry has those packages skipped.

## Storing build output

A job can put files into a generic repository, and another get them back,
with the `stowhouse` binary ([Files from the command
line](operations.md#files-from-the-command-line)):

```sh
stowhouse artifact put -url "$STOWHOUSE_URL" dist/ "files/app/$VERSION/"
stowhouse artifact get -url "$STOWHOUSE_URL" -out dist "files/app/$VERSION/"
```

An unset `VERSION` is an error and not another folder. A job that is run again
finds its files `unchanged`, and fails if they differ.

## Downloading the latest version

A job, or a host with nothing but curl, can download the newest version of a
package from a hosted repository with the variables that the integration sets
([The latest version of a
package](operations.md#the-latest-version-of-a-package)):

```sh
# The newest 1.x of a private npm package. A "/" in a name is %2F.
printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" |
  curl -fsSL -H @- -o tool.tgz \
    "$STOWHOUSE_URL/api/v1/hosted/npm-internal/packages/@acme%2Ftool/latest/download?prefix=1"
```

Without `/download` the answer is JSON: the version, and the URL and SHA-256 of
each file. `?file=*.whl` picks a wheel, `?arch=amd64` a `.deb` or `.rpm`. The
`read` scope is enough. If policy refuses the newest version, curl gets that
403, not an older version.

The file changes with the next release. A build that has to be reproducible
should name the version and check the SHA-256.

## When it fails

The script names the setting it refuses, and for the exchange what to
check. The reason a token was refused is in the server's log
(`"msg":"auth: workload token exchange refused"`), never in the answer.
