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

| CircleCI, Buildkite, Bitbucket Pipelines, Azure Pipelines | An example pipeline and a script to source | [Other platforms](#other-platforms) |

All of them run the same script,
[`setup.sh`](../integrations/setup-stowhouse/setup.sh), which needs `sh`
and, to exchange a token, curl 7.55 or later. They download nothing. Linux
and macOS runners are supported, Windows ones are not.

What was tried where: the GitHub action, the GitLab component and the
Jenkins step are tested against a server with the real package clients
(`test/e2e/ci_integrations_test.go`), not on the platforms. The rules and
examples under [Other platforms](#other-platforms) are tested against
tokens made up in the tests with the claims each platform documents; none of
them was run on its platform.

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
- **A stored token instead.** `credentialsId` may also name a **Secret
  text** credential that holds a stowhouse robot token: the step binds it
  the same way and uses it as it is. That is a stored secret, with the
  lifetime you gave the token, for a Jenkins without the OIDC plugin.

This is a shared library, not a plugin: there is nothing to install from the
Jenkins update centre.

## Other platforms

CircleCI, Buildkite and Bitbucket Pipelines issue OIDC tokens that a rule of
`auth.federation` can match as it matches GitHub's. There is no packaged
integration for them: copy
[`setup.sh`](../integrations/setup-stowhouse/setup.sh) and
[`load.sh`](../integrations/setup-stowhouse/load.sh) into your repository, say
to `ci/stowhouse/`, and source `load.sh` in the step that installs or
publishes. It runs `setup.sh` and exports the variables of
[Settings](#settings) into the step's shell:

```sh
STOWHOUSE_SETUP=ci/stowhouse/setup.sh
STOWHOUSE_URL=https://stowhouse.example.com
STOWHOUSE_ID_TOKEN=...            # the platform's token; see below
STOWHOUSE_NPM="npm-all npm-internal"
. ci/stowhouse/load.sh
npm ci
```

- The variables last as long as that shell. Put the commands that need them
  in the same step, or source `load.sh` again in the next one.
- `load.sh` uses the platform's token as it is (`STOWHOUSE_EXCHANGE=false`),
  because none of these platforms can mask a token a job receives while it
  runs. The job can then use stowhouse for as long as the platform's token
  lives.
- A rule matches claims that are strings. A claim that is a number, a
  boolean or a list cannot be matched, and the sections below say which
  those are.
- These platforms have no check of their own in stowhouse, as GitHub has:
  a rule that pins too little is accepted. Each section says what to pin.
- The claim names below are from each platform's documentation. A token
  that matches no rule is logged by the server
  (`auth: workload token matches no rule's claims`) with its subject; decode
  a token of your own once to see what your platform really sends.

### CircleCI

Every job has `CIRCLE_OIDC_TOKEN_V2`. Its issuer is your organization's, so
no other CircleCI customer can get a token from it; its audience is the
organization's ID unless you ask for another. Example:
[`integrations/circleci/config.yml`](../integrations/circleci/config.yml).

```yaml
auth:
  federation:
    - name: acme-circleci
      issuer: https://oidc.circleci.com/org/11111111-2222-3333-4444-555555555555
      audience: 11111111-2222-3333-4444-555555555555
      claims:
        "oidc.circleci.com/project-id": 66666666-7777-8888-9999-000000000000
        "oidc.circleci.com/vcs-ref": refs/heads/main
      repositories: [npm-all, npm-internal]
      scopes: [read, write]
```

- **Pin the project** with `oidc.circleci.com/project-id`: without it every
  project of the organization matches. `oidc.circleci.com/vcs-origin`
  (`github.com/acme/app`) and `oidc.circleci.com/vcs-ref` narrow it further.
- The default audience is the same for everything the organization's jobs
  sign in to. `circleci run oidc get --claims '{"aud": "https://stowhouse.example.com"}'`
  asks for a token with an audience of its own; use its output as
  `STOWHOUSE_ID_TOKEN` and that audience in the rule.
- `oidc.circleci.com/context-ids` is a list and `oidc.circleci.com/ssh-rerun`
  a boolean: no rule can require a context or refuse a rerun with SSH.
  Whoever may rerun a job with SSH on the project gets a shell that holds
  the token.

### Buildkite

The agent requests a token for the job that asks:
`buildkite-agent oidc request-token --audience https://stowhouse.example.com`.
It lives 5 minutes unless `--lifetime` says otherwise. Example:
[`integrations/buildkite/pipeline.yml`](../integrations/buildkite/pipeline.yml).

```yaml
auth:
  federation:
    - name: acme-buildkite
      issuer: https://agent.buildkite.com
      audience: https://stowhouse.example.com
      claims:
        organization_slug: acme
        pipeline_slug: app
        build_branch: main
      repositories: [npm-all, npm-internal]
      scopes: [read, write]
```

- **Pin the organization** with `organization_slug` (or
  `organization_id`): the issuer is the same for every Buildkite customer,
  and any of them can ask for a token with your audience. stowhouse does not
  refuse a rule that leaves it out.
- `pipeline_slug`, `build_branch`, `build_tag`, `build_source` and
  `step_key` are strings and can be matched. `build_number` is a number and
  cannot.
- Give the token a lifetime that covers the step: with `exchange` off the
  job uses it for every request. Keep it within the rule's
  `max_token_lifetime` (one hour by default).
- Do not build pull requests of forks on agents that serve a pipeline a
  rule trusts with `write`.

### Bitbucket Pipelines

A step with `oidc: true` has `BITBUCKET_STEP_OIDC_TOKEN`. The issuer and the
audience are the workspace's and are shown under *Repository settings* >
*OpenID Connect*. Example:
[`integrations/bitbucket/bitbucket-pipelines.yml`](../integrations/bitbucket/bitbucket-pipelines.yml).

```yaml
auth:
  federation:
    - name: acme-bitbucket
      issuer: https://api.bitbucket.org/2.0/workspaces/acme/pipelines-config/identity/oidc
      audience: ari:cloud:bitbucket::workspace/11111111-2222-3333-4444-555555555555
      claims:
        repositoryUuid: "{66666666-7777-8888-9999-000000000000}"
        branchName: main
      repositories: [npm-all, npm-internal]
      scopes: [read, write]
```

- **Pin the repository** with `repositoryUuid`, braces included: without it
  every repository of the workspace matches. `branchName` and
  `deploymentEnvironmentUuid` narrow it further.
- The audience is the same for everything the workspace's steps sign in to,
  so a party one step signs in to could present that step's token here. The
  rule's claims are what limit it.
- The token lives as long as the step may run. If the server refuses it for
  its lifetime (the log says so), set the step's `max-time` to an hour or
  less, or raise the rule's `max_token_lifetime`.

### Azure Pipelines

Azure Pipelines issues an OIDC token for a **service connection** with
workload identity federation, made to be traded at Microsoft Entra ID. Its
audience is fixed (`api://AzureADTokenExchange`), the same for every party,
and a script gets it only through a task that uses the connection. A rule
can match it by its subject, and the rule below is tested against a made-up
token of that shape:

```yaml
auth:
  federation:
    - name: acme-azure-pipelines
      issuer: https://vstoken.dev.azure.com/11111111-2222-3333-4444-555555555555
      audience: api://AzureADTokenExchange
      claims:
        sub: sc://acme/app/stowhouse
      repositories: [npm-all, npm-internal]
      scopes: [read, write]
```

- `sub` names the organization, the project and the service connection.
  **Use a service connection made for stowhouse alone**, and match it
  exactly: a token of another connection of the organization has the same
  issuer and audience.
- Because the audience is not stowhouse's own, whoever receives such a token
  for that connection can present it here. This is weaker than the other
  platforms' tokens, and it has not been tried on Azure Pipelines.

The example,
[`integrations/azure-pipelines/azure-pipelines.yml`](../integrations/azure-pipelines/azure-pipelines.yml),
therefore uses what works on every Azure Pipelines agent: a stowhouse robot
token in a **secret variable** (or a variable group linked to Azure Key
Vault), mapped into the step's environment as `STOWHOUSE_ID_TOKEN`. That is a
stored secret: give the token only the repositories and scopes the pipeline
needs, an expiry, and `allowed_cidrs` if the agents have fixed addresses.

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
