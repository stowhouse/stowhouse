# Security policy

## Reporting a vulnerability

Report it privately. Do not open a public issue, discussion or pull request
that describes it.

1. Open the repository's **Security** tab and choose **Report a
   vulnerability**
   ([direct link](https://github.com/stowhouse/stowhouse/security/advisories/new)).
   The report is a private advisory that only you and the maintainers see
   ([GitHub's guide](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).
2. If GitHub does not offer that button, open an issue that says only that
   you have a security report and need a private channel. Leave out the
   component, the effect and how to reproduce it.

This page is the whole policy: there is no security e-mail address or PGP
key, and no response time is promised.

A useful report has:

- the output of `stowhouse version`, and the chart version if you use it;
- the configuration that matters, as `stowhouse check-config` prints it. It
  shows the names of secret variables, never their values;
- what an attacker needs first: network access only, a token (with which
  scopes), a viewer or admin session, or control of an upstream;
- the steps, the result you saw and the result you expected.

Never include a real token, password, connection string or private package.
Test only on an installation you run.

## What happens to a report

1. The maintainers discuss it with you in the private advisory and say
   whether they can reproduce it.
2. The fix is prepared privately and ships in a new release.
3. The advisory is published with the affected versions, the fixed version,
   any workaround, and credit to you if you want it. If the upgrade needs an
   action from operators, "Upgrades" in
   [docs/operations.md](docs/operations.md#upgrades) says so too.

Please keep the details private until the advisory is published.

## Supported versions

| Version | Security fixes |
|---|---|
| The [latest release](https://github.com/stowhouse/stowhouse/releases/latest) | Yes, in a new release |
| Any earlier release | No: upgrade to the latest |

stowhouse is pre-release software (before 1.0), and releases are cut from
`main`. There are no maintenance branches, and no fix has been backported to
an earlier minor.

[ADR 0061](docs/adr/0061-configuration-freeze-and-upgrade-policy.md) covers
the upgrade itself: through 1.x a configuration file that loads on one minor
release loads on the next, and the upgrade is tested from the previous two
minors. A new validation rule may still refuse a setting that was already
unsafe. Schema migrations only go forward, so take a database backup first.

## Scope

In scope: the `stowhouse` binary, the Helm chart in `charts/stowhouse`, and
the release artifacts and images this repository publishes. Examples:

- reading or writing a repository without the grant it needs, or acting
  beyond a token's scopes, paths or role;
- getting a version served that an enforcing policy rule should refuse;
- making stowhouse connect to a host that its upstream guards should refuse;
- a crafted package, image, archive, SBOM or upstream response that runs
  code, escapes the scanner sandbox or takes the server down;
- a secret in a log line, API answer, error or audit record.

Usually not a vulnerability in stowhouse: a malicious package on a public
registry (report it to that registry), a flaw in a dependency that stowhouse
does not reach, or the documented effect of a setting that turns a protection
off. If you are not sure, report it privately.

## Running stowhouse securely

[docs/hardening.md](docs/hardening.md) lists the settings to review before
production and how to verify a release.
[docs/threat-model-users.md](docs/threat-model-users.md) is the threat model
of users, sign-in and token ownership.
