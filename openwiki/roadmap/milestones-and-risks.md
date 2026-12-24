---
type: roadmap
title: Milestones, status and risks
description: stowhouse's six milestones (M0 skeleton through M5 scale and ops) with the scope and exit test of each, where each stood at v0.4.0 (M0 and M1 done, M2 code complete awaiting its two-week dogfood, M3 partly built with OCI and workload identity remaining), the v1.0 definition and the risk register with each control.
tags: [roadmap, milestones, exit-tests, status, risks, release-plan, scope]
generated: { by: "claude-code", at: "2026-12-06T03:02:30.900Z" }
verified:
  - by: openwiki/0.9.0
    at: 2026-12-06T03:02:30.900Z
sources:
  - id: openwiki-source-d521d729717d966a68284871
    resource: repo://docs/follow-ups-plan.md
  - id: openwiki-source-d65c6e1aa43daf2abe5bdc92
    resource: repo://docs/ROADMAP.md
---

# Milestones, status and risks

Source: `docs/ROADMAP.md`, "Milestones" and "Risks", and `README.md`, "Status".

## How milestones work

Every milestone ends with an **exit test**: a concrete, observable check that
is its acceptance criterion. The roadmap sets **no dates**; it waits for a
measured pace from M1 before setting any.

## Status

| Milestone | Status |
|---|---|
| M0 Skeleton | Done (`v0.0.1`) |
| M1 Proxy core | Done. Exit test is `make e2e`; the offline variant gates every pull request against Postgres, the online variant runs weekly |
| M2 Dogfood | Code complete, released as `v0.2.0` (Go and Cargo proxies, tokens, dry-run, Helm chart) and running on a test cluster. The formal two-week soak was dropped: stowhouse is dogfooded in daily development instead, and is not released as stable until it is |
| M3 Hosted + OCI + UI | All slices landed: admin API, web UI, OIDC sign-in, runtime repositories and rules, hosted npm/PyPI/generic, group repositories, scopes, path patterns and robot tokens, the OCI registry (hosted, proxy and group, conformance suite passing in CI) and workload identity federation. The exit-test parts are in `test/e2e` (`ui_test.go`, `workload_exit_test.go`); the real GitHub Actions token variant runs in the weekly online job |
| M4 Supply chain | Done. The exit test `test/e2e/supplychain_test.go` passes: only provenance-verified npm and PyPI versions are promoted to prod, OCI images are served from prod only when signed and attested, and every refusal names its rule and reason in the audit log |
| M5 Scale + ops | Both halves of the exit test are met (`airgap_test.go` and `ha_test.go`), but M5 is not complete: see the open items below. M4 and M5 shipped as `v0.5.0`, and the redesigned web UI, with a page for every admin API feature, as `v0.6.0` |

**M5 open items:**

- The Terraform provider, now last priority after the core features: TF-1 and TF-2 live in `stowhouse/terraform-provider-stowhouse`, which has no merged release; TF-3 (acceptance tests against a live stowhouse) is blocked on CI runners for that repository (#140).
- Real-client steps that skip where the tool is missing: `mvn` (no JDK in the CI runner image) and `dnf` (the runner is Debian-based), tracked as CI-1 (#114).
- apt and rpm groups, and Maven, apt and rpm promotion, are not built: GRP-2 (#132) and PROMO-2 (#125).

**Follow-ups** (known gaps no milestone owns yet) are listed in the ROADMAP and are all GitHub issues. `docs/follow-ups-plan.md` orders them: 24 slices (#114 to #137, labelled `wave-0` to `wave-4`, each one pull request with its own exit test) behind one unblocker, CI-1 (real `mvn` and `dnf` in CI). Its Order table is the single ordered list of open work: it also places the unsliced follow-ups (#139 to #170) in waves, adds wave 5 for the v1.0 schema freeze (#141), puts the Terraform provider in a Last row, and lists `deferred` issues as unscheduled. Milestone exits and the v1.0 criteria are GitHub milestones. The plan's four OCI slices (OCI-C1, OCI-C2, OCI-C3, OCI-P2) come from a review against distribution-spec v1.1.1 and the conformance suite OCI published in April 2026.

See [Supply-chain controls](../concepts/supply-chain-controls.md), [Replication and high availability](../architecture/replication-and-ha.md) and [Storage lifecycle](../operations/lifecycle-gc-retention-quotas-bundles.md) for what M4 and M5 built.

## The milestones

### M0 — Skeleton

*Scope:* CI (lint, test, fuzz smoke), goreleaser with cosign, ADRs for the
principles. *Exit test:* a signed `v0.0.1` binary and image from CI.

### M1 — Proxy core

*Scope:* CAS blob store (fs, S3), metadata store, upstream client (serve
stale, negative cache, circuit breaker), **npm and PyPI proxy**, OSV malicious
block and minimum release age rules, audit log, Prometheus metrics.
*Exit test:* a mid-size app installs through it with `npm` and `uv`; a
known-malicious package and a version under the minimum age are both refused,
with the reason in the log.

### M2 — Dogfood

*Scope:* **Go and Cargo proxy** (including `sum.golang.org` passthrough),
anonymous read plus static tokens, Helm chart, policy dry-run.
*Exit test:* originally two weeks serving a real cluster's installs with no
fallback to the public registries; replaced by daily dogfooding, with no
release until it is stable.

### M3 — Hosted + OCI + UI

*Scope:* hosted npm/PyPI/generic, OCI registry, group repositories, OIDC
login, workload identity (GitHub Actions, Kubernetes SA), scoped robot tokens,
RBAC per repository and path; an **admin API and web UI** with OIDC sign-in
(roles from group claims), runtime proxy, hosted and group repositories stored
in Postgres and applied by every replica and exported as YAML, package and
decision browsing, OSV feed state, audit log, and token/RBAC management.
*Exit test:* CI publishes a package and an image with OIDC only (no stored
secret); OCI conformance passes; an admin signs in through OIDC, adds an npm
remote in the UI and a client installs through it within a minute on every
replica, while a read-only user cannot change it.

### M4 — Supply chain

*Scope:* verify sigstore signatures, SLSA and npm provenance, PyPI
attestations; SBOM storage; Trivy/Grype rescans; licence and
dependency-confusion rules; WASM policy plugins; promotion between repos.
*Exit test:* a policy "only provenance-verified packages reach `prod`" holds
end to end.

### M5 — Scale + ops

*Scope:* HA hardening (replicas already share Postgres and S3 from M1),
retention and online GC, quotas, replication, air-gap export/import, a
Terraform provider, full-text package search, apt/rpm/Maven.
*Exit test:* three replicas survive a node loss under load; an air-gap bundle
restores on a clean install.

## v1.0

**M0–M3 stable, the configuration schema frozen, and an upgrade path tested
from the previous two minor releases.** M4 and M5 are post-1.0.

## Risk register

| Risk | Control |
|---|---|
| Format sprawl | Four language formats until M2 exits; the real-client test rule |
| Registry protocol quirks (npm packument size, PyPI JSON vs simple API, Cargo sparse index) | Recorded fixtures of top packages per ecosystem; streaming rewrite, never whole-document buffering |
| Few maintainers | Small core, ADRs, format handlers behind a stable interface |
| A policy bug blocks all installs | Dry-run mode, per-rule metrics, serve-stale on feed failure, fail-open/closed per rule |
| Compromise of the project itself | Signed commits and releases, pinned actions, no install scripts, fuzzing |
| The web UI widens the attack surface and pulls in a JavaScript supply chain | Server-rendered `html/template` with embedded assets and no npm build; strict CSP, no inline script; same-site, HttpOnly, Secure session cookies plus CSRF tokens; the UI calls only the admin API so RBAC is enforced in one place |
| Runtime config drifts from the YAML file | File-defined repositories are read-only in the UI; every runtime change is versioned and audited, with YAML export |

Most controls are now code: streaming packument rewrite in the npm handler,
the `format.Format` interface, dry-run (ADR 0013), per-rule `on_error`, the
dependency-free UI (ADR 0015) and versioned runtime state (ADR 0014, 0017).

## Related pages

- [Goal and design principles](../concepts/goal-and-principles.md)
- [Request pipeline and package map](../architecture/request-pipeline.md)
- [Quickstart](../quickstart.md)
