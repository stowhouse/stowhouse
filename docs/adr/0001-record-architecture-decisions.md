# 0001 Record architecture decisions as ADRs

Date: 2026-11-18
Status: Accepted

## Context

stowhouse starts with a small maintainer group and a roadmap whose principles
are meant to bind later work (`docs/ROADMAP.md`). Decisions that live only in
chat or pull-request threads are lost to the next contributor, and the risk
register names "few maintainers" as a risk whose control includes ADRs.

## Decision

Every decision that constrains the architecture, the toolchain or the
contribution rules is recorded as a numbered Markdown file in `docs/adr/`,
using this layout: title, date, status, context, decision, consequences.

A record is immutable once accepted. A change of mind is a new ADR that
supersedes the old one, and the old one's status becomes
`Superseded by NNNN`.

## Consequences

- A pull request that changes a recorded decision must add an ADR.
- Reviewers can point at a number instead of re-arguing a principle.
- The six roadmap principles are recorded as ADRs 0003 to 0008 so they have
  the same standing as later decisions.
