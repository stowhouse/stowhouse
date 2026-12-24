# 0008 No artificial limits on components, requests or repositories

Date: 2026-11-18
Status: Accepted

## Context

The free tier of a widely used registry caps the number of stored
components and the number of requests per day, and stops accepting new
components when either is exceeded. That cap is the immediate reason this
project exists.

## Decision

stowhouse has no limits whose purpose is to tier the product: no cap on
components, requests, repositories, users or nodes. Quotas exist only as an
operator tool to protect shared infrastructure, are off by default, and are
set by the operator.

## Consequences

- No code path may count usage against a ceiling defined by the project.
- Scaling limits are engineering problems addressed in roadmap M5, never
  product boundaries.
- Operator-set quotas (M5) must be clearly distinguishable in configuration
  and metrics from any failure to serve.
