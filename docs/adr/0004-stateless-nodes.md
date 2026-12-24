# 0004 Nodes are stateless: content-addressed blobs, SQL metadata

Date: 2026-11-18
Status: Accepted; amended by [0009](0009-postgres-metadata-store.md) (metadata is in Postgres only)
and extended by [0121](0121-moving-blobs-between-stores.md) (two blob stores while the blobs move)

## Context

High availability in the incumbents is a separate, often licensed, feature
because node-local state (indexes, caches, embedded databases) must be
replicated. The roadmap wants HA to be "run more replicas".

## Decision

Nothing lives only on a node's disk.

- Blobs are content-addressed and stored on the local filesystem or S3.
  Identical content across repositories is stored once.
- Metadata (repository configuration, policy verdicts, feed data, audit
  log) lives in SQLite for a single node or Postgres for several.
- There is no embedded-only database. Any store added later must have both
  a SQLite and a Postgres implementation.

## Consequences

- A node can be replaced or scaled out without migration; replicas share the
  blob store and the database.
- In-memory caches are allowed only as accelerators that can be rebuilt from
  the stores.
- Filesystem blob storage limits a deployment to one node or a shared
  filesystem; S3 is the multi-node path.
- SQLite support without cgo (ADR 0006) constrains the choice of driver.
