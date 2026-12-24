# 0007 Configuration is declarative, one schema everywhere

Date: 2026-11-18
Status: Accepted. Amended by ADR 0014: repositories may also be created at
runtime through the admin API. The file remains the source of everything
else; runtime repositories are versioned, audited state in the metadata
store, exportable to the file schema.

## Context

Click-ops registries drift: the running state cannot be reproduced from
anything in version control, and infrastructure-as-code providers for them
are afterthoughts that cover a subset of settings.

## Decision

stowhouse is configured from one declarative YAML file. The API and the
Terraform provider added later expose the same schema; the search UI reads
and writes that schema and has no settings of its own. A running instance
is reproducible from its configuration file and its stores alone.

## Consequences

- Any setting that can be changed must be expressible in the file first.
- The configuration schema is part of the public contract and is frozen at
  v1.0, with a tested upgrade path from the two previous minor releases.
- Secrets are referenced from the configuration, not stored in it.
