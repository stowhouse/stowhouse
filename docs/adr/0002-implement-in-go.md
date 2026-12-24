# 0002 Implement stowhouse in Go

Date: 2026-11-18
Status: Accepted

## Context

The product is a long-running network service that streams large files,
parses untrusted archives and metadata from many ecosystems, and must be
cheap to operate. Its nearest neighbours in the ecosystem (OCI distribution,
go-containerregistry, ORAS, cosign, Trivy, Syft, Harbor, Zot) are written in
Go. The incumbents it replaces (Nexus, Artifactory) are JVM applications
whose footprint is part of why they are heavy to run.

Candidates were scored 1-5 on weighted criteria (weights sum to 100):

| Criterion | Weight | Go | Rust | Java/Kotlin | TypeScript | C# | Python |
|---|---|---|---|---|---|---|---|
| Ecosystem fit (OCI, sigstore, scanners, S3) | 20 | 5 | 3 | 4 | 3 | 3 | 3 |
| Streaming I/O and concurrency | 15 | 4 | 5 | 4 | 3 | 4 | 2 |
| Ops footprint (static binary, memory, startup) | 15 | 5 | 5 | 2 | 3 | 3 | 2 |
| Contributor pool | 15 | 4 | 3 | 4 | 5 | 3 | 5 |
| Safety when parsing untrusted archives | 15 | 4 | 5 | 4 | 3 | 4 | 3 |
| Development velocity | 10 | 4 | 2 | 4 | 5 | 4 | 5 |
| Plugin and extensibility story | 10 | 3 | 4 | 5 | 4 | 4 | 4 |
| **Weighted total (out of 5)** | | **4.25** | 3.90 | 3.80 | 3.60 | 3.50 | 3.30 |

The scores are the founders' judgement, not measurements.

## Decision

stowhouse is written in Go. The weakest criterion, extensibility, is covered
by WASM plugins through a pure-Go runtime (wazero) rather than by native
plugin loading; see ADR 0006 for why native code is excluded.

## Consequences

- Libraries for OCI, signatures, SBOMs and object storage can be imported
  rather than reimplemented.
- Rust would have scored higher on performance and memory safety alone; that
  trade is accepted in exchange for ecosystem fit and contributor reach.
- Memory safety of parsers depends on fuzzing and bounded reads rather than
  on the language, which ADR 0006 turns into a requirement.
