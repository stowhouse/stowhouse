# Files

- [Hosted formats: apt, rpm and Maven](hosted-formats.md)
- [OCI registry: hosted, proxy and group](oci-registry.md) - How stowhouse serves container images through the OCI distribution API under /v2/, as hosted repositories that accept pushes, as proxies of upstream registries with digest verification, and as groups, and how policy, signatures and attestations apply to images.
- [Proxy formats: npm, PyPI, Go and Cargo](proxy-formats.md) - How each stowhouse proxy format handler serves and rewrites its ecosystem's metadata, verifies artifacts and takes publish times for policy — npm packuments, the PyPI simple API, the Go module proxy with checksum database verification and passthrough, the Cargo sparse index — plus the shared upstream client's caching, stale-serve, negative cache, circuit breaker and request coalescing, the urlguard SSRF allowlist and client configuration.
