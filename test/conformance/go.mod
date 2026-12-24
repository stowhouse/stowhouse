// This module pins the OCI distribution-spec conformance suite (the program
// OCI published in April 2026, configured by oci-conformance.yaml) by the tool
// line below, so that its dependencies stay out of stowhouse's go.mod. It has
// no code: test/e2e (TestOCIConformance, `make oci-conformance`) builds the
// suite from here with `go build` and runs it against a booted stowhouse.
module github.com/stowhouse/stowhouse/test/conformance

go 1.27

tool github.com/opencontainers/distribution-spec/conformance

require (
	github.com/goccy/go-yaml v1.18.0 // indirect
	github.com/opencontainers/distribution-spec/conformance v0.0.0-20260831232431-97274622c111 // indirect
	github.com/opencontainers/distribution-spec/specs-go v0.0.0-20240926185104-8376368dd8aa // indirect
	github.com/opencontainers/go-digest v1.0.0 // indirect
	github.com/opencontainers/image-spec v1.1.1 // indirect
)
