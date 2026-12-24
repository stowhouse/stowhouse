package wasmpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode"
	"unicode/utf8"
)

// ABI v1 (ADR 0033). A plugin is a WebAssembly module that exports:
//
//   - stowhouse_abi_v1, a function with no parameters and no results. It
//     is never called; its presence declares the ABI version.
//   - memory, its linear memory.
//   - alloc(len i32) i32, which returns the address of len bytes the host
//     may write the input to.
//   - evaluate(ptr i32, len i32) i64, which judges the input JSON at
//     [ptr, ptr+len) and returns the output JSON's address in the high 32
//     bits and its length in the low 32 bits. The output must stay where
//     it is until the host next calls into the module.
//
// A module may also export _initialize (a WASI reactor, such as Go's
// -buildmode=c-shared), which runs once when an instance is created.
const (
	// ABIExport is the export that declares ABI v1.
	ABIExport = "stowhouse_abi_v1"
	// MaxOutputBytes bounds the output JSON read from a plugin's memory.
	// The host reads nothing when a plugin reports a longer output.
	MaxOutputBytes = 64 << 10
	// MaxReasonBytes bounds the output's reason, which is shown to the
	// client that was refused and recorded in the audit log.
	MaxReasonBytes = 1024
)

// Input is the JSON document handed to evaluate.
type Input struct {
	// Stage is the policy stage: metadata, artifact, publish or promote.
	Stage string `json:"stage"`
	// Now is the evaluation time. It is the only clock a plugin has.
	Now time.Time `json:"now"`
	// Coordinates identify the version judged.
	Coordinates Coordinates `json:"coordinates"`
	// Published is when the version was published upstream, or null if
	// unknown.
	Published *time.Time `json:"published"`
	// Licences are the version's declared licences, or null if unknown.
	Licences []string `json:"licences"`
	// Attestation is what is known of the version's attestations.
	Attestation AttestationSummary `json:"attestation"`
	// Scan holds the version's scan results when the rule asks for them
	// at a stage that reads them, and is an empty object otherwise.
	Scan ScanSummary `json:"scan"`
	// Config is the rule's config value from the configuration file, as
	// JSON, or null when the rule sets none.
	Config json.RawMessage `json:"config"`
}

// Coordinates identify a package version in Input.
type Coordinates struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	// Version is "" at the publish stage of a file that has none (a
	// generic repository's file).
	Version string `json:"version"`
}

// Attestation hints, AttestationSummary.Hint's values.
const (
	HintUnknown = "unknown"
	HintNone    = "none"
	HintPresent = "present"
)

// AttestationSummary is what the input says about the version's
// attestations. Fields may be added without changing the ABI version.
type AttestationSummary struct {
	// Hint is what the registry's metadata says about the version's
	// attestations: HintUnknown, HintNone or HintPresent. It is never
	// verified, so a plugin must not take HintPresent as proof.
	Hint string `json:"hint"`
}

// ScanSummary is the version's scan results. Fields may be added without
// changing the ABI version.
type ScanSummary struct {
	// Results are the latest successful scans of the version's SBOMs, one
	// per SBOM and scanner. Nil leaves the key out (the rule did not ask
	// for scans, or the stage does not read them); empty is "[]", none.
	Results []ScanResult `json:"results,omitzero"`
}

// ScanResult is one scanner's latest successful scan of one SBOM.
type ScanResult struct {
	Scanner   string `json:"scanner"`
	DBVersion string `json:"db_version"`
	// ArtifactDigest is the digest of the artifact the SBOM describes, as
	// "<algorithm>:<hex>".
	ArtifactDigest string    `json:"artifact_digest"`
	ScannedAt      time.Time `json:"scanned_at"`
	// Findings are never null.
	Findings []ScanFinding `json:"findings"`
}

// ScanFinding is one vulnerability a scan found. Its lists are never
// null.
type ScanFinding struct {
	ID            string   `json:"id"`
	Aliases       []string `json:"aliases"`
	Package       string   `json:"package"`
	Version       string   `json:"version"`
	PURL          string   `json:"purl"`
	Severity      string   `json:"severity"`
	FixedVersions []string `json:"fixed_versions"`
}

// Output is a plugin's answer, parsed from the JSON evaluate returns.
type Output struct {
	// Verdict is "allow", "deny" or "hold".
	Verdict string
	// Reason explains the verdict to a person; it may be empty.
	Reason string
	// ValidUntil is when the verdict would change on its own, or zero.
	ValidUntil time.Time
}

// ErrMalformedOutput is wrapped by ParseOutput's errors.
var ErrMalformedOutput = errors.New("wasmpolicy: malformed plugin output")

// ParseOutput parses a plugin's output: one JSON object with a required
// verdict ("allow", "deny" or "hold"), an optional reason (at most
// MaxReasonBytes of valid UTF-8 with no control characters and no format
// characters such as bidirectional overrides or zero-width spaces) and an
// optional valid_until (an RFC 3339 time). Unknown fields, any other
// verdict, a value of the wrong type, trailing data and an output over
// MaxOutputBytes are errors wrapping ErrMalformedOutput.
func ParseOutput(b []byte) (Output, error) {
	if len(b) > MaxOutputBytes {
		return Output{}, fmt.Errorf("%w: %d bytes, over the limit of %d", ErrMalformedOutput, len(b), MaxOutputBytes)
	}
	if !utf8.Valid(b) {
		return Output{}, fmt.Errorf("%w: not valid UTF-8", ErrMalformedOutput)
	}
	var raw struct {
		Verdict    *string `json:"verdict"`
		Reason     *string `json:"reason"`
		ValidUntil *string `json:"valid_until"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return Output{}, fmt.Errorf("%w: %w", ErrMalformedOutput, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Output{}, fmt.Errorf("%w: data after the JSON object", ErrMalformedOutput)
	}
	var out Output
	switch {
	case raw.Verdict == nil:
		return Output{}, fmt.Errorf("%w: no verdict", ErrMalformedOutput)
	case *raw.Verdict != "allow" && *raw.Verdict != "deny" && *raw.Verdict != "hold":
		return Output{}, fmt.Errorf("%w: verdict %q is not allow, deny or hold", ErrMalformedOutput, *raw.Verdict)
	}
	out.Verdict = *raw.Verdict
	if raw.Reason != nil {
		r := *raw.Reason
		if len(r) > MaxReasonBytes {
			return Output{}, fmt.Errorf("%w: reason of %d bytes, over the limit of %d", ErrMalformedOutput, len(r), MaxReasonBytes)
		}
		for _, c := range r {
			if !reasonRune(c) {
				return Output{}, fmt.Errorf("%w: reason contains control or format character %U", ErrMalformedOutput, c)
			}
		}
		out.Reason = r
	}
	if raw.ValidUntil != nil {
		t, err := time.Parse(time.RFC3339Nano, *raw.ValidUntil)
		if err != nil {
			return Output{}, fmt.Errorf("%w: valid_until: %w", ErrMalformedOutput, err)
		}
		out.ValidUntil = t
	}
	return out, nil
}

// reasonRune reports whether c may appear in a reason: not a control
// character (C0, DEL, C1) and not a format character (Unicode Cf: bidi
// overrides, zero-width spaces and joiners), which could make the text a
// person reads differ from the text logged.
func reasonRune(c rune) bool {
	return c >= 0x20 && c != 0x7f && (c < 0x80 || c >= 0xa0) && !unicode.Is(unicode.Cf, c)
}
