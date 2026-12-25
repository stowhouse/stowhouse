package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	// SARIFMediaType is the media type of a SARIF log (OASIS SARIF 2.1.0,
	// section 3.2).
	SARIFMediaType = "application/sarif+json"
	// SARIFSchema is the schema a SARIF 2.1.0 log names.
	SARIFSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	// HeaderNextOffset carries the offset of the next page of a SARIF
	// export that did not fit one log; absent on the last.
	HeaderNextOffset = "Stowhouse-Next-Offset"
)

// sarifSeverity maps a normalized severity to a SARIF result level and to
// the security-severity score code scanning tools read from a rule (a
// number in the band they show under that name: critical 9.0 and above,
// high 7.0 to 8.9, medium 4.0 to 6.9, low 0.1 to 3.9). The score is
// the band's representative, not the advisory's own CVSS, which a finding
// may have (ADR 0099): a scanner's severity can be another than its CVSS
// suggests, as a distribution's is, and the tools would show that one.
var sarifSeverity = map[string]struct{ level, score string }{
	meta.SeverityCritical:   {"error", "9.5"},
	meta.SeverityHigh:       {"error", "8.0"},
	meta.SeverityMedium:     {"warning", "5.5"},
	meta.SeverityLow:        {"note", "2.0"},
	meta.SeverityNegligible: {"note", "0.1"},
	meta.SeverityUnknown:    {"note", "0.0"},
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	Properties       map[string]any `json:"properties"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	// Suppressions is empty, not absent, for a result that has none: SARIF
	// wants it of all the results of a run or of none (section 3.27.23).
	Suppressions []sarifSuppression `json:"suppressions"`
	Properties   map[string]any     `json:"properties"`
}

// sarifSuppression says that a finding was accepted, outside the source: by a
// waiver or a VEX document.
type sarifSuppression struct {
	Kind          string         `json:"kind"`
	Status        string         `json:"status"`
	Justification string         `json:"justification,omitempty"`
	Properties    map[string]any `json:"properties"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name           string      `json:"name"`
			InformationURI string      `json:"informationUri"`
			Rules          []sarifRule `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties"`
}

// SARIFLog is a SARIF 2.1.0 log with one run.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

// sarifURI is where a finding's artifact is, as a relative URI reference:
// the repository, then the file's path, or "<package>@<version>" for an
// OCI manifest, which has no path.
func sarifURI(f meta.RepositoryFinding) string {
	parts := []string{f.Repo}
	if f.Path != "" {
		parts = append(parts, strings.Split(f.Path, "/")...)
	} else {
		parts = append(parts, strings.Split(f.SBOM.Coordinates.Name, "/")...)
		parts[len(parts)-1] += "@" + f.SBOM.Coordinates.Version
	}
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// SARIF returns rows as a SARIF 2.1.0 log (OASIS Standard, 2020): one run
// by stowhouse, one rule per advisory and one result per finding, in the
// order given. Each result names the artifact as its physical location
// and the affected component as a logical one, and carries the
// repository, package, scanner and fix in its property bag. waivers are the
// rows' waivers, nil for none, and stated what VEX documents that count say
// about them; a finding that is waived, not affected or fixed is a suppressed
// result, which tools that read suppressions leave out of what is open. The run's
// property bag says which page of the filtered set this is: offset, limit
// and, when more remain, next_offset.
func SARIF(rows []meta.RepositoryFinding, waivers []*Waiver, stated []*FindingVEX, scanners []string, offset, limit, next int) SARIFLog {
	run := sarifRun{Results: make([]sarifResult, 0, len(rows)), Properties: map[string]any{"offset": offset, "limit": limit, "scanners": scanners}}
	if next != 0 {
		run.Properties["next_offset"] = next
	}
	run.Tool.Driver.Name, run.Tool.Driver.InformationURI = "stowhouse", "https://github.com/stowhouse/stowhouse"
	run.Tool.Driver.Rules = []sarifRule{}
	index := map[string]int{}
	for n, f := range rows {
		fd, c := f.Finding, f.SBOM.Coordinates
		sev := sarifSeverity[fd.Severity]
		secret := fd.Kind == meta.FindingKindSecret
		i, ok := index[fd.ID]
		if !ok {
			i = len(run.Tool.Driver.Rules)
			index[fd.ID] = i
			tag := "vulnerability"
			if secret {
				tag = "secret"
			}
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{ID: fd.ID, ShortDescription: sarifText{Text: fd.ID},
				Properties: map[string]any{"security-severity": sev.score, "tags": []string{"security", tag}}})
		}
		// Rows come most severe first, so a rule takes the highest
		// severity any of its results has; aliases add up.
		if len(fd.Aliases) > 0 {
			p := run.Tool.Driver.Rules[i].Properties
			known, _ := p["aliases"].([]string)
			for _, a := range fd.Aliases {
				if !containsFold(known, a) {
					known = append(known, a)
				}
			}
			p["aliases"] = known
		}
		component := fd.Package
		if fd.Version != "" {
			component += "@" + fd.Version
		}
		fix := "no fixed version is known"
		if fd.Fixable() {
			fix = "fixed in " + strings.Join(fd.FixedVersions, ", ")
		}
		res := sarifResult{RuleID: fd.ID, RuleIndex: i, Level: sev.level,
			Message: sarifText{Text: fmt.Sprintf("%s (%s) in %s, a component of %s %s in repository %s; %s (reported by %s)",
				fd.ID, fd.Severity, component, c.Name, c.Version, f.Repo, fix, f.Scanner)},
			PartialFingerprints: map[string]string{"stowhouseFinding/v1": sarifFingerprint(f)},
			Properties: map[string]any{"repository": f.Repo, "format": c.Ecosystem, "package": c.Name, "version": c.Version,
				"artifact_digest": f.SBOM.ArtifactDigest.String(), "sbom_id": f.SBOM.ID, "scanner": f.Scanner, "severity": fd.Severity,
				"fixed_versions": nonNilStrings(fd.FixedVersions), "detected_at": f.DetectedAt, "scanned_at": f.ScannedAt}}
		kind := "package"
		if secret {
			// A secret (ADR 0140): the component is the file it is in,
			// and the excerpt says what it is without holding it.
			kind = "resource"
			where := component
			if fd.Line > 0 {
				where += fmt.Sprintf(" line %d", fd.Line)
			}
			if fd.Layer != "" {
				where += " of layer " + fd.Layer
			}
			res.Message.Text = fmt.Sprintf("%s: %s in %s, a file of %s %s in repository %s (reported by %s)",
				fd.ID, fd.Excerpt, where, c.Name, c.Version, f.Repo, f.Scanner)
			res.Properties["kind"], res.Properties["layer"], res.Properties["line"] = fd.Kind, fd.Layer, fd.Line
		}
		res.Suppressions = []sarifSuppression{}
		if w := waivers[n]; w != nil {
			res.Suppressions = append(res.Suppressions, sarifSuppression{Kind: "external", Status: "accepted", Justification: w.Reason,
				Properties: map[string]any{"waiver": w.ID, "expires": w.Expires}})
		}
		if v := stated[n]; v.Clears() {
			res.Suppressions = append(res.Suppressions, sarifSuppression{Kind: "external", Status: "accepted",
				Justification: strings.TrimSpace(strings.TrimSpace(v.Status+" "+v.Justification) + " " + v.Detail),
				Properties:    map[string]any{"vex_status": v.Status, "vex_document": v.DocumentDigest}})
		}
		loc := sarifLocation{LogicalLocations: []sarifLogicalLocation{{Name: component, FullyQualifiedName: fd.PURL, Kind: kind}}}
		loc.PhysicalLocation.ArtifactLocation.URI = sarifURI(f)
		res.Locations = []sarifLocation{loc}
		run.Results = append(run.Results, res)
	}
	return SARIFLog{Schema: SARIFSchema, Version: "2.1.0", Runs: []sarifRun{run}}
}

// sarifFingerprint identifies a finding across exports: the same advisory
// in the same component of the same artifact in the same repository, by
// the same scanner.
func sarifFingerprint(f meta.RepositoryFinding) string {
	fd := f.Finding
	h := sha256.New()
	for _, s := range []string{f.Repo, f.SBOM.Coordinates.String(), f.SBOM.ArtifactDigest.String(), f.Scanner, fd.ID, fd.Package, fd.Version, fd.PURL} {
		fmt.Fprintf(h, "%d:%s,", len(s), s)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func containsFold(ss []string, s string) bool {
	for _, x := range ss {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func nonNilStrings(ss []string) []string {
	if ss == nil {
		return []string{}
	}
	return ss
}

// writeJSONAs is writeJSON with another JSON media type.
func writeJSONAs(w http.ResponseWriter, status int, mediaType string, v any) {
	w.Header().Set("Content-Type", mediaType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
