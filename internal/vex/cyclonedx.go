package vex

import (
	"slices"
	"strings"
)

type cdxDocument struct {
	Schema          string             `json:"$schema"`
	BOMFormat       string             `json:"bomFormat"`
	SpecVersion     string             `json:"specVersion"`
	SerialNumber    string             `json:"serialNumber"`
	Version         int                `json:"version"`
	Metadata        cdxMetadata        `json:"metadata"`
	Components      []cdxComponent     `json:"components,omitempty"`
	Vulnerabilities []cdxVulnerability `json:"vulnerabilities"`
}

type cdxMetadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []cdxComponent `json:"components"`
	} `json:"tools"`
	Authors []cdxContact `json:"authors,omitempty"`
}

type cdxContact struct {
	Name string `json:"name"`
}

type cdxComponent struct {
	Type       string         `json:"type"`
	BOMRef     string         `json:"bom-ref,omitempty"`
	Group      string         `json:"group,omitempty"`
	Name       string         `json:"name"`
	Version    string         `json:"version,omitempty"`
	Hashes     []cdxHash      `json:"hashes,omitempty"`
	PURL       string         `json:"purl,omitempty"`
	Components []cdxComponent `json:"components,omitempty"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxVulnerability struct {
	ID         string         `json:"id"`
	Source     cdxSource      `json:"source"`
	References []cdxReference `json:"references,omitempty"`
	Analysis   cdxAnalysis    `json:"analysis"`
	Affects    []cdxAffects   `json:"affects,omitempty"`
}

type cdxSource struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

type cdxReference struct {
	ID     string    `json:"id"`
	Source cdxSource `json:"source"`
}

type cdxAnalysis struct {
	State         string `json:"state"`
	Justification string `json:"justification,omitempty"`
	Detail        string `json:"detail,omitempty"`
	LastUpdated   string `json:"lastUpdated,omitempty"`
}

type cdxAffects struct {
	Ref string `json:"ref"`
}

// cdxStates are CycloneDX's words for the statuses.
var cdxStates = map[Status]string{Affected: "exploitable", NotAffected: "not_affected", Fixed: "resolved", UnderInvestigation: "in_triage"}

// cdxJustifications are its words for the justifications it has one for.
var cdxJustifications = map[string]string{ComponentNotPresent: "code_not_present", CodeNotPresent: "code_not_present",
	CodeNotInExecutePath: "code_not_reachable", MitigationsExist: "protected_by_mitigating_control"}

// Justification returns OpenVEX's word for a justification of either format,
// or "" when it has none.
func Justification(s string) string {
	switch s {
	case "code_not_present":
		return CodeNotPresent
	case "code_not_reachable":
		return CodeNotInExecutePath
	case "protected_by_mitigating_control":
		return MitigationsExist
	}
	if slices.Contains(openVEXJustifications, s) {
		return s
	}
	return ""
}

// source names the database an advisory's ID is from, which CycloneDX wants
// with an alias.
func source(id string) cdxSource {
	prefix, _, _ := strings.Cut(id, "-")
	switch strings.ToUpper(prefix) {
	case "CVE":
		return cdxSource{Name: "NVD", URL: "https://nvd.nist.gov/vuln/detail/" + escape(id)}
	case "GHSA":
		return cdxSource{Name: "GitHub Advisories", URL: "https://github.com/advisories/" + escape(id)}
	}
	return cdxSource{Name: prefix}
}

// component describes the package of a package URL.
func component(ref, purl string) cdxComponent {
	typ, group, name, version := splitPURL(purl)
	c := cdxComponent{Type: "library", BOMRef: ref, Group: group, Name: name, Version: version, PURL: purl}
	if typ == "oci" || typ == "docker" {
		c.Type = "container"
	}
	return c
}

func (d Document) cycloneDX() cdxDocument {
	out := cdxDocument{Schema: "http://cyclonedx.org/schema/bom-" + CycloneDXSpecVersion + ".schema.json", BOMFormat: "CycloneDX",
		SpecVersion: CycloneDXSpecVersion, SerialNumber: "urn:uuid:" + d.id(), Version: 1, Vulnerabilities: []cdxVulnerability{}}
	out.Metadata.Timestamp = stamp(d.Time)
	out.Metadata.Tools.Components = []cdxComponent{{Type: "application", Name: "stowhouse"}}
	if d.Author != "" {
		out.Metadata.Authors = []cdxContact{{Name: d.Author}}
	}
	at := map[string]int{}
	// ref returns the reference of p, or of its component sub, both of
	// which it adds to the document the first time.
	ref := func(p Product, sub string) string {
		r := p.PURL
		if p.SHA256 != "" {
			r += "#sha256:" + p.SHA256
		}
		i, ok := at[r]
		if !ok {
			i = len(out.Components)
			at[r] = i
			c := component(r, p.PURL)
			if p.SHA256 != "" {
				c.Hashes = []cdxHash{{Alg: "SHA-256", Content: p.SHA256}}
			}
			out.Components = append(out.Components, c)
		}
		if sub == "" {
			return r
		}
		r += "|" + sub
		if c := &out.Components[i]; !slices.ContainsFunc(c.Components, func(x cdxComponent) bool { return x.BOMRef == r }) {
			c.Components = append(c.Components, component(r, sub))
		}
		return r
	}
	for _, s := range d.Statements {
		v := cdxVulnerability{ID: s.Vulnerability, Source: source(s.Vulnerability), Analysis: cdxAnalysis{State: cdxStates[s.Status]}}
		for _, a := range s.Aliases {
			v.References = append(v.References, cdxReference{ID: a, Source: source(a)})
		}
		var detail []string
		if s.Justification != "" {
			if v.Analysis.Justification = cdxJustifications[s.Justification]; v.Analysis.Justification == "" {
				detail = append(detail, s.Justification)
			}
		}
		for _, t := range []string{s.Impact, s.Action, s.Notes} {
			if t != "" {
				detail = append(detail, t)
			}
		}
		v.Analysis.Detail = strings.Join(detail, ". ")
		if !s.Timestamp.IsZero() {
			v.Analysis.LastUpdated = stamp(s.Timestamp)
		}
		for _, p := range s.Products {
			if len(p.Subcomponents) == 0 {
				v.Affects = append(v.Affects, cdxAffects{Ref: ref(p, "")})
			}
			for _, sub := range p.Subcomponents {
				v.Affects = append(v.Affects, cdxAffects{Ref: ref(p, sub)})
			}
		}
		out.Vulnerabilities = append(out.Vulnerabilities, v)
	}
	return out
}
