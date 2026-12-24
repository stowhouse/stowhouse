package vex

type openVEXDocument struct {
	Context    string             `json:"@context"`
	ID         string             `json:"@id"`
	Author     string             `json:"author"`
	Timestamp  string             `json:"timestamp"`
	Version    int                `json:"version"`
	Tooling    string             `json:"tooling,omitempty"`
	Statements []openVEXStatement `json:"statements"`
}

type openVEXStatement struct {
	Vulnerability   openVEXVulnerability `json:"vulnerability"`
	Timestamp       string               `json:"timestamp,omitempty"`
	Products        []openVEXProduct     `json:"products,omitempty"`
	Status          Status               `json:"status"`
	StatusNotes     string               `json:"status_notes,omitempty"`
	Justification   string               `json:"justification,omitempty"`
	ImpactStatement string               `json:"impact_statement,omitempty"`
	ActionStatement string               `json:"action_statement,omitempty"`
}

type openVEXVulnerability struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
}

type openVEXProduct struct {
	openVEXComponent
	Subcomponents []openVEXComponent `json:"subcomponents,omitempty"`
}

type openVEXComponent struct {
	ID          string            `json:"@id,omitempty"`
	Identifiers map[string]string `json:"identifiers,omitempty"`
	Hashes      map[string]string `json:"hashes,omitempty"`
}

func purlComponent(purl string) openVEXComponent {
	return openVEXComponent{ID: purl, Identifiers: map[string]string{"purl": purl}}
}

func (d Document) openVEX() openVEXDocument {
	out := openVEXDocument{Context: OpenVEXContext, ID: "urn:uuid:" + d.id(), Author: d.Author, Timestamp: stamp(d.Time), Version: 1,
		Tooling: "stowhouse", Statements: []openVEXStatement{}}
	for _, s := range d.Statements {
		o := openVEXStatement{Vulnerability: openVEXVulnerability{Name: s.Vulnerability, Aliases: s.Aliases}, Status: s.Status, StatusNotes: s.Notes,
			Justification: s.Justification, ImpactStatement: s.Impact, ActionStatement: s.Action}
		if !s.Timestamp.IsZero() {
			o.Timestamp = stamp(s.Timestamp)
		}
		for _, p := range s.Products {
			x := openVEXProduct{openVEXComponent: purlComponent(p.PURL)}
			if p.SHA256 != "" {
				x.Hashes = map[string]string{"sha-256": p.SHA256}
			}
			for _, sub := range p.Subcomponents {
				x.Subcomponents = append(x.Subcomponents, purlComponent(sub))
			}
			o.Products = append(o.Products, x)
		}
		out.Statements = append(out.Statements, o)
	}
	return out
}
