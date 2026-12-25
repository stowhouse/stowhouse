package webhook

import (
	"encoding/json"
	"errors"
	"strings"
	"text/template"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// PayloadVersion is the version of the body's schema. Fields may be added
// within a version; one is removed or changes meaning only with a new one.
const PayloadVersion = 1

// Bounds of a body's lists and texts; meta.MaxWebhookBody bounds it whole.
const (
	maxFiles    = 100
	maxTags     = 100
	maxRepos    = 100
	maxVersions = 20
	maxText     = 1000
)

// Payload is the JSON body of a delivery.
type Payload struct {
	Version int `json:"version"`
	// ID identifies the event: the same in every attempt, redelivery and
	// webhook that gets it. It is the webhook-id header too.
	ID   string    `json:"id"`
	Type string    `json:"type"`
	Time time.Time `json:"time"`
	// Repositories are the repositories concerned: for a promotion the
	// target and the source, for a finding those that hold the artifact and
	// for a release those it went to and came from (of these two at most
	// 100, and only ones the webhook is for).
	Repositories []string `json:"repositories"`
	// Actor is who caused the event: a user's subject, a token's name, or
	// "system" for stowhouse itself.
	Actor string `json:"actor"`
	Data  any    `json:"data"`
}

// PackageData is the data of package.published, package.deleted and
// package.promoted.
type PackageData struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	// Version is empty for a whole package, and for a file outside any
	// version; an image's is its manifest digest.
	Version string   `json:"version"`
	Tags    []string `json:"tags"`
	// Files are at most 100 of the FileCount files published, deleted or
	// promoted. An image has none.
	Files     []FileData `json:"files"`
	FileCount int        `json:"file_count"`
	// Replaced is set on a publish or promotion that replaced content.
	Replaced bool `json:"replaced,omitempty"`
	// VersionDeleted is false for a deletion that left the version there:
	// one of its files, or a tag. Reason is "retention" for one a
	// retention rule made.
	VersionDeleted *bool  `json:"version_deleted,omitempty"`
	Reason         string `json:"reason,omitempty"`
	// From and To are a promotion's repositories, and Moved whether the
	// version left From.
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	Moved *bool  `json:"moved,omitempty"`
}

// ReleaseData is the data of release.promoted (ADR 0127). What was copied has
// its own package.promoted events.
type ReleaseData struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// FileData is one file.
type FileData struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// SourcePath is the path a promoted generic file had in From, where it
	// is another one.
	SourcePath string `json:"source_path,omitempty"`
}

// What a refused event's operation is.
const (
	OperationRead      = "read"
	OperationPublish   = "publish"
	OperationPromotion = "promotion"
	OperationImport    = "import"
)

// RefusedData is the data of package.refused: the first refusals of a
// package by one rule in a window. Later ones in the window send nothing.
type RefusedData struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	// Versions are at most 20 of the versions refused.
	Versions  []string `json:"versions"`
	Operation string   `json:"operation"`
	// Decision is "deny" or "hold" for a policy decision, else empty.
	Decision string `json:"decision,omitempty"`
	Rule     string `json:"rule"`
	Reason   string `json:"reason"`
	// WindowEnd is when the next refusal can send an event again.
	WindowEnd time.Time `json:"window_end"`
}

// FindingData is the data of finding.detected: what one scan reported for
// the first time about one artifact.
type FindingData struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	Scanner   string `json:"scanner"`
	// Severities counts all new findings by severity; Findings lists at
	// most 50 of them, the most severe first, of at least the webhook's
	// min_severity.
	Severities map[string]int    `json:"severities"`
	Findings   []FindingItemData `json:"findings"`
}

// FindingItemData is one finding.
type FindingItemData struct {
	ID            string   `json:"id"`
	Aliases       []string `json:"aliases"`
	Severity      string   `json:"severity"`
	Package       string   `json:"package"`
	Version       string   `json:"version"`
	PURL          string   `json:"purl"`
	FixedVersions []string `json:"fixed_versions"`
	// Kind is "secret" for a secret content inspection found (ADR 0140),
	// and absent for a vulnerability. A secret's ID is "secret:" and the
	// rule, its Package the file; Layer, Line and Excerpt say where it is
	// and what it looks like. The secret itself is in none of them.
	Kind    string `json:"kind,omitempty"`
	Layer   string `json:"layer,omitempty"`
	Line    int    `json:"line,omitempty"`
	Excerpt string `json:"excerpt,omitempty"`
}

// TestData is the data of webhook.test.
type TestData struct {
	Webhook string `json:"webhook"`
	Message string `json:"message"`
}

// render returns p's JSON, shortening its lists until it fits
// meta.MaxWebhookBody, or nil when it cannot.
func render(p Payload) []byte {
	for {
		b, err := json.Marshal(p)
		if err != nil {
			return nil
		}
		if len(b) <= meta.MaxWebhookBody {
			return b
		}
		var ok bool
		if p.Data, ok = shorten(p.Data); !ok {
			return nil
		}
	}
}

// shorten halves the longest lists of data; false when they are empty.
func shorten(data any) (any, bool) {
	switch d := data.(type) {
	case PackageData:
		if len(d.Files) == 0 && len(d.Tags) == 0 {
			return nil, false
		}
		d.Files, d.Tags = d.Files[:len(d.Files)/2], d.Tags[:len(d.Tags)/2]
		return d, true
	case FindingData:
		if len(d.Findings) == 0 {
			return nil, false
		}
		d.Findings = d.Findings[:len(d.Findings)/2]
		return d, true
	case RefusedData:
		if len(d.Versions) == 0 {
			return nil, false
		}
		d.Versions = d.Versions[:len(d.Versions)/2]
		return d, true
	}
	return nil, false
}

func packageData(e meta.StoreEvent, ecosystem string) PackageData {
	d := PackageData{Ecosystem: ecosystem, Name: e.Name, Version: e.Version, Tags: first(e.Tags, maxTags),
		Files: []FileData{}, FileCount: len(e.Files), Replaced: e.Replaced}
	for _, f := range first(e.Files, maxFiles) {
		d.Files = append(d.Files, FileData{Path: f.Path, SHA256: f.Digest.Hex(), Size: f.Size, SourcePath: f.SourcePath})
	}
	switch e.Type {
	case meta.EventDeleted:
		d.VersionDeleted = &e.VersionDeleted
		if e.Retention {
			d.Reason = "retention"
		}
	case meta.EventPromoted:
		d.To, d.From, d.Moved = e.Repos[0], e.Repos[1], &e.Moved
	}
	return d
}

func findingData(e meta.StoreEvent, minSeverity int) FindingData {
	d := FindingData{Ecosystem: e.Ecosystem, Name: e.Name, Version: e.Version, SHA256: e.ArtifactHash.Hex(),
		Scanner: e.Scanner, Severities: e.SeverityNew, Findings: []FindingItemData{}}
	for _, f := range e.Findings {
		if meta.SeverityRank(f.Severity) < minSeverity {
			continue
		}
		d.Findings = append(d.Findings, FindingItemData{ID: f.ID, Aliases: first(f.Aliases, maxVersions), Severity: f.Severity,
			Package: f.Package, Version: f.Version, PURL: f.PURL, FixedVersions: first(f.FixedVersions, maxVersions),
			Kind: f.Kind, Layer: f.Layer, Line: f.Line, Excerpt: f.Excerpt})
	}
	return d
}

// first returns at most n elements of s, never nil.
func first[T any](s []T, n int) []T {
	if s == nil {
		return []T{}
	}
	return s[:min(len(s), n)]
}

// clip shortens s to maxText bytes of valid UTF-8.
func clip(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) > maxText {
		s = strings.ToValidUTF8(s[:maxText], "") + "..."
	}
	return s
}

// renderTemplate makes a body from the event's own with a webhook's
// body_template. The output is at most meta.MaxWebhookBody and must be
// JSON: a receiver that takes anything else is not one a signed JSON
// delivery is for.
func renderTemplate(t *template.Template, body []byte) ([]byte, error) {
	var event map[string]any
	if err := json.Unmarshal(body, &event); err != nil {
		return nil, err
	}
	w := &boundedBuffer{max: meta.MaxWebhookBody}
	if err := t.Execute(w, event); err != nil {
		if w.full {
			return nil, errors.New("the output is larger than a body may be")
		}
		// A template's error can quote the event, not a secret.
		return nil, errors.New(clip(err.Error()))
	}
	if !json.Valid(w.b) {
		return nil, errors.New("the output is not JSON")
	}
	return w.b, nil
}

type boundedBuffer struct {
	b    []byte
	max  int
	full bool
}

func (w *boundedBuffer) Write(p []byte) (int, error) {
	if len(w.b)+len(p) > w.max {
		w.full = true
		return 0, errors.New("too large")
	}
	w.b = append(w.b, p...)
	return len(p), nil
}
