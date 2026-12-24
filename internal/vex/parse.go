package vex

import (
	"cmp"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var (
	// ErrInvalid is wrapped by the errors for a document that is not a valid
	// one, or that says nothing about the version it was sent for.
	ErrInvalid = errors.New("vex: invalid document")
	// ErrUnsupported is wrapped by the errors for a document of another
	// format or format version.
	ErrUnsupported = errors.New("vex: unsupported document")
	// ErrTooLarge is wrapped by the errors for a document past the bounds.
	ErrTooLarge = errors.New("vex: document too large")
)

const (
	maxIdentifier = 256  // bytes of a vulnerability's identifier
	maxAliases    = 32   // of one vulnerability
	maxPURL       = 2048 // bytes of a package URL
	maxDetail     = 2048 // bytes kept of what a statement says
	// maxStored bounds what the statements hold together. A component a
	// CycloneDX document describes once may be named by many of them.
	maxStored = 4 * meta.MaxVEXDocumentBytes
)

// Target is the version a document is sent for.
type Target struct {
	Coordinates coord.Coordinates
	// Digest is the sha256 of the artifact.
	Digest blob.Digest
}

// is reports whether a product with these package URLs and this sha256 is t.
// A URL without a version means every version, t's among them; its qualifiers
// do not count. A sha256 of other bytes means another file, whatever the URLs.
func (t Target) is(purls []string, sha256 string) bool {
	if sha256 != "" {
		return strings.EqualFold(sha256, t.Digest.Hex())
	}
	own, err := meta.ParseComponentPURL(PURL(t.Coordinates, ""))
	if err != nil {
		return false
	}
	return slices.ContainsFunc(purls, func(s string) bool {
		p, err := meta.ParseComponentPURL(s)
		return err == nil && p.Key == own.Key && (p.Version == "" || p.Version == own.Version)
	})
}

// Parsed is what a document says about a version.
type Parsed struct {
	Format, SpecVersion string
	// Author is who the document says wrote it, or "".
	Author string
	// Statements are those about the version, the one that counts of two
	// about the same thing last.
	Statements []meta.VEXStatement
}

// Parse reads an OpenVEX 0.2 or CycloneDX 1.4 to 1.7 JSON document of at most
// meta.MaxVEXDocumentBytes and returns its statements about t. Statements
// about other products are left out; a document with none about t is
// ErrInvalid, and so is one with a statement about something in t that has no
// package URL: read without it, it would say more than its author did.
func Parse(data []byte, t Target) (Parsed, error) {
	if len(data) > meta.MaxVEXDocumentBytes {
		return Parsed{}, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, meta.MaxVEXDocumentBytes)
	}
	var kind struct {
		Context   any    `json:"@context"`
		BOMFormat string `json:"bomFormat"`
	}
	if err := json.Unmarshal(data, &kind); err != nil {
		return Parsed{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var p Parsed
	var err error
	context, _ := kind.Context.(string)
	switch {
	case strings.HasPrefix(context, "https://openvex.dev/ns/v0.2."):
		p, err = parseOpenVEX(data, t)
		p.SpecVersion = strings.TrimPrefix(context, "https://openvex.dev/ns/v")
	case strings.HasPrefix(context, "https://openvex.dev/ns"):
		return Parsed{}, fmt.Errorf("%w: OpenVEX context %q; 0.2.0 is read", ErrUnsupported, context)
	case kind.BOMFormat == "CycloneDX":
		p, err = parseCycloneDX(data, t)
	default:
		return Parsed{}, fmt.Errorf("%w: neither an OpenVEX nor a CycloneDX JSON document", ErrUnsupported)
	}
	if err != nil {
		return Parsed{}, err
	}
	if len(p.Statements) == 0 {
		return Parsed{}, fmt.Errorf("%w: it states nothing about %s", ErrInvalid, PURL(t.Coordinates, ""))
	}
	return p, check(p)
}

// check holds p to the bounds.
func check(p Parsed) error {
	if len(p.Statements) > meta.MaxVEXStatements {
		return fmt.Errorf("%w: more than %d statements about the version", ErrTooLarge, meta.MaxVEXStatements)
	}
	if len(p.Author) > maxDetail || len(p.SpecVersion) > maxIdentifier {
		return fmt.Errorf("%w: its author or its version is too long", ErrTooLarge)
	}
	n := 0
	for i := range p.Statements {
		st := &p.Statements[i]
		ids := append([]string{st.Vulnerability}, st.Aliases...)
		if len(ids) > 1+maxAliases {
			return fmt.Errorf("%w: %s has more than %d aliases", ErrTooLarge, st.Vulnerability, maxAliases)
		}
		for _, id := range ids {
			if id == "" || len(id) > maxIdentifier {
				return fmt.Errorf("%w: a vulnerability needs an identifier of 1 to %d bytes, got %.40q", ErrInvalid, maxIdentifier, id)
			}
			n += len(id)
		}
		for _, c := range st.Components {
			if len(c) > maxPURL {
				return fmt.Errorf("%w: a package URL of more than %d bytes", ErrTooLarge, maxPURL)
			}
			if _, err := meta.ParseComponentPURL(c); err != nil {
				return fmt.Errorf("%w: %s: component %q: %w", ErrInvalid, st.Vulnerability, c, err)
			}
			n += len(c)
		}
		if st.Detail = strings.TrimSpace(st.Detail); len(st.Detail) > maxDetail {
			cut := maxDetail
			for !utf8.RuneStart(st.Detail[cut]) {
				cut--
			}
			st.Detail = st.Detail[:cut] + "…"
		}
		if n += len(st.Detail); n > maxStored {
			return fmt.Errorf("%w: its statements name too many components", ErrTooLarge)
		}
	}
	return nil
}

func sentences(ss ...string) string {
	return strings.Join(slices.DeleteFunc(ss, func(s string) bool { return strings.TrimSpace(s) == "" }), " ")
}

var openVEXJustifications = []string{ComponentNotPresent, CodeNotPresent, CodeNotInExecutePath, CodeNotControllable, MitigationsExist}

// purls returns the package URLs c is known by.
func (c openVEXComponent) purls() []string {
	var out []string
	for _, s := range []string{c.ID, c.Identifiers["purl"]} {
		if strings.HasPrefix(s, "pkg:") {
			out = append(out, s)
		}
	}
	return out
}

func parseOpenVEX(data []byte, t Target) (Parsed, error) {
	var doc struct {
		Author     string    `json:"author"`
		Timestamp  time.Time `json:"timestamp"`
		Statements []struct {
			Vulnerability struct {
				openVEXVulnerability
				ID string `json:"@id"`
			} `json:"vulnerability"`
			Timestamp time.Time        `json:"timestamp"`
			Products  []openVEXProduct `json:"products"`
			Status    Status           `json:"status"`
			Notes     string           `json:"status_notes"`
			Why       string           `json:"justification"`
			Impact    string           `json:"impact_statement"`
			Action    string           `json:"action_statement"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Parsed{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if doc.Author == "" || doc.Timestamp.IsZero() {
		return Parsed{}, fmt.Errorf("%w: OpenVEX needs an author and a timestamp", ErrInvalid)
	}
	type dated struct {
		meta.VEXStatement
		at time.Time
	}
	var about []dated
	for i, s := range doc.Statements {
		id := cmp.Or(s.Vulnerability.Name, s.Vulnerability.ID)
		bad := func(format string, args ...any) error {
			return fmt.Errorf("%w: statement %d (%.80s): %s", ErrInvalid, i+1, id, fmt.Sprintf(format, args...))
		}
		switch s.Status {
		case Affected:
			if s.Action == "" {
				return Parsed{}, bad("affected needs an action_statement")
			}
		case NotAffected:
			if s.Why == "" && s.Impact == "" {
				return Parsed{}, bad("not_affected needs a justification or an impact_statement")
			}
		case Fixed, UnderInvestigation:
		default:
			return Parsed{}, bad("unknown status %.40q", string(s.Status))
		}
		if s.Why != "" && !slices.Contains(openVEXJustifications, s.Why) {
			return Parsed{}, bad("unknown justification %.80q", s.Why)
		}
		// Without products, a statement is about what it is attached to.
		applies, whole := len(s.Products) == 0, len(s.Products) == 0
		var components []string
		for _, p := range s.Products {
			if !t.is(p.purls(), p.Hashes["sha-256"]) {
				continue
			}
			applies = true
			whole = whole || len(p.Subcomponents) == 0
			for _, c := range p.Subcomponents {
				ps := c.purls()
				if len(ps) == 0 {
					return Parsed{}, bad("a subcomponent has no package URL")
				}
				components = append(components, ps[0])
			}
		}
		if !applies {
			continue
		}
		if whole {
			components = nil
		}
		at := s.Timestamp
		if at.IsZero() {
			at = doc.Timestamp
		}
		about = append(about, dated{at: at, VEXStatement: meta.VEXStatement{Vulnerability: id, Aliases: s.Vulnerability.Aliases, Status: string(s.Status),
			Justification: s.Why, Detail: sentences(s.Impact, s.Action, s.Notes), Components: components}})
	}
	// Of two statements the later one counts, whatever their order.
	slices.SortStableFunc(about, func(a, b dated) int { return a.at.Compare(b.at) })
	p := Parsed{Format: FormatOpenVEX, Author: doc.Author, Statements: make([]meta.VEXStatement, len(about))}
	for i, s := range about {
		p.Statements[i] = s.VEXStatement
	}
	return p, nil
}

// statusOfState reads CycloneDX's impact analysis states.
var statusOfState = map[string]Status{"exploitable": Affected, "in_triage": UnderInvestigation, "not_affected": NotAffected,
	"false_positive": NotAffected, "resolved": Fixed, "resolved_with_pedigree": Fixed}

func parseCycloneDX(data []byte, t Target) (Parsed, error) {
	var doc struct {
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component *cdxComponent `json:"component"`
			Authors   []struct {
				Name string `json:"name"`
			} `json:"authors"`
		} `json:"metadata"`
		Components      []cdxComponent `json:"components"`
		Vulnerabilities []struct {
			ID         string `json:"id"`
			References []struct {
				ID string `json:"id"`
			} `json:"references"`
			Analysis struct {
				State         string   `json:"state"`
				Justification string   `json:"justification"`
				Response      []string `json:"response"`
				Detail        string   `json:"detail"`
			} `json:"analysis"`
			Affects []struct {
				Ref      string `json:"ref"`
				Versions []any  `json:"versions"`
			} `json:"affects"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Parsed{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if !slices.Contains([]string{"1.4", "1.5", "1.6", "1.7"}, doc.SpecVersion) {
		return Parsed{}, fmt.Errorf("%w: CycloneDX %.20q; 1.4 to 1.7 say what a vulnerability means for a product", ErrUnsupported, doc.SpecVersion)
	}
	refs, err := cdxRefs(doc.Metadata.Component, doc.Components, t)
	if err != nil {
		return Parsed{}, err
	}
	p := Parsed{Format: FormatCycloneDX, SpecVersion: doc.SpecVersion}
	if as := doc.Metadata.Authors; len(as) > 0 {
		p.Author = as[0].Name
	}
	for _, v := range doc.Vulnerabilities {
		if v.Analysis.State == "" {
			continue // Lists the vulnerability, and says nothing about it.
		}
		bad := func(format string, args ...any) error {
			return fmt.Errorf("%w: vulnerability %.80s: %s", ErrInvalid, v.ID, fmt.Sprintf(format, args...))
		}
		status, ok := statusOfState[v.Analysis.State]
		if !ok {
			return Parsed{}, bad("unknown state %.40q", v.Analysis.State)
		}
		st := meta.VEXStatement{Vulnerability: v.ID, Status: string(status), Justification: v.Analysis.Justification,
			Detail: sentences(v.Analysis.Detail, strings.Join(v.Analysis.Response, ", "))}
		if len(st.Justification) > maxIdentifier {
			return Parsed{}, bad("justification is too long")
		}
		for _, r := range v.References {
			if r.ID != "" && r.ID != v.ID {
				st.Aliases = append(st.Aliases, r.ID)
			}
		}
		// Without affects, it is about what the document is about.
		applies, whole := len(v.Affects) == 0, len(v.Affects) == 0
		for _, a := range v.Affects {
			if len(a.Versions) > 0 {
				return Parsed{}, bad("affects with versions is not read; refer to the component in the version the document is about")
			}
			ref := a.Ref
			if link, ok := strings.CutPrefix(ref, "urn:cdx:"); ok {
				_, fragment, _ := strings.Cut(link, "#")
				if u, err := url.PathUnescape(fragment); err == nil {
					ref = u
				}
			}
			c, ok := refs[ref]
			switch {
			case !ok:
				return Parsed{}, bad("affects %.120q, which is no component of the document", a.Ref)
			case c.elsewhere:
				continue
			case c.own:
				whole = true
			case c.purl == "":
				return Parsed{}, bad("component %.120q has no package URL", a.Ref)
			default:
				st.Components = append(st.Components, c.purl)
			}
			applies = true
		}
		if !applies {
			continue
		}
		if whole {
			st.Components = nil
		}
		p.Statements = append(p.Statements, st)
	}
	return p, nil
}

// cdxRef is what a reference in a CycloneDX document names: the version it
// was sent for itself, a component of it, or something that is neither.
type cdxRef struct {
	purl           string
	own, elsewhere bool
}

// cdxRefs returns the components by reference. The document is about t when
// its metadata component is t: every other component is then t's. Without a
// metadata component, a component that is t must be among the others, and what
// it holds is t's.
func cdxRefs(about *cdxComponent, components []cdxComponent, t Target) (map[string]cdxRef, error) {
	refs := map[string]cdxRef{}
	found := false
	var walk func(cs []cdxComponent, inside bool)
	walk = func(cs []cdxComponent, inside bool) {
		for _, c := range cs {
			own := c.is(t)
			found = found || own
			if _, seen := refs[c.BOMRef]; c.BOMRef != "" && !seen {
				refs[c.BOMRef] = cdxRef{purl: c.PURL, own: own, elsewhere: !own && !inside}
			}
			walk(c.Components, inside || own)
		}
	}
	if about != nil {
		walk([]cdxComponent{*about}, false)
	}
	if about != nil && !about.is(t) {
		return nil, fmt.Errorf("%w: it is about %s, not %s", ErrInvalid, cmp.Or(about.PURL, about.Name+" "+about.Version), PURL(t.Coordinates, ""))
	}
	walk(components, about != nil)
	if !found {
		return nil, fmt.Errorf("%w: no component of it is %s", ErrInvalid, PURL(t.Coordinates, ""))
	}
	return refs, nil
}

// is reports whether c is t: by its package URL or hash, or, without a
// package URL, by its name and version.
func (c cdxComponent) is(t Target) bool {
	sha := ""
	for _, h := range c.Hashes {
		if h.Alg == "SHA-256" {
			sha = h.Content
		}
	}
	if c.PURL != "" || sha != "" {
		return t.is([]string{c.PURL}, sha)
	}
	name := c.Name
	if c.Group != "" {
		name = c.Group + "/" + name
	}
	return name == t.Coordinates.Name && c.Version == t.Coordinates.Version
}
