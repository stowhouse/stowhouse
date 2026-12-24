package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/licence"
)

const (
	// licenceFactsTTL bounds how long an outcome that rests on documents
	// stored apart from the version is reused: its SBOMs, or there being
	// none, and what its POM inherits (LicenceDeclaration.Temporary). Any
	// replica may store one after the version.
	licenceFactsTTL = 30 * time.Second
	// maxReasonComponents is how many components a reason names.
	maxReasonComponents = 5
)

// LicenceDeclaration is what a document says about a version's licence.
type LicenceDeclaration struct {
	// Licences are SPDX expressions, or text as declared that the rule
	// reports as not being one.
	Licences []string
	// Choice says that the licensee may choose among Licences and
	// Unreadable; otherwise all apply.
	Choice bool
	// Unreadable says, for each further licence declared that no SPDX
	// expression is known for, what it is and why it is not known.
	Unreadable []string
	// From names the document for a reason ("in its POM").
	From string
	// Unknown says why nothing is declared, when there is more to say than
	// that.
	Unknown string
	// Pending says that the document has not been stored yet, so that a
	// publish that comes before it is not refused for that.
	Pending bool
	// Temporary says that the answer may change without the version doing
	// so (a parent is stored later), so an outcome is kept briefly.
	Temporary bool
}

func (d LicenceDeclaration) from() string {
	if d.From == "" {
		return ""
	}
	return " " + d.From
}

// none reports whether d declares nothing.
func (d LicenceDeclaration) none() bool { return len(d.Licences) == 0 && len(d.Unreadable) == 0 }

// SBOMLicences knows what the stored SBOMs say about licences
// (Options.SBOMs). It must be safe for concurrent use.
type SBOMLicences interface {
	// SBOMLicences returns the licences in the SBOMs stored for the bytes
	// with digest ("sha256:<hex>") of the version c, one entry per SBOM.
	SBOMLicences(ctx context.Context, c coord.Coordinates, digest string) ([]SBOMLicenceFacts, error)
}

// SBOMLicenceFacts are the licences one SBOM states.
type SBOMLicenceFacts struct {
	// Own are the licences of the component that is the version itself, or
	// nil when the SBOM has no such component or gives it no licence.
	Own []string
	// Components are the other components' licences, each distinct list
	// once.
	Components []ComponentLicences
	// Upstream says that the SBOM is one an upstream sent along (ADR 0131):
	// it can refuse a version, and never says that a licence is allowed or
	// known.
	Upstream bool
}

// ComponentLicences are the components of an SBOM that declare one list of
// licences.
type ComponentLicences struct {
	// Licences are the declared licences, all of which apply; empty for
	// components without one.
	Licences []string
	// Count is how many components declare them, and Example one of them,
	// "name version".
	Count   int
	Example string
}

// evaluateSources judges a version whose metadata declares d, asking the
// configured sources in turn for the licence when that is nothing: a later
// source never overrides what an earlier one declares, even when that is
// not readable.
func (r *licenceRule) evaluateSources(ctx context.Context, in *Input, d LicenceDeclaration, x grants) (Outcome, error) {
	info, err := in.VersionInfo(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("licence facts: %w", err)
	}
	if info.IsLicenceDocument && in.Stage == StageArtifact {
		return Outcome{Verdict: Allow, Reason: "the POM that states the licence is served whatever it says; the rule judges the version's other files"}, nil
	}
	if d.none() && info.LicenceDocument != nil {
		if r.pom {
			if d, err = info.LicenceDocument(ctx); err != nil {
				return Outcome{}, fmt.Errorf("licence facts: %w", err)
			}
		} else if d.Unknown, err = r.unread(ctx, in); err != nil {
			return Outcome{}, err
		}
	}
	var until time.Time
	if d.Temporary {
		until = in.Now.Add(licenceFactsTTL)
	}
	var sboms, upstream []SBOMLicenceFacts
	if r.sbom && (d.none() || r.components) {
		if digest := info.sha256(); digest != "" {
			all, err := r.sboms.SBOMLicences(ctx, in.Coordinates, digest)
			if err != nil {
				return Outcome{}, fmt.Errorf("licence facts: %w", err)
			}
			for _, s := range all {
				if s.Upstream {
					upstream = append(upstream, s)
				} else {
					sboms = append(sboms, s)
				}
			}
		}
		until = in.Now.Add(licenceFactsTTL)
	}
	own := r.judge(d, x)
	if r.sbom && d.none() {
		if info.sha256() == "" {
			own.reason += ", and its SHA-256 is not known, by which SBOMs are found"
		} else {
			own = r.judgeOwn(sboms, own, x)
		}
	}
	f := own
	if r.components && !own.refused {
		f = r.judgeComponents(in.Coordinates, sboms, own, x)
	}
	out := r.outcome(in.Stage, f, until)
	if out.Verdict == Allow && len(sboms) == 0 && len(upstream) > 0 {
		if f := r.judgeUpstream(in.Coordinates, upstream, d, x); f.refused {
			return r.outcome(in.Stage, f, until), nil
		}
	}
	return out, nil
}

// judgeUpstream judges a version that has no SBOM but those an upstream sent
// along, and whose metadata and POM declare d. Only a refusal means anything.
func (r *licenceRule) judgeUpstream(c coord.Coordinates, sboms []SBOMLicenceFacts, d LicenceDeclaration, x grants) finding {
	var f finding
	if d.none() {
		f = r.judgeOwn(sboms, finding{}, x)
	}
	if r.components && !f.refused {
		f = r.judgeComponents(c, sboms, f, x)
	}
	f.reason += " (the SBOM is one its upstream sent)"
	return f
}

// unread says, for a version whose POM states the licence, that the rule
// does not read it; "" for any other version.
func (r *licenceRule) unread(ctx context.Context, in *Input) (string, error) {
	info, err := in.VersionInfo(ctx)
	if err != nil {
		return "", fmt.Errorf("licence facts: %w", err)
	}
	if info.LicenceDocument == nil {
		return "", nil
	}
	return "the rule does not read POMs: licence.sources does not include " + config.LicenceSourcePOM, nil
}

// sha256 is the artifact's SHA-256, "sha256:<hex>", or "" when it is not
// known.
func (i VersionInfo) sha256() string {
	if strings.HasPrefix(i.ArtifactDigest, "sha256:") {
		return i.ArtifactDigest
	}
	return i.SHA256
}

// judgeOwn judges the version's own licence as its SBOMs state it: all of
// them together, since each is a statement about the same bytes. before is
// what the sources asked earlier found, for the reason.
func (r *licenceRule) judgeOwn(sboms []SBOMLicenceFacts, before finding, x grants) finding {
	if len(sboms) == 0 {
		return finding{reason: before.reason + ", and no SBOM is stored for it", pending: true}
	}
	d := LicenceDeclaration{From: "in its SBOM"}
	for _, s := range sboms {
		for _, l := range s.Own {
			id, err := licence.FromText(l)
			if err != nil {
				id = l
			}
			if !slices.Contains(d.Licences, id) {
				d.Licences = append(d.Licences, id)
			}
		}
	}
	if d.none() {
		return finding{reason: before.reason + ", nor by its SBOM for the package itself", pending: before.pending}
	}
	return r.judge(d, x)
}

// judgeComponents judges every component of sboms and combines the result
// with own, the finding for the version's own licence. A refused component
// refuses the version; one whose licence is unknown leaves the version's
// unknown. A container image has no licence of its own beside its
// components', so for one own is not needed.
func (r *licenceRule) judgeComponents(c coord.Coordinates, sboms []SBOMLicenceFacts, own finding, x grants) finding {
	image := c.Ecosystem == config.FormatOCI
	total := 0
	var refused, unknown tally
	for _, s := range sboms {
		for _, cl := range s.Components {
			total += cl.Count
			d := LicenceDeclaration{}
			for _, l := range cl.Licences {
				id, err := licence.FromText(l)
				if err != nil {
					id = l
				}
				d.Licences = append(d.Licences, id)
			}
			switch f := r.judge(d, x); {
			case f.refused:
				refused.add(cl, strings.Join(cl.Licences, ", "))
			case !f.allowed:
				why := "no licence"
				if len(cl.Licences) > 0 {
					why = strings.Join(cl.Licences, ", ")
				}
				unknown.add(cl, why)
			}
		}
	}
	switch {
	case len(sboms) == 0:
		// own says that no SBOM is stored, unless the licence came from
		// elsewhere.
		if own.allowed {
			return finding{reason: "no SBOM is stored for it, so its components are not known", pending: true}
		}
		return own
	case refused.n > 0:
		return finding{refused: true, reason: fmt.Sprintf("%d of the %d components in its SBOM refused: %s", refused.n, total, refused)}
	case unknown.n > 0:
		return finding{reason: fmt.Sprintf("%d of the %d components in its SBOM: %s", unknown.n, total, unknown)}
	case image && total == 0:
		return finding{reason: "its SBOM lists no components"}
	case !own.allowed && !image:
		return own
	}
	reason := fmt.Sprintf("the licences of all %d components in its SBOM are allowed%s", total, grantNote(x.reasons))
	if own.allowed {
		reason = own.reason + "; " + reason
	}
	return finding{allowed: true, reason: reason}
}

// tally counts components and names the first few of them.
type tally struct {
	n     int
	shown []string
	lists int
}

func (t *tally) add(c ComponentLicences, what string) {
	t.n += c.Count
	t.lists++
	if len(t.shown) == maxReasonComponents {
		return
	}
	s := fmt.Sprintf("%s (%s)", c.Example, clip(what))
	if c.Count > 1 {
		s = fmt.Sprintf("%s and %d more (%s)", c.Example, c.Count-1, clip(what))
	}
	t.shown = append(t.shown, s)
}

func (t tally) String() string {
	s := strings.Join(t.shown, "; ")
	if t.lists > len(t.shown) {
		s += "; and others"
	}
	return s
}

// clip shortens s, declared text of any length, for a reason.
func clip(s string) string {
	const most = 100
	r := []rune(s)
	if len(r) <= most {
		return s
	}
	return string(r[:most]) + "..."
}
