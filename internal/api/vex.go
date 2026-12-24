package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/vex"
)

const (
	// maxVEXFindings is how many findings one VEX document covers, and
	// maxVEXExamined how many are read to find them: a document is built in
	// memory.
	maxVEXFindings = 10000
	maxVEXExamined = 50000
	// maxVEXFixes is how many fixed components one statement names.
	maxVEXFixes = 10
)

// errNothingStated reports a VEX export without a statement.
var errNothingStated = errors.New("no finding there is waived or stated on by a VEX document that counts, so there is nothing to state")

// VEXQuery selects what a VEX document is about.
type VEXQuery struct {
	// Repo is the repository, which is required: a waiver may hold in one and
	// not in another, about the same bytes.
	Repo string
	// Package, when set, is the only package, and Version its only version.
	Package, Version string
	// Format is one of vex's.
	Format string
}

// VEX returns the document that states, of the findings q selects, those that
// are waived and those that a VEX document which counts is about, in q.Format,
// and its media type. It is errNothingStated when there are none.
func (s *Service) VEX(ctx context.Context, id session.Identity, q VEXQuery) ([]byte, string, error) {
	if err := authorizeSome(id); err != nil {
		return nil, "", err
	}
	if q.Repo == "" {
		return nil, "", &InvalidError{Field: "repo", Msg: "is required"}
	}
	if q.Version != "" && q.Package == "" {
		return nil, "", &InvalidError{Field: "version", Msg: "needs a package"}
	}
	if err := oneOf("format", q.Format, []string{vex.FormatOpenVEX, vex.FormatCycloneDX}); err != nil {
		return nil, "", err
	}
	_, byName, err := s.sbomRepositories(ctx, id, q.Repo)
	if err != nil {
		return nil, "", err
	}
	repo := byName[q.Repo].Config
	if repo.Type == config.TypeGroup {
		return nil, "", &InvalidError{Field: "repo", Msg: fmt.Sprintf("%q is a group; export its members, whose waivers may differ", q.Repo)}
	}
	waivers, err := s.liveWaivers(ctx)
	if err != nil {
		return nil, "", err
	}
	trust, err := s.vexTrust(ctx)
	if err != nil {
		return nil, "", err
	}
	b := vexBuilder{id: id, q: q, waivers: waivers, trust: trust, host: s.imageHost(), byKey: map[vexKey]*vexStatement{}}
	for _, f := range b.queries() {
		if err := s.vexScanned(ctx, &b, f); err != nil {
			return nil, "", err
		}
		if eco := repo.OSVEcosystem(); repo.Type == config.TypeProxy && eco != "" && s.cfg.OSV.Enabled && s.cfg.OSV.Vulnerabilities {
			if err := s.vexProxied(ctx, &b, f); err != nil {
				return nil, "", err
			}
		}
	}
	doc := vex.Document{Author: s.vexAuthor(), Time: waivers.now, Statements: b.statements()}
	if len(doc.Statements) == 0 {
		return nil, "", errNothingStated
	}
	return doc.Marshal(cmp.Or(q.Format, vex.FormatOpenVEX))
}

// publicURL is server.base_url without credentials, or nil.
func (s *Service) publicURL() *url.URL {
	u, err := url.Parse(s.cfg.Server.BaseURL)
	if err != nil || u.Host == "" {
		return nil
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimSuffix(u.Path, "/")}
}

// vexAuthor names this server, not who made the waivers: that is in the
// approvals and the audit log.
func (s *Service) vexAuthor() string {
	if u := s.publicURL(); u != nil {
		return "stowhouse at " + u.String()
	}
	return "stowhouse"
}

func (s *Service) imageHost() string {
	if u := s.publicURL(); u != nil {
		return u.Host
	}
	return ""
}

// vexScanned adds the findings of scanned SBOMs that f selects.
func (s *Service) vexScanned(ctx context.Context, b *vexBuilder, f FindingQuery) error {
	for after := (*meta.RepositoryFindingCursor)(nil); ; {
		rows, next, err := s.findings(ctx, b.id, f, reportExportPage, after)
		if err != nil {
			return err
		}
		if next != 0 {
			after = rows[len(rows)-1].Cursor()
		}
		found := make([]vexFinding, len(rows))
		for i, r := range rows {
			c := r.SBOM.Coordinates
			docs, err := b.trust.of(ctx, repoVersion{r.Repo, c})
			if err != nil {
				return err
			}
			found[i] = vexFinding{at: repoVersion{r.Repo, c}, ScanFinding: r.Finding, status: vex.Affected,
				product: vexProduct{purl: vex.PURL(c, b.imageOf(c.Name)), sha256: r.SBOM.ArtifactDigest.Hex()},
				stated:  findingVEX(b.id, docs, r),
				sub:     cmp.Or(r.Finding.PURL, vex.ComponentPURL(r.Finding.Package, r.Finding.Version))}
		}
		if err := s.vexAdd(ctx, b, found); err != nil || next == 0 {
			return err
		}
	}
}

// vexProxied adds the waived vulnerabilities of cached versions that f
// selects.
func (s *Service) vexProxied(ctx context.Context, b *vexBuilder, f FindingQuery) error {
	f.Limit = MaxPageLimit
	for after := (*meta.CachedVersion)(nil); ; {
		page, last, err := s.advisedVersions(ctx, b.id, f, after)
		if err != nil {
			return err
		}
		var found []vexFinding
		for _, v := range page.Versions {
			for _, pf := range v.Findings {
				x := vexFinding{at: repoVersion{v.Repo, v.Coordinates}, ScanFinding: pf.ScanFinding, status: vex.Affected,
					product: vexProduct{purl: vex.PURL(v.Coordinates, b.imageOf(v.Coordinates.Name))}}
				if pf.Undetermined {
					x.status = vex.UnderInvestigation
				}
				found = append(found, x)
			}
		}
		if err := s.vexAdd(ctx, b, found); err != nil || page.Next == 0 {
			return err
		}
		after = last
	}
}

// vexAdd adds those of found that are waived or stated on.
func (s *Service) vexAdd(ctx context.Context, b *vexBuilder, found []vexFinding) error {
	if b.examined += len(found); b.examined > maxVEXExamined {
		return errVEXTooLarge
	}
	var fs []meta.ScanFinding
	named := found[:0]
	for _, f := range found {
		if b.q.Version != "" && f.at.c.Version != b.q.Version {
			continue
		}
		if waived := b.waivers.of(f.at).Names(f.ScanFinding); waived || f.stated != nil {
			named, fs = append(named, f), append(fs, f.ScanFinding)
		}
	}
	if len(named) == 0 {
		return nil
	}
	x, err := s.loadExploits(ctx, fs)
	if err != nil {
		return err
	}
	for _, f := range named {
		w := waiverOf(b.id, b.waivers.of(f.at), f.ScanFinding, x)
		if w == nil && f.stated == nil {
			continue
		}
		if b.added++; b.added > maxVEXFindings {
			return errVEXTooLarge
		}
		// That there is no risk says more than that it was accepted.
		if w == nil || f.stated.Clears() {
			b.addStated(f)
		} else {
			b.addWaived(f, w)
		}
	}
	return nil
}

// errVEXTooLarge refuses a document beyond the bounds.
var errVEXTooLarge = &InvalidError{Field: "package", Msg: "the document would cover too many findings; name a package, or a package and a version"}

// vexFinding is a finding of a version, and what a document says of it.
type vexFinding struct {
	meta.ScanFinding
	at      repoVersion
	status  vex.Status
	product vexProduct
	// stated is what a VEX document that counts says about it, or nil.
	stated *FindingVEX
	// sub is the package URL of the component it is in, or "" for the
	// product itself.
	sub string
}

type vexProduct struct{ purl, sha256 string }

// vexKey is what one statement is about: a vulnerability, by the ID and the
// aliases its source gives it, and why it is stated: a waiver, or what a
// document says.
type vexKey struct {
	id, aliases, why string
	status           vex.Status
}

type vexStatement struct {
	// say is the statement but for its products.
	say vex.Statement
	// waiver is why it is stated, or nil, and fixes what would fix it.
	waiver   *Waiver
	fixes    map[string]bool
	products map[vexProduct]map[string]bool
}

// vexBuilder gathers the statements of a document.
type vexBuilder struct {
	id      session.Identity
	q       VEXQuery
	waivers *liveWaivers
	trust   *vexTrust
	// host is where clients pull images from, or "".
	host            string
	examined, added int
	byKey           map[vexKey]*vexStatement
}

// imageOf returns where clients pull the image name from, or "".
func (b *vexBuilder) imageOf(name string) string {
	if b.host == "" {
		return ""
	}
	return b.host + "/" + b.q.Repo + "/" + name
}

// queries returns the findings to read: those of each advisory waived there,
// in the one package its waivers name, if it is one. Where VEX documents count
// it is all, for any may be stated on.
func (b *vexBuilder) queries() []FindingQuery {
	if len(b.trust.byRepo[b.q.Repo]) > 0 {
		return []FindingQuery{{Repo: b.q.Repo, Package: b.q.Package}}
	}
	packages := map[string]string{} // by advisory
	for _, a := range b.waivers.approvals {
		if a.Repo != policy.AllRepos && a.Repo != b.q.Repo {
			continue
		}
		pkg := a.Package
		if strings.ContainsAny(pkg, `*?[\`) {
			pkg = ""
		}
		k := strings.ToLower(a.Advisory)
		if p, seen := packages[k]; seen && p != pkg {
			pkg = ""
		}
		packages[k] = pkg
	}
	out := make([]FindingQuery, 0, len(packages))
	for _, k := range slices.Sorted(maps.Keys(packages)) {
		out = append(out, FindingQuery{Repo: b.q.Repo, Advisory: k, Package: cmp.Or(b.q.Package, packages[k])})
	}
	return out
}

// addWaived states the finding f, accepted under w.
func (b *vexBuilder) addWaived(f vexFinding, w *Waiver) {
	say := vex.Statement{Status: f.status}
	if f.status == vex.UnderInvestigation {
		say.Notes = "The vulnerability records do not say whether this version is affected"
	}
	st := b.add(f, "waiver "+w.ID, say)
	st.waiver = w
	if f.Fixable() {
		st.fixes[f.Package+" "+strings.Join(f.FixedVersions, " or ")] = true
	}
}

// addStated repeats what a VEX document says about f.
func (b *vexBuilder) addStated(f vexFinding) {
	v := f.stated
	say := vex.Statement{Status: vex.Status(v.Status), Timestamp: v.At, Notes: "Stated by the VEX document " + v.DocumentDigest}
	switch say.Status {
	case vex.Affected:
		say.Action = cmp.Or(v.Detail, "None is stated")
	case vex.NotAffected:
		say.Impact = v.Detail
		if say.Justification = vex.Justification(v.Justification); say.Justification == "" {
			say.Impact = cmp.Or(strings.TrimSpace(v.Justification+" "+v.Detail), "No justification is stated")
		}
	default:
		say.Notes = strings.TrimSpace(v.Detail + " " + say.Notes)
	}
	b.add(f, fmt.Sprintf("vex %d\n%s\n%s", v.DocumentID, v.Justification, v.Detail), say)
}

// add states the finding f as say does, and returns the statement.
func (b *vexBuilder) add(f vexFinding, why string, say vex.Statement) *vexStatement {
	aliases := slices.DeleteFunc(slices.Clone(f.Aliases), func(a string) bool { return a == f.ID })
	slices.Sort(aliases)
	aliases = slices.Compact(aliases)
	k := vexKey{f.ID, strings.Join(aliases, "\n"), why, say.Status}
	st := b.byKey[k]
	if st == nil {
		say.Vulnerability, say.Aliases = f.ID, aliases
		st = &vexStatement{say: say, fixes: map[string]bool{}, products: map[vexProduct]map[string]bool{}}
		b.byKey[k] = st
	}
	subs := st.products[f.product]
	if subs == nil {
		subs = map[string]bool{}
		st.products[f.product] = subs
	}
	if f.sub != "" && f.sub != f.product.purl {
		subs[f.sub] = true
	}
	return st
}

// statements returns the statements, in an order that depends on nothing but
// what they say.
func (b *vexBuilder) statements() []vex.Statement {
	keys := slices.SortedFunc(maps.Keys(b.byKey), func(x, y vexKey) int {
		return cmp.Or(cmp.Compare(x.id, y.id), cmp.Compare(x.why, y.why), cmp.Compare(x.status, y.status), cmp.Compare(x.aliases, y.aliases))
	})
	out := make([]vex.Statement, len(keys))
	for i, k := range keys {
		st := b.byKey[k]
		s := st.say
		if st.waiver != nil {
			s.Action = vexAction(st)
		}
		for _, p := range slices.SortedFunc(maps.Keys(st.products), func(x, y vexProduct) int {
			return cmp.Or(cmp.Compare(x.purl, y.purl), cmp.Compare(x.sha256, y.sha256))
		}) {
			s.Products = append(s.Products, vex.Product{PURL: p.purl, SHA256: p.sha256, Subcomponents: slices.Sorted(maps.Keys(st.products[p]))})
		}
		out[i] = s
	}
	return out
}

// vexAction says what was decided about the findings of st, which are waived,
// and what would fix them.
func vexAction(st *vexStatement) string {
	t := fmt.Sprintf("Risk accepted until %s (waiver %s)", st.waiver.Expires.UTC().Format(time.RFC3339), st.waiver.ID)
	if st.waiver.Reason != "" {
		t += ": " + st.waiver.Reason
	}
	fixes := slices.Sorted(maps.Keys(st.fixes))
	if len(fixes) == 0 {
		return t
	}
	more := ""
	if n := len(fixes) - maxVEXFixes; n > 0 {
		fixes, more = fixes[:maxVEXFixes], fmt.Sprintf(" and %d more", n)
	}
	return t + ". Fixed in " + strings.Join(fixes, ", ") + more
}

// exportVEX answers GET /api/v1/vulnerabilities.vex.
func (h *Handler) exportVEX(w http.ResponseWriter, r *http.Request, id session.Identity) {
	select {
	case h.reportExports <- struct{}{}:
		defer func() { <-h.reportExports }()
	default:
		w.Header().Set("Retry-After", "30")
		writeError(w, Problem{Status: http.StatusTooManyRequests, Message: "too many exports of licences and findings are running; try again later", Code: CodeBusy})
		return
	}
	q := r.URL.Query()
	vq := VEXQuery{Repo: q.Get("repo"), Package: q.Get("package"), Version: q.Get("version"), Format: cmp.Or(q.Get("format"), vex.FormatOpenVEX)}
	body, mediaType, err := h.svc.VEX(r.Context(), id, vq)
	if errors.Is(err, errNothingStated) {
		writeError(w, Problem{Status: http.StatusNotFound, Message: err.Error(), Code: CodeNotFound})
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", mediaType)
	w.Header().Set("Content-Disposition", `attachment; filename="stowhouse-vex.`+vq.Format+`.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
