package api

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/ansible"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/cargo"
	"github.com/stowhouse/stowhouse/internal/format/composer"
	"github.com/stowhouse/stowhouse/internal/format/conan"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/cran"
	"github.com/stowhouse/stowhouse/internal/format/helm"
	hexfmt "github.com/stowhouse/stowhouse/internal/format/hex"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/format/rpm"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/licence"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Statuses of a licence in the report (ADR 0089).
const (
	// LicenceRecognised: what is declared is an SPDX licence expression.
	LicenceRecognised = "recognised"
	// LicenceUnrecognised: something is declared, and it is not, or not
	// all of it. The licence rule calls such a licence unknown.
	LicenceUnrecognised = "unrecognised"
	// LicenceNone: nothing is declared.
	LicenceNone = "none"
	// LicenceUnrecorded: a version cached before its licences were
	// recorded, or in a way that does not read them. They are at its next
	// download.
	LicenceUnrecorded = "unrecorded"
)

// LicenceStatuses are the statuses in the order the report lists them.
var LicenceStatuses = []string{LicenceRecognised, LicenceUnrecognised, LicenceNone, LicenceUnrecorded}

// Sources of a licence in the report.
const (
	// LicenceDeclared: a stored or cached version declares it itself.
	LicenceDeclared = "declared"
	// LicenceSBOM: the SBOM of a stored version gives it for a component.
	LicenceSBOM = "sbom"
)

// LicenceSources are the sources.
var LicenceSources = []string{LicenceDeclared, LicenceSBOM}

const (
	// maxLicenceLabel is the longest Licence.Name in bytes, but for what
	// marks one as cut.
	maxLicenceLabel = 256
	// maxLicenceCursorBytes is the longest cursor taken.
	maxLicenceCursorBytes = 32 << 10
)

// LicenceQuery selects licences, or what has them, across repositories.
type LicenceQuery struct {
	// Repo, when set, lists only that repository; a group lists its
	// members.
	Repo string
	// Licence, when set, is a whole Licence.Name; an SPDX expression in
	// any spelling of it.
	Licence string
	// Identifier, when set, is one SPDX licence identifier, for every
	// expression that names it.
	Identifier string
	// Status is one of LicenceStatuses, and Source of LicenceSources.
	Status, Source string
	// Package and Version, when set, are those of a stored or cached
	// version, exactly; only Licensed takes them.
	Package, Version string
	// After is the Next of the page before, of the same query.
	After string
	// Limit is the page size, 0 meaning DefaultPageLimit.
	Limit int
}

// Licence is a declared licence as the report names it.
type Licence struct {
	// Name is the SPDX expression in its normal form, or what is declared
	// instead, cut when it is long; "" when the status is none or
	// unrecorded.
	Name   string
	Status string
	// Identifiers are the SPDX licences an expression names, each with its
	// exception, also those of the expressions among other declarations.
	Identifiers []string

	parsed []licence.Licence
}

// LicencePolicy is what the licence rules of a repository make of a
// download of a version with a licence, those rules alone.
type LicencePolicy struct {
	// Outcome is policy.LicenceAllowed or policy.LicenceRefused.
	Outcome string
	// Rule is the first rule that refuses; "" when allowed.
	Rule string
	// DryRun is whether the refusal is only recorded.
	DryRun bool
	// Exceptions is whether a rule has exceptions for packages by name,
	// which a LicenceCount does not take into account.
	Exceptions bool
}

// LicenceCount is how much of one repository has one licence.
type LicenceCount struct {
	Repo, Format string
	Licence
	// Versions is how many stored or cached versions declare it, and
	// Components how many components of the SBOMs of what the repository
	// holds have it, a component once in each SBOM.
	Versions, Components int64
	// Policy is for the versions; nil without a licence rule, without
	// versions, and when the report does not know what the rule would read,
	// or the rule judges by SBOMs (ADR 0090).
	Policy *LicencePolicy
}

// LicencePage is one page of licences, by status, name and repository.
type LicencePage struct {
	Licences []LicenceCount
	// Next is the After of the next page, or "" on the last one.
	Next string
}

// Licensed is a version, or a component of an SBOM, with its licence.
type Licensed struct {
	Repo, Format, Package, Version string
	// Source is LicenceDeclared for the version itself, and LicenceSBOM
	// for Component, which its SBOM lists.
	Source string
	Licence
	// Declared is what is declared, as stored; nil when it is not known.
	Declared []string
	// Component, File and SBOMID are set for LicenceSBOM.
	Component meta.SBOMComponent
	File      string
	SBOMID    int64
	// Policy is as in LicenceCount, exceptions included.
	Policy *LicencePolicy
}

// LicensedPage is one page of Licensed: the versions by repository, name
// and version, then the components, those of the newest SBOM first.
type LicensedPage struct {
	Items []Licensed
	Next  string
}

// readLicence names what is declared; declared nil is what is not known.
func readLicence(declared []string) Licence {
	if declared == nil {
		return Licence{Status: LicenceUnrecorded, Identifiers: []string{}}
	}
	l := Licence{Status: LicenceNone, Identifiers: []string{}}
	read := licence.ReadDeclared(declared)
	if len(read.Exprs) > 0 {
		e := read.Expr().Normalize()
		l.Name, l.Status, l.parsed = e.String(), LicenceRecognised, e.Licences()
		for _, x := range l.parsed {
			l.Identifiers = append(l.Identifiers, x.String())
		}
		slices.Sort(l.Identifiers)
		l.Identifiers = slices.Compact(l.Identifiers)
	}
	if len(read.Invalid) > 0 {
		l.Name, l.Status = declared[0], LicenceUnrecognised
		if len(declared) > 1 {
			// The order says nothing: all of them apply.
			quoted := make([]string, len(declared))
			for i, d := range declared {
				quoted[i] = strconv.Quote(d)
			}
			slices.Sort(quoted)
			l.Name = strings.Join(slices.Compact(quoted), ", ")
		}
	}
	l.Name = licenceLabel(l.Name)
	return l
}

// licenceLabel cuts a long name, and tells it from others that start the
// same.
func licenceLabel(s string) string {
	if len(s) <= maxLicenceLabel {
		return s
	}
	n := maxLicenceLabel
	for !utf8.RuneStart(s[n]) {
		n--
	}
	sum := sha256.Sum256([]byte(s))
	return s[:n] + "… (sha256 " + hex.EncodeToString(sum[:8]) + ")"
}

// oversizedDeclaration stands for a stored declaration too long to read.
const oversizedDeclaration = "(a licence declaration too long for the report)"

// storedLicences reads the declared licences in a hosted version's
// metadata, by ecosystem: meta.LicenceEcosystems.
var storedLicences = map[string]func(metadata []byte) []string{
	config.FormatNPM: npm.StoredLicences, config.FormatPyPI: pypi.StoredLicences, config.FormatCargo: cargo.StoredLicences,
	config.FormatRPM: rpm.StoredLicences, config.FormatHelm: helm.StoredLicences, config.FormatNuGet: nuget.StoredLicences,
	config.FormatConda:    conda.StoredLicences,
	config.FormatRubyGems: rubygems.StoredLicences,
	config.FormatComposer: composer.StoredLicences,
	config.FormatConan:    conan.StoredLicences,
	config.FormatAPK:      apk.StoredLicences,
	config.FormatAnsible:  ansible.StoredLicences,
	config.FormatCRAN:     cran.StoredLicences,
	config.FormatHex:      hexfmt.StoredLicences,
}

// declaredBy returns the licences d declares, nil when they are not known,
// and whether they are what the licence rule reads.
func declaredBy(ecosystem string, d meta.Declaration) (licences []string, exact bool) {
	switch {
	case d.Oversized:
		return []string{oversizedDeclaration}, false
	case d.Metadata != nil:
		read, ok := storedLicences[ecosystem]
		if !ok {
			return nil, false
		}
		return append([]string{}, read(d.Metadata)...), true
	}
	return d.Licences, d.Licences != nil
}

// licenceFilter is LicenceQuery's filters, parsed.
type licenceFilter struct {
	repo, name, text, status, source string
	identifier                       *licence.Licence
}

// any reports whether it takes every licence.
func (f licenceFilter) any() bool { return f.name == "" && f.status == "" && f.identifier == nil }

func (f licenceFilter) takes(l Licence) bool {
	return (f.name == "" || l.Name == f.name || l.Name == f.text) && (f.status == "" || l.Status == f.status) &&
		(f.identifier == nil || slices.ContainsFunc(l.parsed, f.identifier.Covers))
}

// filter checks q, but for its After and Limit.
func (q LicenceQuery) filter() (licenceFilter, error) {
	f := licenceFilter{repo: q.Repo, name: q.Licence, text: q.Licence, status: q.Status, source: q.Source}
	if err := cmp.Or(oneOf("status", q.Status, LicenceStatuses), oneOf("source", q.Source, LicenceSources)); err != nil {
		return f, err
	}
	for field, v := range map[string]string{"licence": q.Licence, "identifier": q.Identifier} {
		if len(v) > meta.MaxDeclaredLicenceBytes {
			return f, &InvalidError{Field: field, Msg: fmt.Sprintf("must be at most %d bytes", meta.MaxDeclaredLicenceBytes)}
		}
	}
	if e, err := licence.Parse(q.Licence); err == nil {
		f.name = licenceLabel(e.Normalize().String())
	}
	if q.Identifier != "" {
		l, err := licence.ParseLicence(q.Identifier)
		if err != nil {
			return f, &InvalidError{Field: "identifier", Msg: "must be one SPDX licence identifier: " + err.Error()}
		}
		f.identifier = &l
	}
	return f, nil
}

// licenceGate is one licence rule.
type licenceGate struct {
	name   string
	dryRun bool
	policy.LicenceGate
	// rule is the rule, and dockerHub whether the repository is a proxy of
	// Docker Hub, for the packages it is limited to.
	rule      config.Rule
	dockerHub bool
}

// gatesFor returns those of gates whose rules judge the package name.
func gatesFor(gates []licenceGate, ecosystem, name string) []licenceGate {
	var out []licenceGate
	for _, g := range gates {
		if policy.RuleCovers(g.rule, g.dockerHub, ecosystem, name) {
			out = append(out, g)
		}
	}
	return out
}

// licenceGates returns the licence rules that judge the downloads of each of
// repos, by its name.
func (s *Service) licenceGates(ctx context.Context, repos []meta.SBOMRepo, byName map[string]admin.Repository) (map[string][]licenceGate, error) {
	rules, err := s.admin.ListRuleConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: licences: %w", err)
	}
	gates := map[string]licenceGate{}
	for _, r := range rules {
		if _, seen := gates[r.Name]; seen || r.Config.Type != config.RuleLicence || !r.Config.JudgesAt(config.RuleStageDownload) {
			continue
		}
		// A stored rule that no longer validates refuses nothing here.
		if g, err := policy.NewLicenceGate(r.Config); err == nil {
			gates[r.Name] = licenceGate{name: r.Name, dryRun: r.Config.DryRun, LicenceGate: g, rule: r.Config}
		}
	}
	out := map[string][]licenceGate{}
	for _, r := range repos {
		for _, name := range byName[r.Name].Config.Policy {
			if g, ok := gates[name]; ok {
				g.dryRun = g.dryRun || byName[r.Name].DryRun
				g.dockerHub = byName[r.Name].Config.DockerHubProxy()
				out[r.Name] = append(out[r.Name], g)
			}
		}
	}
	return out, nil
}

// judgeLicence asks gates about a version of the package name, or, with
// "", of one no exception is for, nor a rule for some packages only. A refusal that is enforced comes before
// one that is not. It is nil too when a gate leaves the answer to SBOMs and
// no other refuses.
func judgeLicence(gates []licenceGate, name string, declared []string) *LicencePolicy {
	if len(gates) == 0 {
		return nil
	}
	p, undecided := &LicencePolicy{Outcome: policy.LicenceAllowed}, false
	for _, g := range gates {
		p.Exceptions = p.Exceptions || g.Exceptions()
		if name == "" && len(g.rule.Packages) > 0 {
			p.Exceptions = true
			continue
		}
		outcome := g.Judge(name, declared)
		undecided = undecided || outcome == policy.LicenceUndecided
		if outcome == policy.LicenceRefused && (p.Outcome == policy.LicenceAllowed || p.DryRun && !g.dryRun) {
			p.Outcome, p.Rule, p.DryRun = policy.LicenceRefused, g.name, g.dryRun
		}
	}
	if undecided && (p.Outcome == policy.LicenceAllowed || p.DryRun) {
		return nil
	}
	return p
}

const (
	// maxLicenceReads is how many pages of the report a replica reads at
	// once, beside the exports: each may take a database connection, which
	// downloads need too, for seconds. licenceReadWait is how long one more
	// waits for its turn.
	maxLicenceReads = 3
	licenceReadWait = 5 * time.Second
)

// ErrReportBusy is wrapped by the error of a page of the licence report
// that did not get its turn.
var ErrReportBusy = errors.New("too many licence reports are being read; try again in a moment")

// licenceTurn waits for the turn to read a page of the report. The caller
// calls done when it has it.
func (s *Service) licenceTurn(ctx context.Context) (done func(), err error) {
	t := time.NewTimer(licenceReadWait)
	defer t.Stop()
	select {
	case s.licenceReads <- struct{}{}:
		return func() { <-s.licenceReads }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("api: licences: %w", ctx.Err())
	case <-t.C:
		return nil, ErrReportBusy
	}
}

// licenceError is the answer to an error of the store's licence report.
func licenceError(err error) error {
	switch {
	case errors.Is(err, meta.ErrLicenceReportTimeout):
		return &InvalidError{Field: "repo", Msg: "the report took too long and was given up; ask for one repository, or one source"}
	case errors.Is(err, meta.ErrTooManyLicences):
		return &InvalidError{Field: "repo", Msg: fmt.Sprintf("the repositories declare more than %d different licences, or too much text; ask for one repository", meta.MaxLicenceGroups)}
	}
	return fmt.Errorf("api: licences: %w", err)
}

// licenceCounts returns every licence q selects, in the order of
// LicencePage.
func (s *Service) licenceCounts(ctx context.Context, id session.Identity, f licenceFilter) ([]LicenceCount, error) {
	repos, byName, err := s.sbomRepositories(ctx, id, f.repo)
	if err != nil {
		return nil, err
	}
	groups, err := s.store.ListLicenceGroups(ctx, repos)
	if err != nil {
		return nil, licenceError(err)
	}
	gates, err := s.licenceGates(ctx, repos, byName)
	if err != nil {
		return nil, err
	}
	type key struct{ repo, status, name string }
	at := map[key]int{}
	out := []LicenceCount{}
	for _, g := range groups {
		if f.source != "" && g.SBOM != (f.source == LicenceSBOM) {
			continue
		}
		declared, exact := declaredBy(g.Ecosystem, g.Declaration)
		l := readLicence(declared)
		if !f.takes(l) {
			continue
		}
		k := key{g.Repo, l.Status, l.Name}
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, LicenceCount{Repo: g.Repo, Format: g.Ecosystem, Licence: l})
		}
		c := &out[i]
		if g.SBOM {
			c.Components += g.Count
			continue
		}
		c.Versions += g.Count
		if !exact {
			continue
		}
		// Two declarations of one name are the same to a rule, but for
		// texts made to look like others: then the refusal is said.
		if p := judgeLicence(gates[g.Repo], "", declared); c.Policy == nil || p != nil && p.Outcome == policy.LicenceRefused {
			c.Policy = p
		}
	}
	slices.SortFunc(out, compareLicenceCounts)
	return out, nil
}

func compareLicenceCounts(a, b LicenceCount) int {
	return cmp.Or(cmp.Compare(slices.Index(LicenceStatuses, a.Status), slices.Index(LicenceStatuses, b.Status)),
		strings.Compare(a.Name, b.Name), strings.Compare(a.Repo, b.Repo))
}

// Licences returns a page of the licences declared in the repositories id
// may read, each once for each repository, with how many versions and SBOM
// components have it (ADR 0089). It reads what is declared, not the files.
// The counts are of all the repositories hold when it is asked; nothing
// tells of a repository id may not read.
func (s *Service) Licences(ctx context.Context, id session.Identity, q LicenceQuery) (LicencePage, error) {
	if err := authorizeSome(id); err != nil {
		return LicencePage{}, err
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return LicencePage{}, err
	}
	f, err := q.filter()
	if err != nil {
		return LicencePage{}, err
	}
	var after licenceCursor
	if q.After != "" {
		if err := decodeLicenceCursor(q.After, &after); err != nil {
			return LicencePage{}, err
		}
		if !slices.Contains(LicenceStatuses, after.Status) {
			return LicencePage{}, errLicenceCursor
		}
	}
	done, err := s.licenceTurn(ctx)
	if err != nil {
		return LicencePage{}, err
	}
	defer done()
	rows, err := s.licenceCounts(ctx, id, f)
	if err != nil {
		return LicencePage{}, err
	}
	if q.After != "" {
		last := LicenceCount{Repo: after.Repo, Licence: Licence{Name: after.Name, Status: after.Status}}
		rows = slices.DeleteFunc(rows, func(c LicenceCount) bool { return compareLicenceCounts(c, last) <= 0 })
	}
	page := LicencePage{Licences: rows}
	if len(rows) > limit {
		page.Licences = rows[:limit]
		last := rows[limit-1]
		page.Next = encodeLicenceCursor(licenceCursor{Status: last.Status, Name: last.Name, Repo: last.Repo})
	}
	return page, nil
}

// ExportLicences passes every licence q selects to page. q's After and
// Limit are not used.
func (s *Service) ExportLicences(ctx context.Context, id session.Identity, q LicenceQuery, page func([]LicenceCount) error) error {
	if err := authorizeSome(id); err != nil {
		return err
	}
	f, err := q.filter()
	if err != nil {
		return err
	}
	rows, err := s.licenceCounts(ctx, id, f)
	if err != nil {
		return err
	}
	for len(rows) > reportExportPage {
		if err := page(rows[:reportExportPage]); err != nil {
			return err
		}
		rows = rows[reportExportPage:]
	}
	return page(rows)
}

// licenceCursor is a Next decoded. It holds nothing the page does not
// show.
type licenceCursor struct {
	Status string `json:"s,omitempty"`
	Name   string `json:"n,omitempty"`
	Repo   string `json:"r"`
	// Of LicensedPage: a version, or else a component.
	Version string `json:"v,omitempty"`
	SBOMID  int64  `json:"i,omitempty"`
	Ordinal int    `json:"o,omitempty"`
}

var errLicenceCursor = &InvalidError{Field: "after", Msg: "is not the next of a page of this report"}

func encodeLicenceCursor(c licenceCursor) string {
	b, _ := json.Marshal(c) // Texts and numbers.
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeLicenceCursor(s string, c *licenceCursor) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if len(s) > maxLicenceCursorBytes || err != nil || json.Unmarshal(b, c) != nil || c.Repo == "" {
		return errLicenceCursor
	}
	return nil
}

// licenceSelection is what a query lists, worked out once for all pages of
// an export: which declarations have the licence.
type licenceSelection struct {
	// all is whether no filter applies, and the keys are not set.
	all                  bool
	versions, components []meta.LicenceKey
}

func (s *Service) selectLicences(ctx context.Context, repos []meta.SBOMRepo, f licenceFilter) (licenceSelection, error) {
	if f.any() {
		return licenceSelection{all: true}, nil
	}
	groups, err := s.store.ListLicenceGroups(ctx, repos)
	if err != nil {
		return licenceSelection{}, licenceError(err)
	}
	// Not nil: that would be everything.
	sel := licenceSelection{versions: []meta.LicenceKey{}, components: []meta.LicenceKey{}}
	for _, g := range groups {
		declared, _ := declaredBy(g.Ecosystem, g.Declaration)
		switch {
		case !f.takes(readLicence(declared)):
		case g.SBOM:
			sel.components = append(sel.components, g.LicenceKey)
		default:
			sel.versions = append(sel.versions, g.LicenceKey)
		}
	}
	return sel, nil
}

// Licensed returns a page of the versions and SBOM components with the
// licences q selects, of the repositories id may read; without a filter,
// of all of them. A component of an SBOM whose bytes several repositories
// hold is listed once for each.
func (s *Service) Licensed(ctx context.Context, id session.Identity, q LicenceQuery) (LicensedPage, error) {
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return LicensedPage{}, err
	}
	var after *licenceCursor
	if q.After != "" {
		after = &licenceCursor{}
		if err := decodeLicenceCursor(q.After, after); err != nil {
			return LicensedPage{}, err
		}
	}
	done, err := s.licenceTurn(ctx)
	if err != nil {
		return LicensedPage{}, err
	}
	defer done()
	var sel *licenceSelection
	items, next, err := s.licensed(ctx, id, q, limit, after, &sel)
	if err != nil {
		return LicensedPage{}, err
	}
	page := LicensedPage{Items: items}
	if next != nil {
		page.Next = encodeLicenceCursor(*next)
	}
	return page, nil
}

// ExportLicensed passes everything q selects to page, as Licensed lists
// it, in slices of bounded length. q's After and Limit are not used. It
// holds no transaction open: what comes or goes meanwhile may be in it or
// not.
func (s *Service) ExportLicensed(ctx context.Context, id session.Identity, q LicenceQuery, page func([]Licensed) error) error {
	var after *licenceCursor
	var sel *licenceSelection
	for {
		items, next, err := s.licensed(ctx, id, q, reportExportPage, after, &sel)
		if err != nil {
			return err
		}
		if err := page(items); err != nil || next == nil {
			return err
		}
		after = next
	}
}

// licensed reads one page of at most limit items after after, and where
// the next one starts, nil on the last. *sel is worked out when it is nil.
func (s *Service) licensed(ctx context.Context, id session.Identity, q LicenceQuery, limit int, after *licenceCursor, sel **licenceSelection) ([]Licensed, *licenceCursor, error) {
	if err := authorizeSome(id); err != nil {
		return nil, nil, err
	}
	f, err := q.filter()
	if err != nil {
		return nil, nil, err
	}
	for field, v := range map[string]string{"package": q.Package, "version": q.Version} {
		if len(v) > meta.MaxScanStringBytes {
			return nil, nil, &InvalidError{Field: field, Msg: fmt.Sprintf("must be at most %d bytes", meta.MaxScanStringBytes)}
		}
	}
	repos, byName, err := s.sbomRepositories(ctx, id, q.Repo)
	if err != nil {
		return nil, nil, err
	}
	if *sel == nil {
		x, err := s.selectLicences(ctx, repos, f)
		if err != nil {
			return nil, nil, err
		}
		*sel = &x
	}
	gates, err := s.licenceGates(ctx, repos, byName)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) ([]Licensed, *licenceCursor, error) {
		if errors.Is(err, meta.ErrInvalid) && after != nil {
			// Text in the cursor no column can hold.
			return nil, nil, errLicenceCursor
		}
		return nil, nil, licenceError(err)
	}
	items, cursors := []Licensed{}, []licenceCursor{}
	if q.Source != LicenceSBOM && (after == nil || after.SBOMID == 0) {
		vf := meta.LicensedVersionFilter{Repos: repos, Keys: (*sel).versions, Name: q.Package, Version: q.Version, Limit: limit + 1}
		if after != nil {
			vf.After = &meta.LicensedVersionCursor{Repo: after.Repo, Name: after.Name, Version: after.Version}
		}
		rows, err := s.store.ListLicensedVersions(ctx, vf)
		if err != nil {
			return fail(err)
		}
		for _, v := range rows {
			declared, exact := declaredBy(v.Ecosystem, v.Declaration)
			it := Licensed{Repo: v.Repo, Format: v.Ecosystem, Package: v.Name, Version: v.Version, Source: LicenceDeclared,
				Licence: readLicence(declared), Declared: declared}
			if exact {
				it.Policy = judgeLicence(gatesFor(gates[v.Repo], v.Ecosystem, v.Name), v.Name, declared)
			}
			items, cursors = append(items, it), append(cursors, licenceCursor{Repo: v.Repo, Name: v.Name, Version: v.Version})
		}
	}
	if q.Source != LicenceDeclared && len(items) <= limit {
		cf := meta.LicensedComponentFilter{Repos: repos, Keys: (*sel).components, Name: q.Package, Version: q.Version, Limit: limit + 1 - len(items)}
		if after != nil && after.SBOMID != 0 {
			cf.After = &meta.LicensedComponentCursor{SBOMID: after.SBOMID, Ordinal: after.Ordinal, Repo: after.Repo}
		}
		rows, err := s.store.ListLicensedComponents(ctx, cf)
		if err != nil {
			return fail(err)
		}
		for _, c := range rows {
			declared := append([]string{}, c.Component.Licences...)
			items = append(items, Licensed{Repo: c.Repo, Format: c.Coordinates.Ecosystem, Package: c.Coordinates.Name, Version: c.Coordinates.Version,
				Source: LicenceSBOM, Licence: readLicence(declared), Declared: declared, Component: c.Component, File: c.Path, SBOMID: c.ID})
			cursors = append(cursors, licenceCursor{Repo: c.Repo, SBOMID: c.ID, Ordinal: c.Ordinal})
		}
	}
	if len(items) <= limit {
		return items, nil, nil
	}
	return items[:limit], &cursors[limit-1], nil
}

// ParseLicenceQuery reads a licence query from query parameters.
func ParseLicenceQuery(q url.Values) (LicenceQuery, error) {
	limit, err := queryInt(q, "limit")
	if err == nil && (limit > MaxPageLimit || limit == 0 && q.Has("limit")) {
		err = &InvalidError{Field: "limit", Msg: fmt.Sprintf("must be between 1 and %d", MaxPageLimit)}
	}
	if err != nil {
		return LicenceQuery{}, err
	}
	return LicenceQuery{Repo: q.Get("repo"), Licence: q.Get("licence"), Identifier: strings.TrimSpace(q.Get("identifier")), Status: q.Get("status"),
		Source: q.Get("source"), After: q.Get("after"), Limit: clampInt(limit, MaxPageLimit)}, nil
}

// licencePolicyJSON is what the repository's licence rules make of it.
type licencePolicyJSON struct {
	Outcome    string `json:"outcome"`
	Rule       string `json:"rule,omitempty"`
	DryRun     bool   `json:"dry_run,omitempty"`
	Exceptions bool   `json:"exceptions,omitempty"`
}

func toLicencePolicyJSON(p *LicencePolicy) *licencePolicyJSON {
	if p == nil {
		return nil
	}
	j := licencePolicyJSON(*p)
	return &j
}

// licenceJSON is one licence in one repository.
type licenceJSON struct {
	Repository  string             `json:"repository"`
	Format      string             `json:"format"`
	Licence     string             `json:"licence"`
	Status      string             `json:"status"`
	Identifiers []string           `json:"identifiers"`
	Versions    int64              `json:"versions"`
	Components  int64              `json:"components"`
	Policy      *licencePolicyJSON `json:"policy,omitempty"`
}

// licencesPageJSON is one page of the licences.
type licencesPageJSON struct {
	Licences []licenceJSON `json:"licences"`
	Next     string        `json:"next,omitempty"`
}

// licensedJSON is one version or SBOM component with its licence.
type licensedJSON struct {
	Repository  string             `json:"repository"`
	Format      string             `json:"format"`
	Package     string             `json:"package"`
	Version     string             `json:"version"`
	Source      string             `json:"source"`
	Licence     string             `json:"licence"`
	Status      string             `json:"status"`
	Identifiers []string           `json:"identifiers"`
	Declared    []string           `json:"declared"`
	Component   *componentJSON     `json:"component,omitempty"`
	File        string             `json:"file,omitempty"`
	SBOMID      int64              `json:"sbom_id,omitempty"`
	Policy      *licencePolicyJSON `json:"policy,omitempty"`
}

// licensedPageJSON is one page of what has the licences.
type licensedPageJSON struct {
	Components []licensedJSON `json:"components"`
	Next       string         `json:"next,omitempty"`
}

// The columns of the exports.
var (
	licenceCSVHeader = []string{"repository", "format", "licence", "status", "identifiers", "versions", "components", "policy", "policy_rule",
		"policy_dry_run"}
	licensedCSVHeader = []string{"repository", "format", "package", "version", "source", "component", "component_version", "component_purl",
		"licence", "status", "identifiers", "declared", "file", "sbom_id", "policy", "policy_rule", "policy_dry_run"}
)

func policyCells(p *LicencePolicy) []string {
	if p == nil {
		return []string{"", "", ""}
	}
	return []string{p.Outcome, csvText(p.Rule), strconv.FormatBool(p.DryRun)}
}

// licenceQuery reads the query of a request, and whether it is for CSV.
func licenceQuery(r *http.Request) (LicenceQuery, bool, error) {
	q, err := ParseLicenceQuery(r.URL.Query())
	if err != nil {
		return q, false, err
	}
	asCSV, err := csvFormat(r.URL.Query(), "limit", "after")
	return q, asCSV, err
}

// listLicences answers GET /api/v1/licences.
func (h *Handler) listLicences(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q, asCSV, err := licenceQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if asCSV {
		h.exportCSV(w, r, h.reportCSV("licences", licenceCSVHeader), func(page func([][]string) error) error {
			return h.svc.ExportLicences(r.Context(), id, q, func(counts []LicenceCount) error {
				rows := make([][]string, len(counts))
				for i, c := range counts {
					rows[i] = append([]string{csvText(c.Repo), csvText(c.Format), csvText(c.Name), c.Status, csvList(c.Identifiers),
						strconv.FormatInt(c.Versions, 10), strconv.FormatInt(c.Components, 10)}, policyCells(c.Policy)...)
				}
				return page(rows)
			})
		})
		return
	}
	page, err := h.svc.Licences(r.Context(), id, q)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := licencesPageJSON{Licences: make([]licenceJSON, len(page.Licences)), Next: page.Next}
	for i, c := range page.Licences {
		out.Licences[i] = licenceJSON{Repository: c.Repo, Format: c.Format, Licence: c.Name, Status: c.Status, Identifiers: c.Identifiers,
			Versions: c.Versions, Components: c.Components, Policy: toLicencePolicyJSON(c.Policy)}
	}
	writeJSON(w, http.StatusOK, out)
}

// listLicensed answers GET /api/v1/licences/components.
func (h *Handler) listLicensed(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q, asCSV, err := licenceQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	q.Package, q.Version = r.URL.Query().Get("package"), r.URL.Query().Get("version")
	if asCSV {
		h.exportCSV(w, r, h.reportCSV("licence-components", licensedCSVHeader), func(page func([][]string) error) error {
			return h.svc.ExportLicensed(r.Context(), id, q, func(items []Licensed) error {
				rows := make([][]string, len(items))
				for i, it := range items {
					sbomID := ""
					if it.SBOMID != 0 {
						sbomID = strconv.FormatInt(it.SBOMID, 10)
					}
					c := it.Component
					rows[i] = append([]string{csvText(it.Repo), csvText(it.Format), csvText(it.Package), csvText(it.Version), it.Source, csvText(c.Name),
						csvText(c.Version), csvText(c.PURL), csvText(it.Name), it.Status, csvList(it.Identifiers), csvList(it.Declared), csvText(it.File),
						sbomID}, policyCells(it.Policy)...)
				}
				return page(rows)
			})
		})
		return
	}
	page, err := h.svc.Licensed(r.Context(), id, q)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := licensedPageJSON{Components: make([]licensedJSON, len(page.Items)), Next: page.Next}
	for i, it := range page.Items {
		j := licensedJSON{Repository: it.Repo, Format: it.Format, Package: it.Package, Version: it.Version, Source: it.Source, Licence: it.Name,
			Status: it.Status, Identifiers: it.Identifiers, Declared: it.Declared, File: it.File, SBOMID: it.SBOMID, Policy: toLicencePolicyJSON(it.Policy)}
		if it.Source == LicenceSBOM {
			c := componentJSON(it.Component)
			j.Component = &c
		}
		out.Components[i] = j
	}
	writeJSON(w, http.StatusOK, out)
}
