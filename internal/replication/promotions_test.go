package replication

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// promote promotes name@version from one of the source's hosted
// repositories to another and returns the log row.
func (s *source) promote(from, to, name, version string, move bool) meta.Promotion {
	s.t.Helper()
	ctx := s.t.Context()
	v, err := s.store.GetHostedVersion(ctx, from, name, version)
	if err != nil {
		s.t.Fatal(err)
	}
	all, err := s.store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: from, Name: name})
	if err != nil {
		s.t.Fatal(err)
	}
	files := slices.DeleteFunc(all, func(f meta.HostedFile) bool { return f.Version != version })
	res, err := s.store.PromoteHosted(ctx, meta.HostedPromotion{From: from, To: to, Name: name, Version: version, Expect: files,
		ExpectVersion: v, Claim: true, Move: move, Actor: "promoter", Time: t0.Add(time.Hour)})
	if err != nil {
		s.t.Fatalf("promote %s@%s from %s to %s: %v", name, version, from, to, err)
	}
	return res.Promotion
}

// TestFeedCarriesPromotions checks the promotions log travels as facts
// (ADR 0045 section 3 as amended, issue 146): a target that asks for it
// gets each log row from or to the repository before the version it
// names, under the origin "<install id>/<row id>"; a target that does
// not ask (an earlier release, which would refuse the kind) gets none;
// and the puller hands the row to its applier naming the target
// repository on its side and the source's repository, as the source's,
// on the other.
func TestFeedCarriesPromotions(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	s.publish("npm", "plain", "1.0.0", nil)
	row := s.promote("npm", "other", "lib", "1.0.0", false)

	resp, body := s.get(t, "/api/v1/replication/npm/feed", tokReplicate)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("feed = %d %s", resp.StatusCode, body)
	}
	for _, n := range names(lines(t, body)) {
		if strings.Contains(n, record.KindPromotion) {
			t.Errorf("a feed that was not asked for promotions carries %q", n)
		}
	}
	install := resp.Header.Get(HeaderInstallID)
	resp, body = s.get(t, "/api/v1/replication/npm/feed?promotions=1", tokReplicate)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("feed with promotions = %d %s", resp.StatusCode, body)
	}
	got := names(lines(t, body))
	var log []string
	for i, n := range got {
		if strings.HasPrefix(n, "put "+record.KindPromotion+" ") {
			log = append(log, n)
			if v := slices.Index(got, "put hosted_version npm|lib|1.0.0"); v < i {
				t.Errorf("the log row is at line %d, after its version at %d", i, v)
			}
		}
	}
	want := (&record.Promotion{Origin: install + "/" + strconv.FormatInt(row.ID, 10)}).Key()
	if len(log) != 1 || log[0] != "put promotion "+strings.Join(want, "|") {
		t.Fatalf("log rows %q, want one keyed %q; page %q", log, want, got)
	}
	for _, bad := range []string{"x", "2", "true"} {
		if resp, _ := s.get(t, "/api/v1/replication/npm/feed?promotions="+bad, tokReplicate); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("promotions=%s = %d", bad, resp.StatusCode)
		}
	}
	if resp, _ := s.get(t, "/api/v1/replication/npm/feed?promotions=0", tokReplicate); resp.StatusCode != http.StatusOK {
		t.Errorf("promotions=0 = %d", resp.StatusCode)
	}

	tg := newTarget(t, s, nil)
	for tg.round(t) {
	}
	if st := tg.state(t); st.LastError != "" {
		t.Fatalf("state %+v", st)
	}
	var rows []*record.Promotion
	for _, l := range tg.applier.rows {
		if p, ok := l.Rec.(*record.Promotion); ok {
			rows = append(rows, p)
		}
	}
	if len(rows) != 1 {
		t.Fatalf("the mirror holds %d log rows", len(rows))
	}
	p := rows[0]
	if p.From != "mirror" || p.To != s.srv.URL+"/#other" || p.Origin != install+"/"+strconv.FormatInt(row.ID, 10) || p.Name != "lib" || p.Version != "1.0.0" ||
		p.Actor != "promoter" || !p.Time.Equal(t0.Add(time.Hour)) || len(p.Files) != 1 || p.Move {
		t.Errorf("replicated log row %+v", p)
	}

	// A later promotion re-sends the version with both rows; a row an
	// import wrote on the source keeps its origin.
	s.promote("npm", "other", "plain", "1.0.0", false)
	imported := meta.Promotion{Origin: "elsewhere/9", From: "dev", To: "npm", Name: "plain", Version: "1.0.0", Actor: "import", Time: t0}
	if ok, err := s.store.ImportPromotion(t.Context(), imported); err != nil || !ok {
		t.Fatalf("ImportPromotion = %t, %v", ok, err)
	}
	for tg.round(t) {
	}
	var origins []string
	for _, l := range tg.applier.rows {
		if p, ok := l.Rec.(*record.Promotion); ok && p.Name == "plain" {
			origins = append(origins, p.Origin+" "+p.From+">"+p.To)
		}
	}
	if len(origins) != 2 || !slices.Contains(origins, "elsewhere/9 "+s.srv.URL+"/#dev>mirror") ||
		!slices.ContainsFunc(origins, func(o string) bool {
			return strings.HasPrefix(o, install+"/") && strings.HasSuffix(o, " mirror>"+s.srv.URL+"/#other")
		}) {
		t.Errorf("log rows of plain: %q", origins)
	}
}

// TestCheckFactsPromotions checks a page's promotions log rows belong to
// it: a row is held by the hosted version it names or, in an oci
// repository, by a manifest it lists, and a row naming neither side as
// the source repository is refused whole.
func TestCheckFactsPromotions(t *testing.T) {
	s := newSource(t)
	npm := newTarget(t, s, nil).p
	version := record.Line{Kind: record.KindHostedVersion, Op: record.OpPut, Rec: &record.HostedVersion{Repo: "mirror", Name: "lib", Version: "1.0.0"}}
	row := func(name, version string, files ...record.PromotedFile) record.Line {
		return record.Line{Kind: record.KindPromotion, Op: record.OpPut, Rec: &record.Promotion{Origin: "inst/1", From: "mirror", To: "prod",
			Name: name, Version: version, Files: files, Actor: "a", Time: t0}}
	}
	if err := npm.checkFacts([]record.Line{row("lib", "1.0.0"), version}); err != nil {
		t.Errorf("a row of the page's version: %v", err)
	}
	for _, l := range []record.Line{row("lib", "2.0.0"), row("other", "1.0.0")} {
		if err := npm.checkFacts([]record.Line{l, version}); !errors.Is(err, record.ErrInvalid) {
			t.Errorf("a row of %+v with no version in the page: %v, want ErrInvalid", l.Rec, err)
		}
	}

	oci := newTarget(t, s, func(o *PullerOptions) {
		o.Repo.Format = config.FormatOCI
		o.Repo.Replication.SourceRepo = "oci"
	}).p
	d, other := blob.Sum([]byte("manifest")), blob.Sum([]byte("another"))
	manifest := record.Line{Kind: record.KindOCIManifest, Op: record.OpPut, Rec: &record.OCIManifest{Repo: "mirror", Name: "app", Digest: d}}
	listed := func(d blob.Digest) record.PromotedFile {
		return record.PromotedFile{Path: meta.OCIPromotedManifestPrefix + d.String(), Digest: d}
	}
	if err := oci.checkFacts([]record.Line{row("app", "1.0", listed(other), listed(d)), manifest}); err != nil {
		t.Errorf("a row listing the page's manifest: %v", err)
	}
	for name, l := range map[string]record.Line{
		"another manifest": row("app", "1.0", listed(other)),
		"a blob":           row("app", "1.0", record.PromotedFile{Path: meta.OCIPromotedBlobPrefix + d.String(), Digest: d}),
		"another image":    row("lib", "1.0", listed(d)),
	} {
		if err := oci.checkFacts([]record.Line{l, manifest}); !errors.Is(err, record.ErrInvalid) {
			t.Errorf("a row listing %s: %v, want ErrInvalid", name, err)
		}
	}

	// retarget: one side must be the source repository.
	for _, tc := range []struct {
		from, to         string
		wantFrom, wantTo string
	}{
		{"npm", "prod", "mirror", s.srv.URL + "/#prod"},
		{"dev", "npm", s.srv.URL + "/#dev", "mirror"},
		{"mirror", "npm", s.srv.URL + "/#mirror", "mirror"},
		{"dev", "prod", "", ""},
	} {
		l := record.Line{Kind: record.KindPromotion, Op: record.OpPut, Rec: &record.Promotion{From: tc.from, To: tc.to}}
		err := npm.retarget(&l)
		p := l.Rec.(*record.Promotion)
		if tc.wantFrom == "" {
			if !errors.Is(err, record.ErrInvalid) {
				t.Errorf("a row from %s to %s: %v, want ErrInvalid", tc.from, tc.to, err)
			}
			continue
		}
		if err != nil || p.From != tc.wantFrom || p.To != tc.wantTo {
			t.Errorf("a row from %s to %s became %s to %s, %v", tc.from, tc.to, p.From, p.To, err)
		}
	}
}
