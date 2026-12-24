package cargo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// find searches repo and returns what cargo would print, "name=version" per
// crate, and the total.
func (e *hostedEnv) find(repo, token, query string) (crates []string, total int) {
	e.t.Helper()
	res := e.search(repo, token, "q="+url.QueryEscape(query))
	for _, c := range res.Crates {
		crates = append(crates, c.Name+"="+c.MaxVersion)
	}
	return crates, res.Meta.Total
}

func (e *hostedEnv) search(repo, token, query string) searchResponse {
	e.t.Helper()
	rec := e.do(http.MethodGet, repo, "api/v1/crates?"+query, token, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
		e.t.Fatalf("search %s %q = %d %v: %s", repo, query, rec.Code, rec.Header(), rec.Body.String())
	}
	var res searchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		e.t.Fatal(err)
	}
	return res
}

func (e *hostedEnv) wantFound(repo, token, query string, total int, want ...string) {
	e.t.Helper()
	got, n := e.find(repo, token, query)
	if fmt.Sprint(got) != fmt.Sprint(want) || n != total {
		e.t.Errorf("search %s %q = %v, total %d; want %v, total %d", repo, query, got, n, want, total)
	}
}

// describe publishes name at vers with a description.
func (e *hostedEnv) describe(repo, name, vers, description string) {
	e.t.Helper()
	d, _ := json.Marshal(description)
	md := strings.Replace(metadataOf(name, vers), `"a test crate"`, string(d), 1)
	if rec := e.do(http.MethodPut, repo, "api/v1/crates/new", tokWriter, publishBody(md, crateOf(e.t, name, vers, "MIT"))); rec.Code != http.StatusOK {
		e.t.Fatalf("publish = %d: %s", rec.Code, rec.Body.String())
	}
}

// storeOld stores versions of name under licence as published a month ago,
// past min-age and whatever the publish rules say.
func (e *hostedEnv) storeOld(repo, name, licence string, versions ...string) {
	e.t.Helper()
	at := time.Now().Add(-30 * 24 * time.Hour)
	for _, v := range versions {
		md, err := json.Marshal(storedCrate{Index: indexLine{Name: name, Vers: v}, Licences: []string{licence}})
		if err != nil {
			e.t.Fatal(err)
		}
		_, err = e.store.PutHosted(e.t.Context(), meta.HostedPublish{Repo: repo, Name: name, Version: &meta.HostedVersion{Version: v, Metadata: md},
			Files: []meta.HostedFile{{Path: cratePath(name, v), Digest: blob.Sum([]byte(name + v)), SHA1: make([]byte, 20), Pin: testutil.PinBlob(e.t, e.store, blob.Sum([]byte(name+v)))}},
			Actor: "ci", Time: at})
		if err != nil {
			e.t.Fatal(err)
		}
	}
	d := format.Description{Name: name, Version: versions[len(versions)-1], Description: "an old crate"}
	if err := e.store.PutSearchEntry(e.t.Context(), d.Entry(repo, config.FormatCargo, at)); err != nil {
		e.t.Fatal(err)
	}
}

func TestSearch(t *testing.T) {
	e := newHostedEnv(t)
	for _, v := range []string{"1.9.0", "1.10.0", "2.0.0-rc.1", "1.0.1"} {
		e.publish("crates", "Acme_Lib", v)
	}
	e.describe("crates", "acme-core", "0.1.0", "Widgets for everyone")
	e.publish("crates", "other", "1.0.0")
	e.publish("redeploy", "acme-elsewhere", "1.0.0")

	// The highest version by SemVer, whatever was published last.
	e.wantFound("crates", tokReader, "acme_lib", 1, "Acme_Lib=2.0.0-rc.1")
	e.wantFound("crates", tokReader, "acme", 2, "Acme_Lib=2.0.0-rc.1", "acme-core=0.1.0")
	e.wantFound("crates", tokReader, "widgets", 1, "acme-core=0.1.0")
	e.wantFound("crates", tokReader, "nothing", 0)
	e.wantFound("crates", tokReader, "", 3, "Acme_Lib=2.0.0-rc.1", "acme-core=0.1.0", "other=1.0.0")
	if rec := e.do(http.MethodGet, "crates", "api/v1/crates?q=nothing", tokReader, nil); strings.TrimSpace(rec.Body.String()) != `{"crates":[],"meta":{"total":0}}` {
		t.Errorf("no match = %s", rec.Body.String())
	}

	// A page is cut, the total is not.
	if res := e.search("crates", tokReader, "q=acme&per_page=1"); len(res.Crates) != 1 || res.Meta.Total != 2 ||
		res.Crates[0].Description == nil || *res.Crates[0].Description != "a test crate" {
		t.Errorf("per_page=1: %+v", res)
	}

	// Yanked versions are passed over, and a crate with no other is left out.
	yank := func(crate, vers string) {
		t.Helper()
		if rec := e.do(http.MethodDelete, "crates", "api/v1/crates/"+crate+"/"+vers+"/yank", tokWriter, nil); rec.Code != http.StatusOK {
			t.Fatalf("yank = %d", rec.Code)
		}
	}
	yank("Acme_Lib", "2.0.0-rc.1")
	yank("acme-core", "0.1.0")
	e.wantFound("crates", tokReader, "acme", 1, "Acme_Lib=1.10.0")

	// So is a deleted one.
	if rec := e.do(http.MethodDelete, "crates", "api/v1/crates/other/1.0.0", tokDeleter, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete = %d", rec.Code)
	}
	e.wantFound("crates", tokReader, "other", 0)
}

func TestSearchRequests(t *testing.T) {
	e := newHostedEnv(t)
	for _, q := range []string{"per_page=0", "per_page=101", "per_page=x", "per_page=-1",
		"q=" + strings.Repeat("a", meta.MaxSearchTextBytes+1), "q=" + strings.Repeat("a+", meta.MaxSearchTerms+1)} {
		if rec := e.do(http.MethodGet, "crates", "api/v1/crates?"+q, tokReader, nil); rec.Code != http.StatusBadRequest || apiError(t, rec) == "" {
			t.Errorf("%.20s = %d %s", q, rec.Code, rec.Body.String())
		}
	}
	if rec := e.do(http.MethodPut, "crates", "api/v1/crates", tokWriter, nil); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("PUT = %d, Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
	if rec := e.do(http.MethodGet, "crates", "api/v1/crates/", tokReader, nil); rec.Code != http.StatusNotFound {
		t.Errorf("trailing slash = %d", rec.Code)
	}
	if res := e.search("crates", tokReader, "q=%00"); len(res.Crates) != 0 {
		t.Errorf("NUL found %+v", res)
	}
}

// TestSearchAccess checks a search shows, and counts, only what the caller
// may read.
func TestSearchAccess(t *testing.T) {
	e := newHostedEnv(t)
	e.publish("crates", "acme-lib", "1.0.0")
	e.publish("crates", "secret-lib", "1.0.0")
	e.publish("open", "acme-open", "1.0.0")

	e.wantFound("crates", tokReader, "lib", 2, "acme-lib=1.0.0", "secret-lib=1.0.0")
	e.wantFound("crates", tokScoped, "lib", 1, "acme-lib=1.0.0")
	e.wantFound("crates", tokScoped, "secret-lib", 0)
	e.wantFound("crates", tokScoped, "", 1, "acme-lib=1.0.0")
	for _, tok := range []string{"", "stw_not_a_token"} {
		rec := e.do(http.MethodGet, "crates", "api/v1/crates?q=lib", tok, nil)
		if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "acme") {
			t.Errorf("search with token %q = %d %s", tok, rec.Code, rec.Body.String())
		}
	}
	// cargo sends no token to a registry that does not require one.
	e.wantFound("open", "", "acme", 1, "acme-open=1.0.0")
}

// TestSearchPolicy checks a version the rules refuse is not disclosed: not
// its crate when it has no other, not its number, not its description.
func TestSearchPolicy(t *testing.T) {
	e := newHostedEnv(t)
	e.describe("young", "acme-new", "1.0.0", "unreleased")
	e.storeOld("young", "acme-lib", "MIT", "1.0.0", "1.1.0")
	e.wantFound("young", tokReader, "acme", 1, "acme-lib=1.1.0")
	e.wantFound("young", tokReader, "acme-new", 0)

	// Many fresh versions on top of an old one.
	for i := range 7 {
		e.describe("young", "acme-lib", fmt.Sprintf("2.%d.0", i), "the secret feature")
	}
	before := len(e.audit.String())
	res := e.search("young", tokReader, "q=acme-lib")
	if len(res.Crates) != 1 || res.Crates[0].MaxVersion != "1.1.0" || res.Crates[0].Description != nil {
		t.Errorf("search = %s", mustJSON(t, res))
	}
	if got := e.audit.String()[before:]; got != "" {
		t.Errorf("a search was audited: %s", got)
	}

	// The index says the same.
	if got := lines(t, e.get("young", "ac/me/acme-lib", http.StatusOK)); len(got) != 2 || got[1].Vers != "1.1.0" {
		t.Errorf("index = %+v", got)
	}

	// In dry-run nothing is refused.
	e.publish("trial", "acme-lib", "1.0.0")
	e.wantFound("trial", tokReader, "acme", 1, "acme-lib=1.0.0")

	// A licence rule judges by what the publish stored.
	e.publish("mit", "acme-lib", "1.0.0")
	e.storeOld("mit", "acme-gpl", "GPL-3.0-only", "1.0.0")
	e.get("mit", "ac/me/acme-gpl", http.StatusForbidden)
	e.wantFound("mit", tokReader, "acme", 1, "acme-lib=1.0.0")
}

// TestSearchDescriptionOfAnAllowedVersion checks the description is shown
// when it is of another version than the highest, one the caller may read.
func TestSearchDescriptionOfAnAllowedVersion(t *testing.T) {
	e := newHostedEnv(t)
	e.storeOld("young", "acme-lib", "MIT", "2.0.0", "1.0.1")
	res := e.search("young", tokReader, "q=acme")
	if len(res.Crates) != 1 || res.Crates[0].MaxVersion != "2.0.0" || res.Crates[0].Description == nil || *res.Crates[0].Description != "an old crate" {
		t.Errorf("search = %s", mustJSON(t, res))
	}
}

func TestSearchDescriptionIsPlainText(t *testing.T) {
	e := newHostedEnv(t)
	e.describe("crates", "acme-lib", "1.0.0", "one\r\n\ttwo\x1b[2J\x07 \u009b31mred \u202egnp.exe\u2066 é "+strings.Repeat("x", 5000))
	res := e.search("crates", tokReader, "q=acme")
	if len(res.Crates) != 1 || res.Crates[0].Description == nil {
		t.Fatalf("search = %+v", res)
	}
	d := *res.Crates[0].Description
	if !strings.HasPrefix(d, "one two[2J 31mred gnp.exe é xxx") || len(d) > format.MaxDescriptionBytes {
		t.Errorf("description (%d bytes) = %.60q", len(d), d)
	}
}

// TestSearchBounds checks the total stops at the largest page, and that a
// repository full of refused versions costs a bounded number of verdicts.
func TestSearchBounds(t *testing.T) {
	e := newHostedEnv(t)
	for i := range maxSearchSize + 20 {
		e.storeOld("crates", fmt.Sprintf("acme-%03d", i), "MIT", "1.0.0")
	}
	res := e.search("crates", tokReader, "q=acme&per_page=100")
	if len(res.Crates) != maxSearchSize || res.Meta.Total != maxSearchSize {
		t.Errorf("%d crates, total %d; want %d of both", len(res.Crates), res.Meta.Total, maxSearchSize)
	}

	h, err := NewHosted(e.repos["young"], e.deps["young"])
	if err != nil {
		t.Fatal(err)
	}
	versions := make([]string, 400)
	for i := range versions {
		versions[i] = fmt.Sprintf("1.0.%d", i)
	}
	var entries []meta.SearchEntry
	for i := range 4 {
		name := fmt.Sprintf("fresh-%d", i)
		for _, v := range versions {
			_, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "young", Name: name, Version: &meta.HostedVersion{Version: v}, Actor: "ci", Time: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
		}
		entries = append(entries, meta.SearchEntry{Repo: "young", Name: name})
	}
	budget := maxSearchJudged
	if hits, err := h.visible(t.Context(), entries, &budget); err != nil || len(hits) != 0 || budget != 0 {
		t.Errorf("visible = %+v, %v; %d verdicts left", hits, err, budget)
	}
}

// brokenSearch fails every search.
type brokenSearch struct{ meta.Search }

func (brokenSearch) SearchPackages(context.Context, meta.SearchQuery) ([]meta.SearchEntry, error) {
	return nil, errors.New("down: internal detail")
}

func TestSearchUnavailable(t *testing.T) {
	e := newHostedEnv(t)
	for name, index := range map[string]meta.Search{"broken": brokenSearch{testutil.NewStore()}, "none": nil} {
		deps := e.deps["crates"]
		deps.Search = index
		h, err := NewHosted(e.repos["crates"], deps)
		if err != nil {
			t.Fatal(err)
		}
		e.h["crates"] = h
		rec := e.do(http.MethodGet, "crates", "api/v1/crates?q=x", tokReader, nil)
		if index == nil {
			if rec.Code != http.StatusOK {
				t.Errorf("%s: %d", name, rec.Code)
			}
			continue
		}
		if rec.Code != http.StatusServiceUnavailable || strings.Contains(apiError(t, rec), "internal detail") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
}
