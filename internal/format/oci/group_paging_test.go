package oci

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// nextPath returns the path below repo's mount that rec's Link names, or
// "" without one.
func nextPath(t *testing.T, repo string, rec *httptest.ResponseRecorder) string {
	t.Helper()
	link := rec.Header().Get("Link")
	if link == "" {
		return ""
	}
	target, _, _ := strings.Cut(strings.TrimPrefix(link, "<"), ">")
	p, ok := strings.CutPrefix(target, MountPath(repo))
	if !ok || !strings.HasSuffix(link, `; rel="next"`) {
		t.Fatalf("Link %q is not a next page below %s", link, MountPath(repo))
	}
	return p
}

// walkReferrers follows the group's referrers pages from path and returns
// every descriptor, "<digest> <artifactType>", in the order served.
func walkReferrers(t *testing.T, g *groupEnv, repo, path string) []string {
	t.Helper()
	var all []string
	for pages := 0; path != ""; pages++ {
		if pages > 20 {
			t.Fatal("referrers pages do not end")
		}
		rec := g.get(repo, path, tokReader)
		all = append(all, referrersOf(t, rec)...)
		path = nextPath(t, repo, rec)
	}
	return all
}

// TestGroupReferrersFollowMemberPages: a hosted member with more referrers
// than one page holds is continued page by page through the group, so a
// signature sorted after a page of junk referrers is still listed.
func TestGroupReferrersFollowMemberPages(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub")
	subject, _ := g.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	var want []string
	for i := range 5 {
		at := "application/vnd.junk." + strconv.Itoa(i)
		want = append(want, g.pushReferrer(subject, at).String()+" "+at)
	}
	sig := g.pushReferrer(subject, "application/vnd.example.sig")
	want = append(want, sig.String()+" application/vnd.example.sig")
	slices.Sort(want)
	setVar(t, &maxReferrers, 2)
	path := "acme/app/referrers/" + subject.String()
	first := g.get("all", path, tokReader)
	if got := referrersOf(t, first); len(got) != 2 || nextPath(t, "all", first) == "" {
		t.Fatalf("first page = %q, Link %q", got, first.Header().Get("Link"))
	}
	if got := walkReferrers(t, g, "all", path); !slices.Equal(got, want) {
		t.Errorf("every page = %q, want %q", got, want)
	}
	// Filtered, the signature is found behind the junk too.
	if got := walkReferrers(t, g, "all", path+"?artifactType=application/vnd.example.sig"); !slices.Equal(got, []string{sig.String() + " application/vnd.example.sig"}) {
		t.Errorf("filtered pages = %q", got)
	}
}

// TestGroupReferrersBoundedByTruncatedMember: a member with a next page
// bounds the merged page at the last digest it listed, so another member's
// later digests wait for the next page, and every digest is listed once.
func TestGroupReferrersBoundedByTruncatedMember(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, "hub", "hub2")
	subject := blob.Sum([]byte("subject"))
	var ds []string
	for _, s := range []string{"1", "2", "3", "4", "5", "6"} {
		ds = append(ds, blob.Sum([]byte(s)).String())
	}
	slices.Sort(ds)
	index := func(digests ...string) string {
		var e []string
		for _, d := range digests {
			e = append(e, `{"mediaType":"`+MediaTypeImageManifest+`","digest":"`+d+`","size":1}`)
		}
		return `{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[` + strings.Join(e, ",") + `]}`
	}
	path := "x/referrers/" + subject.String()
	g.hub("hub").set(path+"?", http.StatusOK, index(ds[0], ds[2]), "Link", `</v2/hub/`+path+`?last=`+ds[2]+`>; rel="next"`)
	g.hub("hub").set(path+"?"+url.Values{"last": {ds[2]}}.Encode(), http.StatusOK, index(ds[4]))
	g.hub("hub2").set(path, http.StatusOK, index(ds[1], ds[3], ds[5]))
	first := g.get("all", path, tokReader)
	var firstDigests []string
	for _, e := range referrersOf(t, first) {
		d, _, _ := strings.Cut(e, " ")
		firstDigests = append(firstDigests, d)
	}
	if !slices.Equal(firstDigests, ds[:3]) {
		t.Errorf("first page = %q, want up to the truncated member's last %q", firstDigests, ds[:3])
	}
	var all []string
	for _, e := range walkReferrers(t, g, "all", path) {
		d, _, _ := strings.Cut(e, " ")
		all = append(all, d)
	}
	if !slices.Equal(all, ds) {
		t.Errorf("every page = %q, want %q", all, ds)
	}
	// A member that says it has more but lists nothing after last is not
	// paging: 502, never a silently short list.
	g.hub("hub").set(path+"?", http.StatusOK, index(), "Link", `</v2/hub/`+path+`?last=x>; rel="next"`)
	wantError(t, "member with an empty next page", g.get("all", path, tokReader), http.StatusBadGateway, CodeUnknown)
}

// TestGroupReferrersArtifactTypeUnfiltered: members are asked for their
// whole listing and the group filters, so the answer is the same whether
// or not a member applies the filter itself.
func TestGroupReferrersArtifactTypeUnfiltered(t *testing.T) {
	subject := blob.Sum([]byte("subject"))
	a, b := blob.Sum([]byte("a")).String(), blob.Sum([]byte("b")).String()
	path := "x/referrers/" + subject.String()
	body := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[` +
		`{"mediaType":"m","digest":"` + a + `","size":1,"artifactType":"sig"},{"mediaType":"m","digest":"` + b + `","size":1,"artifactType":"sbom"}]}`
	var results [][]string
	for _, filters := range []bool{false, true} {
		g := newGroupEnv(t)
		g.group("all", "", nil, "hub")
		g.hub("hub").filters = filters
		g.hub("hub").set(path, http.StatusOK, body)
		results = append(results, referrersOf(t, g.get("all", path+"?artifactType=sig", tokReader)))
		if got := g.hub("hub").requests(); !slices.Equal(got, []string{"GET " + path + "?"}) {
			t.Errorf("filters=%t: member asked %q, want it unfiltered", filters, got)
		}
	}
	if !slices.Equal(results[0], results[1]) || !slices.Equal(results[0], []string{a + " sig"}) {
		t.Errorf("unfiltering member %q, filtering member %q", results[0], results[1])
	}
}

// TestGroupTagsFollowMemberPages: a hosted member with more tags than one
// page is continued page by page through the group; a proxy member that
// says it has more but lists nothing new is a 502, and last must be a tag.
func TestGroupTagsFollowMemberPages(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub")
	wantTags := []string{"1", "2", "3", "4", "5"}
	for _, tag := range wantTags {
		g.putManifest(repoImages, "acme/app", tag, MediaTypeImageManifest, imageManifest(g.putBlob(repoImages, "acme/app", "cfg"+tag)), time.Now())
	}
	setVar(t, &maxTags, 2)
	var all []string
	for path, pages := "acme/app/tags/list", 0; path != ""; pages++ {
		if pages > 10 {
			t.Fatal("tag pages do not end")
		}
		rec := g.get("all", path, tokReader)
		want(t, "tags page", rec, http.StatusOK)
		var l tagList
		if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		all = append(all, l.Tags...)
		path = nextPath(t, "all", rec)
	}
	if !slices.Equal(all, wantTags) {
		t.Errorf("every page = %q, want %q", all, wantTags)
	}
	wantError(t, "last not a tag", g.get("all", "acme/app/tags/list?last=no%20tag", tokReader), http.StatusBadRequest, CodeUnsupported)
	g.group("pub", "", nil, "hub")
	g.hub("hub").set("x/tags/list", http.StatusOK, `{"name":"hub/x","tags":[]}`, "Link", `</v2/hub/x/tags/list?last=a>; rel="next"`)
	wantError(t, "proxy with an empty next page", g.get("pub", "x/tags/list", tokReader), http.StatusBadGateway, CodeUnknown)
}

// TestGroupTagsFullPagesOverMemberPages (OCI-G3): a member whose listing
// comes in three pages is followed, so the group's pages are full rather
// than cut at the member's first page, and following them lists every tag
// once. A member's further page that fails leaves it bounding the page,
// as before.
func TestGroupTagsFullPagesOverMemberPages(t *testing.T) {
	g := newGroupEnv(t)
	g.group("pub", "", nil, "hub")
	hub := g.hub("hub")
	next := func(last string) string { return `</v2/hub/x/tags/list?last=` + last + `>; rel="next"` }
	hub.set("x/tags/list", http.StatusOK, `{"name":"hub/x","tags":["a","b"]}`, "Link", next("b"))
	hub.set("x/tags/list?last=b", http.StatusOK, `{"name":"hub/x","tags":["c","d"]}`, "Link", next("d"))
	hub.set("x/tags/list?last=d", http.StatusOK, `{"name":"hub/x","tags":["e","f"]}`)
	// The group's next page asks after c, as a registry pages after any
	// last, not only after its own page boundaries.
	hub.set("x/tags/list?last=c", http.StatusOK, `{"name":"hub/x","tags":["d"]}`, "Link", next("d"))
	list := func(path string) ([]string, string) {
		t.Helper()
		rec := g.get("pub", path, tokReader)
		want(t, path, rec, http.StatusOK)
		var l tagList
		if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		return l.Tags, nextPath(t, "pub", rec)
	}
	if tags, more := list("x/tags/list"); !slices.Equal(tags, []string{"a", "b", "c", "d", "e", "f"}) || more != "" {
		t.Errorf("whole listing %q, next %q", tags, more)
	}
	tags, more := list("x/tags/list?n=3")
	if !slices.Equal(tags, []string{"a", "b", "c"}) || more == "" {
		t.Fatalf("first page %q, next %q; want a full page", tags, more)
	}
	var all []string
	all = append(all, tags...)
	for pages := 0; more != ""; pages++ {
		if pages > 5 {
			t.Fatal("pages do not end")
		}
		tags, more = list(more)
		if more != "" && len(tags) != 3 {
			t.Errorf("a page before the last holds %q", tags)
		}
		all = append(all, tags...)
	}
	if !slices.Equal(all, []string{"a", "b", "c", "d", "e", "f"}) {
		t.Errorf("paged %q", all)
	}
	// A failing further page: the member bounds the page at its first.
	hub.set("x/tags/list?last=b", http.StatusInternalServerError, `{"errors":[]}`)
	if tags, more := list("x/tags/list"); !slices.Equal(tags, []string{"a", "b"}) || more == "" {
		t.Errorf("over a failing next page %q, next %q", tags, more)
	}
}

// TestGroupCrossMountNotFromOtherMembers: a mount from an image of the
// group mounts only from the writable member's image of that name, under
// the caller's own grant on it: an image another member holds, or one the
// caller may not read, opens an upload session instead (202).
func TestGroupCrossMountNotFromOtherMembers(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", repoImages, nil, repoImages, repoRO)
	d := g.putBlob(repoRO, "acme/only-ro", "held by ro")
	want(t, "readable through the group", g.do(http.MethodHead, "all", "acme/only-ro/blobs/"+d.String(), tokReader), http.StatusOK)
	want(t, "mount of another member's image", g.push(http.MethodPost, "all", "acme/dst/blobs/uploads/?mount="+d.String()+"&from=all/acme/only-ro", tokAdmin, ""), http.StatusAccepted)
	// tokAcme may write acme/* but not read other/*: the group's read of
	// other/src does not lend it to the member.
	o := g.putBlob(repoImages, "other/src", "outside acme")
	want(t, "mount out of the caller's paths", g.push(http.MethodPost, "all", "acme/dst/blobs/uploads/?mount="+o.String()+"&from=all/other/src", tokAcme, ""), http.StatusAccepted)
}

// TestGroupHeadRefusedDigest: a HEAD of a digest a member's policy refuses
// is that refusal, with no body, and no later member is asked.
func TestGroupHeadRefusedDigest(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoAged, "hub")
	d, _ := g.pushImage(repoAged, "acme/app", "1.0", time.Now())
	g.hub("hub").set("acme/app/manifests/"+d.String(), http.StatusOK, "{}")
	rec := g.do(http.MethodHead, "all", "acme/app/manifests/"+d.String(), tokReader)
	if rec.Code != http.StatusForbidden || rec.Body.Len() != 0 {
		t.Errorf("HEAD of a refused digest = %d %q", rec.Code, rec.Body.String())
	}
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("a later member was asked after a refusal: %q", got)
	}
}

// TestGroupNameProbeFailure: when the hosted members miss and asking one
// whether it holds the image name fails, that failure is the answer (not
// cached) and no proxy is asked.
func TestGroupNameProbeFailure(t *testing.T) {
	g := newGroupEnv(t)
	g.group("all", "", nil, repoImages, "hub")
	unknown := blob.Sum([]byte("unknown")).String()
	g.hub("hub").set("acme/app/manifests/"+unknown, http.StatusOK, "{}")
	g.failing(errors.New("database down"), "ListOCITags")
	rec := g.get("all", "acme/app/manifests/"+unknown, tokReader)
	wantError(t, "failing name probe", rec, http.StatusInternalServerError, CodeUnknown)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if got := g.hub("hub").requests(); len(got) != 0 {
		t.Errorf("the proxy was asked after a failing probe: %q", got)
	}
}
