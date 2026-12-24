package oci

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// FuzzGroupMerge checks that a group merges and pages any two member
// answers, tag listings and referrers listings alike, whether or not each
// member says it has more: a page is sorted, holds each key once, only
// valid keys after last (of the asked artifact type), no more than the
// limit and the byte cut-off allow, nothing after a truncated member's
// bound, and every key of its window unless it says more follows, with a
// next key after last to continue from.
func FuzzGroupMerge(f *testing.F) {
	d := blob.Sum([]byte("x")).String()
	idx := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[{"mediaType":"m","digest":"` + d + `","size":1,"artifactType":"a"},{"digest":"bad"}]}`
	f.Add(`{"name":"a/b","tags":["1","latest","1"]}`, `{"tags":["0","bad tag"]}`, idx, `{"manifests":null}`, "a", "0", uint8(2), true, false, 0)
	f.Add(`{"tags":null}`, `not json`, `{}`, idx, "", "", uint8(0), false, true, 40)
	f.Add(``, `[]`, `null`, `{"manifests":[{"digest":"`+d+`"}]}`, "b", "latest", uint8(255), true, true, 1)
	repo := config.Repository{Name: "all", Format: config.FormatOCI, Type: config.TypeGroup, Group: &config.Group{Members: []string{"m"}}}
	g, err := group.New(repo, format.Deps{Members: groupMembers{}}, writeGroupError, group.WithMount(MountPath))
	if err != nil {
		f.Fatal(err)
	}
	h := &GroupHandler{g: g}
	f.Fuzz(func(t *testing.T, tags1, tags2, refs1, refs2, artifactType, last string, limit uint8, more1, more2 bool, maxBytes int) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/all/x/tags/list", nil)
		hits := func(b1, b2 string) []*group.Response {
			out := []*group.Response{{Status: http.StatusOK, Body: []byte(b1), Header: http.Header{}}, {Status: http.StatusOK, Body: []byte(b2), Header: http.Header{}}}
			for i, more := range []bool{more1, more2} {
				if more {
					out[i].Header.Set("Link", `</next>; rel="next"`)
				}
			}
			return out
		}
		check := func(what string, l *listing, err error, valid func(string) bool, size func(string) int, maxBytes int) {
			if err != nil {
				return
			}
			if !slices.IsSorted(l.keys) || len(slices.Compact(slices.Clone(l.keys))) != len(l.keys) {
				t.Fatalf("%s: merged keys %q not sorted and unique", what, l.keys)
			}
			page, more, next := l.page(last, int(limit), size, maxBytes)
			lo, hi := l.window(last)
			used := 0
			for i, k := range page {
				if !valid(k) || (last != "" && k <= last) || (l.bounded && k > l.bound) || (i > 0 && k <= page[i-1]) {
					t.Fatalf("%s: page %q (last %q, bound %q %t)", what, page, last, l.bound, l.bounded)
				}
				if size != nil {
					used += size(k) + 1
				}
			}
			if len(page) > int(limit) || (maxBytes > 0 && len(page) > 1 && used > maxBytes) {
				t.Fatalf("%s: page of %d keys, %d bytes, over limit %d / %d", what, len(page), used, limit, maxBytes)
			}
			if !more && len(page) != hi-lo {
				t.Fatalf("%s: page %q dropped keys of %q without more", what, page, l.keys[lo:hi])
			}
			if more && limit > 0 && (next == "" || next <= last) {
				t.Fatalf("%s: more with next %q after last %q", what, next, last)
			}
		}
		tl, err := h.mergeTags(r, hits(tags1, tags2), last)
		check("tags", tl, err, ValidTag, nil, 0)
		rl, descs, err := h.mergeReferrers(r, hits(refs1, refs2), last, artifactType)
		if err == nil {
			for _, k := range rl.keys {
				if artifactType != "" && descs[k].ArtifactType != artifactType {
					t.Fatalf("artifact type %q, asked %q", descs[k].ArtifactType, artifactType)
				}
			}
		}
		validDigest := func(s string) bool { _, err := ParseDigest(s); return err == nil }
		check("referrers", rl, err, validDigest, func(k string) int { return len(k) }, maxBytes)
	})
}
