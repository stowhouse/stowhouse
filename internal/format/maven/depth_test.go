package maven

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// TestHostedMetadataFollowsDelete: maven-metadata.xml is generated from
// what is stored, so deleting a version's files takes the version out of
// it (and moves <latest> and <release>) without a rebuild step, and the
// checksums of the document follow (ADR 0154, verified as present).
func TestHostedMetadataFollowsDelete(t *testing.T) {
	e := newHostedEnv(t)
	for _, v := range []string{"1.0", "1.1", "1.2"} {
		e.deploy("releases", v, release(v))
	}
	before := e.get("releases", metaPath, http.StatusOK)
	if m := versionsOf(t, []byte(before)); !slices.Equal(m.versions, []string{"1.0", "1.1", "1.2"}) || m.latest != "1.2" {
		t.Fatalf("metadata = %+v", m)
	}
	dir := strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/1.2/"
	// One file gone: the version is still there.
	if rec := e.do(http.MethodDelete, "releases", dir+artifact+"-1.2.jar", tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE jar = %d %s", rec.Code, rec.Body.String())
	}
	if m := versionsOf(t, []byte(e.get("releases", metaPath, http.StatusOK))); m.latest != "1.2" {
		t.Errorf("metadata after one file of 1.2 was deleted = %+v", m)
	}
	// Its last file gone: so is the version.
	if rec := e.do(http.MethodDelete, "releases", dir+artifact+"-1.2.pom", tokDeleter, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE pom = %d %s", rec.Code, rec.Body.String())
	}
	after := e.get("releases", metaPath, http.StatusOK)
	m := versionsOf(t, []byte(after))
	if !slices.Equal(m.versions, []string{"1.0", "1.1"}) || m.latest != "1.1" || m.release != "1.1" {
		t.Errorf("metadata after the delete = %+v\n%s", m, after)
	}
	if got := e.get("releases", metaPath+".sha1", http.StatusOK); got != hexSum("sha1", []byte(after)) {
		t.Errorf("metadata .sha1 after the delete = %q", got)
	}
	e.get("releases", dir+artifact+"-1.2.pom", http.StatusNotFound)
}
