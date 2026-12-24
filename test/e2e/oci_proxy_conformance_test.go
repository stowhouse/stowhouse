//go:build e2e

package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"
)

// ociConformanceUpstreamConfig is the node a proxy reads from: one hosted
// oci repository "src", preloaded by the test, and one read-write token.
// %[1]s is its sha256; the doubled verbs are boot's.
const ociConformanceUpstreamConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: src, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: upstream, sha256: %[1]s, repositories: [src], scopes: [read, write]}
`

// ociConformanceProxyConfig is a node with an oci proxy "pxy" of another
// stowhouse node (%[1]q), which it reads with that node's token as the
// password of user upstream (from the variables ociProxyUserEnv and
// ociProxyPasswordEnv), an empty hosted repository "empty", a group
// "rogroup" of the two with no writable member, a hosted repository
// "writable" and a group "rwgroup" of it (its writable member) and the
// proxy. %[2]s is the token "conformance"'s sha256; the doubled verbs are
// boot's.
const ociConformanceProxyConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: pxy
    format: oci
    type: proxy
    upstream:
      url: %[1]q
      timeout: 60s
      credentials: {username_env: ` + ociProxyUserEnv + `, password_env: ` + ociProxyPasswordEnv + `}
  - {name: empty, format: oci, type: hosted}
  - {name: rogroup, format: oci, type: group, group: {members: [empty, pxy]}}
  - {name: writable, format: oci, type: hosted}
  - {name: rwgroup, format: oci, type: group, group: {members: [writable, pxy], writable_member: writable}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: conformance, sha256: %[2]s, repositories: [pxy, empty, rogroup, writable, rwgroup], scopes: [read, write, delete]}
`

// The variables holding the proxy's upstream credentials. Only
// TestOCIProxyConformance sets them.
const (
	ociProxyUserEnv     = "STOWHOUSE_E2E_OCI_PROXY_USER"
	ociProxyPasswordEnv = "STOWHOUSE_E2E_OCI_PROXY_PASSWORD" //nolint:gosec // G101: the name of an environment variable, not a credential.
)

// ociConformanceReadOnlyNotPassed is every result the read-only runs (the
// proxy and the group of an empty hosted member and the proxy) end without
// passing, with its status and the reason, as ociConformanceNotPassed is
// for the full runs. The keys are the text report's (see
// parseOCIConformanceReport), so a status is the report's word for it.
var ociConformanceReadOnlyNotPassed = func() map[string]ociConformanceExpect {
	const push = "apis.push: false: the run is read-only, as a proxy is (ADR 0030)"
	const del = "the delete APIs are off: the run is read-only, as a proxy is (ADR 0030)"
	m := map[string]ociConformanceExpect{
		"api Blob get range":                     {"Unknown", "only the sha256 blob tests, which push their own blob, request ranges, and push is off"},
		"data Blobs sha512":                      {"Disabled", "data.sha512: false: stowhouse stores sha256 content only (ADR 0021)"},
		"case OCI Conformance Test/sha256 blobs": {"Disabled", "the blob API tests push the blobs they read: " + push},
	}
	for _, k := range []string{
		"api Blob push", "api Blob post only", "api Blob post put", "api Blob chunked", "api Blob streaming",
		"api Blob mount", "api Blob anonymous mount", "api Blob upload cancel",
		"api Manifest put by digest", "api Manifest put by tag", "api Manifest put with tag params", "api Manifest put with subject",
		"case OCI Conformance Test/read-only/push/manifest-by-digest", "case OCI Conformance Test/read-only/push/manifest-by-tag",
		"case OCI Conformance Test/invalid-digest-format/manifest-put",
	} {
		m[k] = ociConformanceExpect{"Disabled", push}
	}
	for _, k := range []string{
		"api Blob delete", "api Blob delete atomic", "api Manifest delete", "api Manifest delete atomic",
		"api Tag delete", "api Tag delete atomic",
		"case OCI Conformance Test/read-only/delete/manifest-delete", "case OCI Conformance Test/read-only/delete/blob-delete",
		"case OCI Conformance Test/invalid-digest-format/delete/manifest-delete",
		"case OCI Conformance Test/invalid-digest-format/delete/blob-delete",
	} {
		m[k] = ociConformanceExpect{"Disabled", del}
	}
	return m
}()

// TestOCIProxyConformance runs the conformance suite through an oci proxy
// (ADR 0030), whose upstream is another stowhouse node read with a token:
// read-only against the proxy and against a group of an empty hosted
// member and the proxy (ADR 0041), on content preloaded into the
// upstream, and in full against a group of a writable hosted member and
// the proxy, where pushes land in the hosted member and a name it does
// not hold walks on to the proxy.
func TestOCIProxyConformance(t *testing.T) {
	t.Parallel()
	bin := buildOCIConformance(t)
	upTok, upDigest := newToken(t)
	up := boot(t, fmt.Sprintf(ociConformanceUpstreamConfig, upDigest), 60*time.Second)
	pre := preloadOCIConformance(t, up.url, "src/app", "upstream", upTok)

	setenv(t, ociProxyUserEnv, "upstream")
	setenv(t, ociProxyPasswordEnv, upTok)
	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(ociConformanceProxyConfig, up.url, digest), 60*time.Second)

	readOnly := func(repo, sub string) ociConformanceRun {
		return ociConformanceRun{
			repo1: repo + "/src/app", repo2: repo + "/src/other", user: "conformance", password: tok,
			sub: sub, version: "1.1", roData: pre.roData(), notPassed: ociConformanceReadOnlyNotPassed,
		}
	}
	for _, tc := range []struct{ name, repo, sub string }{
		{"proxy", "pxy", "proxy"},
		{"group-read-only", "rogroup", "proxy-group"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runOCIConformanceOn(t, bin, n, readOnly(tc.repo, tc.sub))
			// The suite checks that the listings answer, not what they
			// hold; the preloaded content is known, so check that too.
			var tags struct {
				Tags []string `json:"tags"`
			}
			ociGetJSON(t, n.url+"/v2/"+tc.repo+"/src/app/tags/list", "conformance", tok, &tags)
			if !slices.Equal(tags.Tags, pre.tags) {
				t.Errorf("tags of %s/src/app = %v; want %v", tc.repo, tags.Tags, pre.tags)
			}
			var refs struct {
				Manifests []struct {
					Digest       string `json:"digest"`
					ArtifactType string `json:"artifactType"`
				} `json:"manifests"`
			}
			ociGetJSON(t, n.url+"/v2/"+tc.repo+"/src/app/referrers/"+pre.image, "conformance", tok, &refs)
			if len(refs.Manifests) != 1 || refs.Manifests[0].Digest != pre.referrer || refs.Manifests[0].ArtifactType != "application/vnd.e2e.sig" {
				t.Errorf("referrers of %s/src/app@%s = %+v; want only %s", tc.repo, pre.image, refs.Manifests, pre.referrer)
			}
		})
	}
	t.Run("group-writable", func(t *testing.T) {
		t.Parallel()
		// The suite's names are in src, the upstream's repository, as a
		// name of a group with a proxy member is one its upstream can
		// answer for: the proxy asks the upstream whether it has the
		// referrers API for the name (ADR 0030).
		runOCIConformanceOn(t, bin, n, ociConformanceRun{
			repo1: "rwgroup/src/main", repo2: "rwgroup/src/other", user: "conformance", password: tok,
			sub: "proxy-group-writable", version: "1.1", notPassed: ociConformanceNotPassed,
		})
		// The suite deletes what it pushed, so a push of its own shows where
		// pushes land: in the writable member.
		b := []byte("pushed through the group\n")
		d := ociSHA256(b)
		if code, body := ociDo(t, http.MethodPost, n.url+"/v2/rwgroup/src/main/blobs/uploads/?digest="+url.QueryEscape(d),
			"conformance", tok, "application/octet-stream", b); code != http.StatusCreated {
			t.Fatalf("blob push through rwgroup: %d %s", code, body)
		}
		if code, body := ociDo(t, http.MethodHead, n.url+"/v2/writable/src/main/blobs/"+d, "conformance", tok, "", nil); code != http.StatusOK {
			t.Errorf("blob pushed through rwgroup, HEAD in writable = %d %s; want 200", code, body)
		}
		// A name the hosted member does not hold walks on to the proxy.
		if code, d := ociGet(t, n.url+"/v2/rwgroup/src/app/manifests/1.0", "conformance", tok, ociManifestType); code != http.StatusOK || d != pre.image {
			t.Errorf("rwgroup/src/app:1.0 = %d %s; want 200 %s from the proxy member", code, d, pre.image)
		}
		// Under a name the upstream has no repository for, the upstream
		// answers the proxy's referrers probe 404, as a registry without
		// the API does, so the group has no listing and answers 404: the
		// client then reads the tag schema (ADR 0041, 2026-12-17 amendment).
		if code, body := ociDo(t, http.MethodGet, n.url+"/v2/rwgroup/main/referrers/"+ociSHA256([]byte("no manifest")),
			"conformance", tok, "", nil); code != http.StatusNotFound {
			t.Errorf("referrers of an unknown subject in rwgroup/main, which the upstream has no repository for = %d %s; want 404", code, body)
		}
	})
}

const (
	ociManifestType = "application/vnd.oci.image.manifest.v1+json"
	ociIndexType    = "application/vnd.oci.image.index.v1+json"
	ociEmptyType    = "application/vnd.oci.empty.v1+json"
)

// ociPreloaded is the content preloadOCIConformance pushed.
type ociPreloaded struct {
	// image is the image manifest, index the index over it and referrer
	// an artifact whose subject is image.
	image, index, referrer string
	tags                   []string
	blobs                  []string
}

// roData is the suite's roData for p.
func (p ociPreloaded) roData() map[string][]string {
	return map[string][]string{
		"tags":      p.tags,
		"manifests": {p.image, p.index, p.referrer},
		"blobs":     p.blobs,
		"referrers": {p.image},
	}
}

// preloadOCIConformance pushes to image (repository and name) of the node
// at base, with Basic credentials user and password: an image manifest of
// one gzipped tar layer, tagged 1.0 and latest, an index over it tagged
// 1.1, and an artifact whose subject is the image manifest, which the
// referrers API lists.
func preloadOCIConformance(t *testing.T, base, image, user, password string) ociPreloaded {
	t.Helper()
	var p ociPreloaded
	blob := func(b []byte) map[string]any {
		d := ociSHA256(b)
		u := fmt.Sprintf("%s/v2/%s/blobs/uploads/?digest=%s", base, image, url.QueryEscape(d))
		if code, body := ociDo(t, http.MethodPost, u, user, password, "application/octet-stream", b); code != http.StatusCreated {
			t.Fatalf("preload blob %s: %d %s", d, code, body)
		}
		p.blobs = append(p.blobs, d)
		return map[string]any{"digest": d, "size": len(b)}
	}
	manifest := func(ref, mediaType string, m map[string]any) map[string]any {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		u := fmt.Sprintf("%s/v2/%s/manifests/%s", base, image, ref)
		if code, body := ociDo(t, http.MethodPut, u, user, password, mediaType, b); code != http.StatusCreated {
			t.Fatalf("preload manifest %s: %d %s", ref, code, body)
		}
		return map[string]any{"mediaType": mediaType, "digest": ociSHA256(b), "size": len(b)}
	}
	withType := func(d map[string]any, mediaType string) map[string]any {
		d["mediaType"] = mediaType
		return d
	}

	layerTar := ociTar(t, "etc/conformance", "preloaded for the proxy conformance runs\n")
	layer := withType(blob(ociGzip(t, layerTar)), "application/vnd.oci.image.layer.v1.tar+gzip")
	cfg, err := json.Marshal(map[string]any{
		"architecture": "amd64", "os": "linux",
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{ociSHA256(layerTar)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := withType(blob(cfg), "application/vnd.oci.image.config.v1+json")
	img := map[string]any{"schemaVersion": 2, "mediaType": ociManifestType, "config": config, "layers": []any{layer}}
	imgDesc := manifest("1.0", ociManifestType, img)
	manifest("latest", ociManifestType, img)
	p.image = imgDesc["digest"].(string)

	idxPlatform := map[string]any{"mediaType": ociManifestType, "digest": p.image, "size": imgDesc["size"],
		"platform": map[string]string{"os": "linux", "architecture": "amd64"}}
	p.index = manifest("1.1", ociIndexType, map[string]any{
		"schemaVersion": 2, "mediaType": ociIndexType, "manifests": []any{idxPlatform},
	})["digest"].(string)

	empty := withType(blob([]byte("{}")), ociEmptyType)
	sig := withType(blob([]byte("a preloaded signature\n")), "text/plain")
	ref := map[string]any{
		"schemaVersion": 2, "mediaType": ociManifestType, "artifactType": "application/vnd.e2e.sig",
		"config": empty, "layers": []any{sig},
		"subject": map[string]any{"mediaType": ociManifestType, "digest": p.image, "size": imgDesc["size"]},
	}
	b, err := json.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	p.referrer = manifest(ociSHA256(b), ociManifestType, ref)["digest"].(string)
	p.tags = []string{"1.0", "1.1", "latest"}
	return p
}

// ociDo sends body to u with Basic credentials and returns the status and
// the response body.
func ociDo(t *testing.T, method, u, user, password, contentType string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, u, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, password)
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // Test talks to its own node.
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// ociGet GETs u with Basic credentials, accepting accept when it is not
// "", and returns the status and Docker-Content-Digest.
func ociGet(t *testing.T, u, user, password, accept string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, password)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // Test talks to its own node.
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("Docker-Content-Digest")
}

// ociGetJSON GETs u with Basic credentials and decodes its 200 answer
// into v.
func ociGetJSON(t *testing.T, u, user, password string, v any) {
	t.Helper()
	code, body := ociDo(t, http.MethodGet, u, user, password, "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", u, code, body)
	}
	if err := json.Unmarshal([]byte(body), v); err != nil {
		t.Fatalf("GET %s: %v: %s", u, err, body)
	}
}

func ociSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// ociTar is a tar of one file.
func ociTar(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg,
		ModTime: time.Date(1985, 10, 26, 8, 15, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func ociGzip(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
