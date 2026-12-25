//go:build e2e

package e2e

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// inspectConfig is a node with a hosted oci and a hosted maven repository,
// content inspection, the osv scanner over a Debian and a Maven export, and
// a vulnerability rule on the images. %[1]q is the OSV bucket's URL, %[2]s
// and %[3]s the sha256s of a publisher's and an admin's token, %[4]q the
// node's own URL; the doubled verbs are boot's.
const inspectConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[4]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: images, format: oci, type: hosted, policy: [no-criticals]}
  - {name: libs, format: maven, type: hosted}
policy:
  rules:
    - name: no-criticals
      type: vulnerability
      vulnerability: {max_severity: high, on_unscanned: allow}
osv: {url: %[1]q, sync_interval: 1h, vulnerabilities: true, ecosystems: ["Debian:12", Maven]}
scan:
  enabled: true
  poll_interval: 1s
  scanners:
    - {name: osv, driver: osv}
inspect: {enabled: true, poll_interval: 1s}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: admin, sha256: %[3]s, repositories: ["*"], scopes: [read, admin]}
ui: {enabled: true, local_users: {enabled: true}}
`

// inspectKeyBody is the secret part of the private key the test's image
// holds: nothing the server answers, logs or audits may contain it.
const inspectKeyBody = "MIIEowIBAAKCAQEAxVn3vnZ0hX0jJx1c2c3dQk1m5hQ2b8z9c0v1p2q3r4s5t6u7"

func inspectLayer(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// inspectJar is a jar that bundles com.acme:lib 1.0.0, as a shaded build
// does.
func inspectJar(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string]string{
		"META-INF/MANIFEST.MF":                          "Manifest-Version: 1.0\r\n\r\n",
		"META-INF/maven/com.acme/lib/pom.properties":    "groupId=com.acme\nartifactId=lib\nversion=1.0.0\n",
		"com/acme/lib/Lib.class":                        "\xca\xfe\xba\xbe not a real class",
		"META-INF/maven/com.acme/lib/pom.xml":           "<project/>",
		"META-INF/services/com.acme.lib.Service":        "com.acme.lib.Lib\n",
		"META-INF/maven/com.acme/lib/unused.properties": "x=y\n",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestContentInspection pushes an image and deploys a jar with nothing but
// HTTP, and has the server find out by itself what is in them (ADR 0140):
// an SBOM of each that it generated, the vulnerabilities the osv scanner
// matches in those against a Debian and a Maven record, the private key in
// the image's upper layer, and the vulnerability rule refusing the image
// on what was found. No client sent an SBOM and no scanner program runs.
func TestContentInspection(t *testing.T) {
	t.Parallel()
	feed := fakeupstream.NewOSV(t)
	feed.Set(t, "Debian:12", []byte(`{"schema_version":"1.7.3","id":"DSA-9999-1","aliases":["CVE-2099-1000"],"modified":"2026-11-01T00:00:00Z",
		"summary":"openssl","database_specific":{"severity":"CRITICAL"},
		"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},
			"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u2"}]}]}]}`))
	feed.Set(t, "Maven", fakeupstream.VulnRecord(t, "GHSA-e2e0-0000-0140", "CVE-2099-1001", "HIGH", "Maven", "com.acme:lib", "1.0.1"))

	token, sum := newToken(t)
	admin, adminSum := newToken(t)
	n := bootAt(t, func(base string) string { return fmt.Sprintf(inspectConfig, feed.URL, sum, adminSum, base) }, 60*time.Second)

	// The image: a Debian base layer with libssl3 of source openssl, and
	// an application layer someone left a key in.
	base := inspectLayer(t, map[string]string{
		"etc/os-release":      "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n",
		"var/lib/dpkg/status": "Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.11-1~deb12u1\n\n",
	})
	app := inspectLayer(t, map[string]string{
		"app/run.sh":       "#!/bin/sh\nexec /app/server\n",
		"root/.ssh/id_rsa": "-----BEGIN RSA PRIVATE KEY-----\n" + inspectKeyBody + "\nAbCdEf==\n-----END RSA PRIVATE KEY-----\n",
	})
	imageConfig := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	type desc struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int    `json:"size"`
	}
	for _, b := range [][]byte{base, app, imageConfig} {
		u := n.url + "/v2/images/team/app/blobs/uploads/?digest=" + url.QueryEscape(ociSHA256(b))
		if code, body := ociDo(t, http.MethodPost, u, "token", token, "application/octet-stream", b); code != http.StatusCreated {
			t.Fatalf("blob upload = %d %s", code, body)
		}
	}
	manifest, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": manifestType,
		"config": desc{"application/vnd.oci.image.config.v1+json", ociSHA256(imageConfig), len(imageConfig)},
		"layers": []desc{
			{"application/vnd.oci.image.layer.v1.tar+gzip", ociSHA256(base), len(base)},
			{"application/vnd.oci.image.layer.v1.tar+gzip", ociSHA256(app), len(app)},
		}})
	if err != nil {
		t.Fatal(err)
	}
	manifestURL := n.url + "/v2/images/team/app/manifests/"
	if code, body := ociDo(t, http.MethodPut, manifestURL+"v1", "token", token, manifestType, manifest); code != http.StatusCreated {
		t.Fatalf("manifest push = %d %s", code, body)
	}
	imageDigest := ociSHA256(manifest)
	mavenDeploy(t, n.url+"/repository/libs", token, "shaded", "2.0.0", map[string][]byte{"shaded-2.0.0.jar": inspectJar(t)})

	api := func(path string, v any) string {
		t.Helper()
		code, body, err := haGet(t, n.url+"/api/v1/"+path, admin)
		if err != nil || code != http.StatusOK {
			t.Fatalf("GET %s = %d %s %v\n%s", path, code, body, err, n.logs.String())
		}
		if v != nil {
			if err := json.Unmarshal([]byte(body), v); err != nil {
				t.Fatalf("GET %s: %v: %s", path, err, body)
			}
		}
		return body
	}
	wait := func(what string, done func() bool) {
		t.Helper()
		deadline := time.Now().Add(90 * time.Second)
		for !done() {
			if time.Now().After(deadline) {
				t.Fatalf("%s did not happen within 90s\n%s", what, n.logs.String())
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	// The job inspects both within a poll or two of the publish.
	var state struct {
		Enabled      bool
		Repositories []string
		Counts       map[string]int
		Inspections  []struct {
			Format, Package, Version, State, Detail string
			Components, Secrets                     int
		}
	}
	wait("the inspection of the image and the jar", func() bool {
		api("inspections", &state)
		return state.Counts["done"] >= 2
	})
	if !state.Enabled || len(state.Repositories) != 2 || state.Counts["failed"] != 0 {
		t.Errorf("inspections = %+v", state)
	}
	for _, in := range state.Inspections {
		switch {
		case in.Format == "oci" && in.Package == "team/app":
			if in.Version != imageDigest || in.State != "done" || in.Components != 1 || in.Secrets != 1 {
				t.Errorf("the image's inspection = %+v", in)
			}
		case in.Format == "maven" && in.State == "done":
			if in.Components != 1 || in.Secrets != 0 {
				t.Errorf("the jar's inspection = %+v", in)
			}
		}
	}

	// The SBOMs stowhouse generated, with what it read out of the bytes.
	var sboms struct {
		SBOMs []struct {
			Repository, Package, Version, Source, Tool string
			Components                                 int `json:"component_count"`
		}
	}
	api("sboms?source=generated", &sboms)
	if len(sboms.SBOMs) != 2 {
		t.Fatalf("generated SBOMs = %+v", sboms)
	}
	for _, sb := range sboms.SBOMs {
		// The image's are its one package and its operating system.
		if want := map[string]int{"images": 2, "libs": 1}[sb.Repository]; sb.Source != "generated" || !strings.HasPrefix(sb.Tool, "stowhouse") || sb.Components != want {
			t.Errorf("SBOM = %+v", sb)
		}
	}
	detail := api("packages/images/"+url.PathEscape("team/app")+"/"+url.PathEscape(imageDigest)+"/sbom", nil)
	for _, want := range []string{`pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64\u0026distro=debian-12\u0026upstream=openssl`, `"name":"libssl3"`} {
		if !strings.Contains(detail, want) && !strings.Contains(detail, strings.ReplaceAll(want, `\u0026`, "&")) {
			t.Errorf("the image's SBOM lacks %s: %s", want, detail)
		}
	}

	// The osv scanner matches both against the synced records: the Debian
	// one in dpkg's version order, under the binary package's name.
	type finding struct {
		Repository, Package, Version, Scanner, ID, Severity, Kind, Layer, Excerpt string
		Line                                                                      int
		Component                                                                 struct{ Name, Version, PURL string }
	}
	var page struct{ Findings []finding }
	wait("the scan of the generated SBOMs", func() bool {
		api("vulnerabilities?kind=vulnerability", &page)
		return len(page.Findings) >= 2
	})
	got := map[string]finding{}
	for _, f := range page.Findings {
		got[f.ID] = f
	}
	if f := got["DSA-9999-1"]; f.Repository != "images" || f.Package != "team/app" || f.Scanner != "osv" || f.Severity != "critical" ||
		f.Component.Name != "libssl3" || f.Component.Version != "3.0.11-1~deb12u1" || f.Kind != "" {
		t.Errorf("the image's vulnerability = %+v of %+v", f, page.Findings)
	}
	if f := got["GHSA-e2e0-0000-0140"]; f.Repository != "libs" || f.Scanner != "osv" || f.Severity != "high" ||
		f.Component.PURL != "pkg:maven/com.acme/lib@1.0.0" {
		t.Errorf("the jar's vulnerability = %+v of %+v", f, page.Findings)
	}

	// The key, by where it is and never by what it is.
	body := api("vulnerabilities?kind=secret", &page)
	if len(page.Findings) != 1 {
		t.Fatalf("secrets = %s", body)
	}
	if f := page.Findings[0]; f.Kind != "secret" || f.ID != "secret:private-key" || f.Scanner != "stowhouse-secrets" || f.Repository != "images" ||
		f.Component.Name != "root/.ssh/id_rsa" || f.Layer != ociSHA256(app) || f.Line != 1 || f.Excerpt == "" || f.Severity != "high" {
		t.Errorf("the secret = %+v", f)
	}
	csv := api("vulnerabilities?format=csv", nil)
	sarifCode, sarif, err := haGet(t, n.url+"/api/v1/vulnerabilities.sarif", admin)
	if err != nil || sarifCode != http.StatusOK || !strings.Contains(sarif, "secret:private-key") || !strings.Contains(sarif, "DSA-9999-1") {
		t.Errorf("SARIF = %d %v: %s", sarifCode, err, sarif)
	}
	if !strings.Contains(csv, "secret:private-key") || !strings.Contains(csv, "DSA-9999-1") {
		t.Errorf("CSV = %s", csv)
	}

	// What inspection found decides like a scanner's findings: the image
	// has a critical vulnerability, and the rule refuses it.
	wait("the refusal of the image", func() bool {
		code, _ := ociGet(t, manifestURL+imageDigest, "token", token, manifestType)
		return code == http.StatusForbidden
	})
	refused := false
	for _, l := range n.audit(t) {
		if l.Decision == "deny" && l.Rule == "no-criticals" && strings.Contains(l.Coords, imageDigest) && strings.Contains(l.Reason, "DSA-9999-1") {
			refused = true
			t.Logf("audit: %s %s by rule %q: %s", l.Coords, l.Decision, l.Rule, l.Reason)
		}
	}
	if !refused {
		t.Errorf("the audit log has no refusal of the image by no-criticals for DSA-9999-1")
	}

	// The job is one of the cluster's, and it audited what it stored.
	api("jobs/content-inspect", nil)
	actions := map[string]int{}
	for _, l := range n.audit(t) {
		actions[l.Action]++
	}
	if actions["sbom_generate"] != 2 || actions["secret_detect"] != 1 {
		t.Errorf("audit actions = %v", actions)
	}
	n.stop(t)
	auditText, err := os.ReadFile(n.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"the findings": body, "the CSV": csv, "the SARIF log": sarif, "the SBOM": detail,
		"the server's log": n.logs.String(), "the audit log": string(auditText)} {
		if strings.Contains(text, inspectKeyBody) || strings.Contains(text, inspectKeyBody[:20]) {
			t.Errorf("%s holds the private key", name)
		}
	}
}
