//go:build e2e

package e2e

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakecloud"
)

// blobCloudConfig is a node with a hosted repository on a cloud's blob
// store, the YAML %[2]s. %[1]s is the token's sha256; the doubled verbs are
// boot's.
const blobCloudConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: %[2]s
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
gc: {min_age: 1h, sweep_delay: 1h}
repositories:
  - {name: files, format: generic, type: hosted}
  - {name: images, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
`

// TestCloudBlobStores runs the server on fakes of Azure Blob Storage and
// Google Cloud Storage at the services' own host names, with a workload
// identity and a service account key: a small and a large file are
// published, read back and deleted, an image layer is read in part, and
// garbage collection lists what is there. Like TestGenericProxy it is not
// parallel: the node takes its proxy, its CA and the clouds' variables from
// the environment.
func TestCloudBlobStores(t *testing.T) {
	if os.Getenv(dsnEnv) == "" {
		t.Skipf("%s unset: the node must be a process of its own, to take HTTPS_PROXY and SSL_CERT_FILE", dsnEnv)
	}
	type bucket interface {
		Keys() []string
		Count(prefix string, parts ...string) int
	}
	const (
		files     = "/repository/files/files/"
		tenant    = "11111111-2222-3333-4444-555555555555"
		client    = "66666666-7777-8888-9999-000000000000"
		assertion = "projected-token-do-not-print"
		email     = "stowhouse@project.iam.gserviceaccount.com"
	)
	azure := fakecloud.NewAzure(t)
	azure.Tokens, azure.Key = &fakecloud.Tokens{}, []byte(randHex(16))
	gcs := fakecloud.NewGCS(t)

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(assertion), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	keyJSON, err := json.Marshal(map[string]string{"type": "service_account", "client_email": email, "private_key": keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "key.json")
	if err := os.WriteFile(keyFile, keyJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	proxy, ca := tlsInternet(t, map[string]http.Handler{
		azure.Account + ".blob.core.windows.net": azure,
		"login.microsoftonline.com":              fakecloud.EntraToken(azure.Tokens, tenant, client, assertion),
		"storage.googleapis.com":                 gcs,
		"oauth2.googleapis.com":                  fakecloud.GoogleToken(gcs.Tokens, email, &key.PublicKey),
	})
	for k, v := range map[string]string{
		"HTTPS_PROXY": proxy, "https_proxy": proxy, "NO_PROXY": "", "no_proxy": "", "SSL_CERT_FILE": ca,
		"AZURE_TENANT_ID": tenant, "AZURE_CLIENT_ID": client, "AZURE_FEDERATED_TOKEN_FILE": tokenFile,
		"GOOGLE_APPLICATION_CREDENTIALS": keyFile,
	} {
		t.Setenv(k, v)
	}

	// Larger than one part of 64 MiB.
	large := make([]byte, 65<<20+7)
	if _, err := rand.Read(large); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, blob string
		bucket     bucket
		tokens     *fakecloud.Tokens
		// parts counts the requests that carry a part of a large file.
		parts func() int
	}{
		{"azure", fmt.Sprintf("{type: azure, azure: {account: %s, container: %s, prefix: prod/, credentials: workload-identity}}", azure.Account, azure.Container),
			azure, azure.Tokens, func() int { return azure.Count("PUT", "blockid=") }},
		{"gcs", fmt.Sprintf("{type: gcs, gcs: {bucket: %s, prefix: prod/, credentials: service-account-key}}", gcs.Bucket),
			gcs, gcs.Tokens, func() int { return gcs.Count("PUT", "upload_id=") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			token, digest := newToken(t)
			n := boot(t, fmt.Sprintf(blobCloudConfig, digest, tt.blob), 60*time.Second)
			send := func(method, path, rng string, body []byte) (int, []byte) {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), method, n.url+path, bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+token)
				if rng != "" {
					req.Header.Set("Range", rng)
				}
				// Not through the proxy the environment names.
				resp, err := (&http.Transport{}).RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				return resp.StatusCode, b
			}

			for path, content := range map[string][]byte{files + "small.txt": []byte("a small file"), files + "large.bin": large} {
				if code, b := send(http.MethodPut, path, "", content); code != http.StatusCreated {
					t.Fatalf("PUT %s = %d\n%s\n%s", path, code, b, n.logs.String())
				}
				if code, b := send(http.MethodGet, path, "", nil); code != http.StatusOK || !bytes.Equal(b, content) {
					t.Errorf("GET %s = %d with %d bytes, want %d", path, code, len(b), len(content))
				}
			}
			// An image layer, which is read in part too.
			layer := []byte("0123456789 is the content of a layer")
			d := ociSHA256(layer)
			if code, b := send(http.MethodPost, "/v2/images/app/blobs/uploads/?digest="+d, "", layer); code != http.StatusCreated {
				t.Fatalf("blob upload = %d\n%s", code, b)
			}
			if code, b := send(http.MethodGet, "/v2/images/app/blobs/"+d, "bytes=3-8", nil); code != http.StatusPartialContent || string(b) != "345678" {
				t.Errorf("GET bytes 3-8 of a layer = %d with %d bytes", code, len(b))
			}
			if got := tt.parts(); got != 2 {
				t.Errorf("the large file went up in %d parts, want 2", got)
			}
			// The two files, the layer and the readiness probe.
			keys := tt.bucket.Keys()
			if len(keys) != 4 || !strings.HasPrefix(keys[0], "prod/sha256/") {
				t.Errorf("objects = %q", keys)
			}
			if got := tt.tokens.Issued(); got != 1 {
				t.Errorf("%d access tokens issued, want 1", got)
			}
			if code, b := send(http.MethodDelete, files+"small.txt", "", nil); code/100 != 2 {
				t.Errorf("DELETE = %d\n%s", code, b)
			}
			if code, _ := send(http.MethodGet, files+"small.txt", "", nil); code != http.StatusNotFound {
				t.Errorf("GET after DELETE = %d, want 404", code)
			}

			gc := exec.CommandContext(t.Context(), buildStowhouse(t), "gc", "-config", n.cfgPath) //nolint:gosec // Test binary.
			gc.Env = append(os.Environ(), nodeDSNEnv+"="+os.Getenv(dsnEnv))
			out, err := gc.CombinedOutput()
			if err != nil || !strings.Contains(string(out), `"Listed": 4,`) {
				t.Errorf("stowhouse gc: %v\n%s", err, out)
			}

			n.stop(t)
			for _, secret := range []string{"ACCESS-TOKEN", "do-not-print", "PRIVATE KEY"} {
				if strings.Contains(n.logs.String()+string(out), secret) {
					t.Errorf("the log holds %q:\n%s", secret, n.logs.String())
				}
			}
		})
	}
}
