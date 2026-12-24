//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// The Terraform acceptance test (ADR 0046 as amended, TF-3) needs two
// things no pull-request job has: the terraform CLI (`make tools-terraform`
// puts the pinned release in ./bin) and a checkout of the provider, which
// lives in its own private repository. terraformProviderDirEnv names that
// checkout. Without either the test skips, even with
// STOWHOUSE_REQUIRE_CLIENTS=1; requireTerraformEnv=1 makes that a failure,
// and terraform-acceptance.yml sets it.
const (
	terraformProviderDirEnv = "STOWHOUSE_E2E_TERRAFORM_PROVIDER_DIR"
	requireTerraformEnv     = "STOWHOUSE_REQUIRE_TERRAFORM"
	// terraformProviderSource is the provider's source address in
	// examples/terraform/main.tf; the development override below points
	// it at the binary built from the checkout.
	terraformProviderSource = "stowhouse/stowhouse"
	// The API answers a duration in Go's form, whatever form it was
	// written in: the example's min_age of "7d", and the "14d" the test
	// writes outside Terraform.
	terraformMinAge        = "168h0m0s"
	terraformDriftedMinAge = "336h0m0s"
)

// terraformConfig is a node as examples/terraform/README.md describes one:
// no file definitions, runtime repositories on, and the admin API, which is
// served only with the UI on, hence the base_url (%[1]q, the node's own
// URL) and the OIDC provider (%[2]q, client %[3]s), which nobody signs in
// to. "apply" (%[4]s) has the admin scope and "plan" (%[5]s) the viewer
// scope (ADR 0046 §8). The doubled verbs are boot's.
const terraformConfig = `version: 1
file_definitions_enabled: false
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: apply, sha256: %[4]s, repositories: ["*"], scopes: [read, admin]}
    - {name: plan, sha256: %[5]s, repositories: ["*"], scopes: [viewer]}
ui:
  enabled: true
  oidc:
    issuer: %[2]q
    client_id: %[3]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
runtime_repositories:
  enabled: true
  poll_interval: 1s
`

// terraformTools returns the terraform CLI and the provider checkout,
// skipping (or failing with requireTerraformEnv=1) when either is missing.
func terraformTools(t *testing.T) (terraform, providerDir string) {
	t.Helper()
	missing := func(msg string) {
		t.Helper()
		if os.Getenv(requireTerraformEnv) == "1" {
			t.Fatalf("%s, and %s=1", msg, requireTerraformEnv)
		}
		t.Skip(msg + ": skipping the Terraform acceptance test")
	}
	providerDir = os.Getenv(terraformProviderDirEnv)
	if providerDir == "" {
		missing(terraformProviderDirEnv + " does not name a checkout of the Terraform provider")
	}
	providerDir, err := filepath.Abs(providerDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(providerDir, "go.mod")); err != nil { //nolint:gosec // G703: the caller names the checkout.
		// A wrong path is a mistake in the caller, never a reason to skip.
		t.Fatalf("%s=%s has no go.mod: not a checkout of the Terraform provider", terraformProviderDirEnv, providerDir)
	}
	terraform, err = exec.LookPath("terraform")
	if err != nil {
		missing("terraform is not on PATH (make tools-terraform installs it into ./bin)")
	}
	terraform, err = filepath.Abs(terraform)
	if err != nil {
		t.Fatal(err)
	}
	return terraform, providerDir
}

// terraformNode boots a node for Terraform and returns it with its admin
// and viewer tokens.
func terraformNode(t *testing.T) (n *node, adminToken, viewerToken string) {
	t.Helper()
	adminToken, adminDigest := newToken(t)
	viewerToken, viewerDigest := newToken(t)
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	n = bootAt(t, func(baseURL string) string {
		return fmt.Sprintf(terraformConfig, baseURL, idp.URL, idp.ClientID, adminDigest, viewerDigest)
	}, time.Minute)
	return n, adminToken, viewerToken
}

// terraformAPI sends one admin API request with a bearer token, and
// If-Match when ifMatch is set, and returns the status, body and ETag.
func terraformAPI(t *testing.T, method, target, token, body, ifMatch string) (code int, respBody, etag string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b), resp.Header.Get("ETag")
}

// terraformCLI runs terraform in one working directory against one node.
type terraformCLI struct {
	bin, dir string
	env      []string
}

// run runs terraform with args and the API token and returns its output
// and exit code; failing to start it at all fails the test.
func (c *terraformCLI) run(t *testing.T, token string, args ...string) (out string, exit int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), c.bin, args...) //nolint:gosec // The terraform the test found on PATH.
	cmd.Dir = c.dir
	cmd.Env = append(append([]string{}, c.env...), "STOWHOUSE_TOKEN="+token)
	b, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		exit = exitErr.ExitCode()
	default:
		t.Fatalf("terraform %s: %v\n%s", strings.Join(args, " "), err, b)
	}
	return string(b), exit
}

// stdout runs a command that has to succeed and returns its standard
// output alone: terraform's warning about the development override goes
// to standard error, and `show -json` must parse.
func (c *terraformCLI) stdout(t *testing.T, token string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), c.bin, args...) //nolint:gosec // The terraform the test found on PATH.
	cmd.Dir = c.dir
	cmd.Env = append(append([]string{}, c.env...), "STOWHOUSE_TOKEN="+token)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("terraform %s: %v\n%s%s", strings.Join(args, " "), err, out, stderr.String())
	}
	return string(out)
}

// must is run for a command that has to succeed.
func (c *terraformCLI) must(t *testing.T, token string, args ...string) string {
	t.Helper()
	out, exit := c.run(t, token, args...)
	if exit != 0 {
		t.Fatalf("terraform %s exited %d\n%s", strings.Join(args, " "), exit, out)
	}
	return out
}

// plan runs `terraform plan -detailed-exitcode` and reports whether the
// plan holds changes (exit code 2); any other failure fails the test.
func (c *terraformCLI) plan(t *testing.T, token string) (changes bool, out string) {
	t.Helper()
	out, exit := c.run(t, token, "plan", "-input=false", "-no-color", "-detailed-exitcode")
	switch exit {
	case 0:
		return false, out
	case 2:
		return true, out
	}
	t.Fatalf("terraform plan exited %d\n%s", exit, out)
	return false, ""
}

// terraformObject is what the test reads of a repository or a rule.
type terraformObject struct {
	Source string `json:"source"`
	Config struct {
		Type     string `json:"type"`
		Format   string `json:"format"`
		MinAge   string `json:"min_age"`
		Upstream struct {
			URL string `json:"url"`
		} `json:"upstream"`
		Policy []string `json:"policy"`
	} `json:"config"`
}

// terraformGet reads one object as the admin, failing unless it is there,
// and returns it with its ETag.
func terraformGet(t *testing.T, n *node, token, path string) (terraformObject, string) {
	t.Helper()
	code, body, etag := terraformAPI(t, http.MethodGet, n.url+"/api/v1/"+path, token, "", "")
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d\n%s", path, code, body)
	}
	var o terraformObject
	if err := json.Unmarshal([]byte(body), &o); err != nil {
		t.Fatalf("GET %s: %v\n%s", path, err, body)
	}
	if etag == "" {
		t.Fatalf("GET %s has no ETag\n%s", path, body)
	}
	return o, etag
}

// TestTerraformProvider is TF-3, the Terraform provider's acceptance test
// against a live stowhouse built from this checkout (ADR 0046 as amended).
// The real terraform CLI, with the provider built from
// STOWHOUSE_E2E_TERRAFORM_PROVIDER_DIR behind a development override,
// applies examples/terraform/main.tf unchanged with an admin token; the
// admin API then holds the rule and the repository naming it. A plan with a
// viewer token reads everything and proposes nothing, and an apply with it
// is refused. A rule changed outside Terraform shows as drift and the next
// apply puts it back; a repository deleted outside Terraform is planned for
// creation and re-created. After `terraform state rm`, the two imports the
// example's README documents adopt both objects without re-creating
// either, with nothing left to change after one apply, and destroy removes
// both. Then the provider's own acceptance
// tests (TF_ACC=1) run against a second, empty node.
func TestTerraformProvider(t *testing.T) {
	t.Parallel()
	terraform, providerDir := terraformTools(t)
	root := fakeupstream.RepoRoot(t)

	// The environment of every command below: the caller's without any
	// Terraform, provider or Go workspace setting of its own.
	var base []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "TF_") || strings.HasPrefix(name, "STOWHOUSE_") || name == "GOWORK" || name == "GOFLAGS" {
			continue
		}
		base = append(base, kv)
	}
	base = append(base, "GOWORK=off", "CHECKPOINT_DISABLE=1", "TF_IN_AUTOMATION=1")

	// Build the provider from the checkout, as its development override
	// documents: a directory holding terraform-provider-stowhouse.
	pluginDir := t.TempDir()
	build := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(pluginDir, "terraform-provider-stowhouse"), ".") //nolint:gosec // Builds the provider checkout the caller named.
	build.Dir = providerDir
	build.Env = append(append([]string{}, base...), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build in %s: %v\n%s", providerDir, err, out)
	}

	t.Run("example", func(t *testing.T) {
		n, admin, viewer := terraformNode(t)

		work := t.TempDir()
		example, err := os.ReadFile(filepath.Join(root, "examples", "terraform", "main.tf"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, "main.tf"), example, 0o600); err != nil { //nolint:gosec // G703: work is t.TempDir.
			t.Fatal(err)
		}
		// With a development override terraform uses the built provider
		// and needs no `terraform init`, so nothing is downloaded.
		rc := filepath.Join(t.TempDir(), "terraform.rc")
		rcBody := fmt.Sprintf("provider_installation {\n  dev_overrides {\n    %q = %q\n  }\n  direct {}\n}\n", terraformProviderSource, pluginDir)
		if err := os.WriteFile(rc, []byte(rcBody), 0o600); err != nil {
			t.Fatal(err)
		}
		tf := &terraformCLI{bin: terraform, dir: work, env: append(append([]string{}, base...),
			"TF_CLI_CONFIG_FILE="+rc, "HOME="+t.TempDir(), "STOWHOUSE_ENDPOINT="+n.url)}

		tf.must(t, admin, "apply", "-input=false", "-no-color", "-auto-approve")
		rule, _ := terraformGet(t, n, admin, "rules/min-age")
		if rule.Source != "runtime" || rule.Config.Type != "min-age" || rule.Config.MinAge != terraformMinAge {
			t.Fatalf("rule after apply = %+v, want a runtime min-age rule of %s", rule, terraformMinAge)
		}
		repo, _ := terraformGet(t, n, admin, "repositories/npm")
		if repo.Source != "runtime" || repo.Config.Format != "npm" || repo.Config.Type != "proxy" ||
			repo.Config.Upstream.URL != "https://registry.npmjs.org" || len(repo.Config.Policy) != 1 || repo.Config.Policy[0] != "min-age" {
			t.Fatalf("repository after apply = %+v, want the example's npm proxy under min-age", repo)
		}

		// The viewer token is the credential for `terraform plan` (ADR
		// 0046 §8): it reads both objects and changes nothing.
		if changes, out := tf.plan(t, viewer); changes {
			t.Fatalf("plan with the viewer token right after apply has changes:\n%s", out)
		}

		// Drift: someone edits the rule through the API.
		_, etag := terraformGet(t, n, admin, "rules/min-age")
		if code, body, _ := terraformAPI(t, http.MethodPut, n.url+"/api/v1/rules/min-age", admin,
			`{"name":"min-age","type":"min-age","min_age":"14d"}`, etag); code != http.StatusOK {
			t.Fatalf("PUT rules/min-age outside Terraform = %d\n%s", code, body)
		}
		changes, out := tf.plan(t, viewer)
		if !changes {
			t.Fatalf("plan after the rule changed outside Terraform has no changes:\n%s", out)
		}
		// A viewer cannot apply what it planned.
		if out, exit := tf.run(t, viewer, "apply", "-input=false", "-no-color", "-auto-approve"); exit == 0 {
			t.Fatalf("apply with the viewer token succeeded:\n%s", out)
		}
		if rule, _ := terraformGet(t, n, admin, "rules/min-age"); rule.Config.MinAge != terraformDriftedMinAge {
			t.Fatalf("rule after the viewer's refused apply = %+v, want min_age still %s", rule, terraformDriftedMinAge)
		}
		tf.must(t, admin, "apply", "-input=false", "-no-color", "-auto-approve")
		if rule, _ := terraformGet(t, n, admin, "rules/min-age"); rule.Config.MinAge != terraformMinAge {
			t.Fatalf("rule after the apply that corrects the drift = %+v, want min_age %s", rule, terraformMinAge)
		}

		// Absence: a repository deleted outside Terraform is gone from
		// state at the next refresh and is created again.
		_, etag = terraformGet(t, n, admin, "repositories/npm")
		if code, body, _ := terraformAPI(t, http.MethodDelete, n.url+"/api/v1/repositories/npm", admin, "", etag); code != http.StatusNoContent {
			t.Fatalf("DELETE repositories/npm outside Terraform = %d\n%s", code, body)
		}
		if changes, out := tf.plan(t, viewer); !changes {
			t.Fatalf("plan after the repository was deleted outside Terraform has no changes:\n%s", out)
		}
		tf.must(t, admin, "apply", "-input=false", "-no-color", "-auto-approve")
		terraformGet(t, n, admin, "repositories/npm")

		// Import, as examples/terraform/README.md documents it.
		tf.must(t, admin, "state", "rm", "stowhouse_rule.min_age", "stowhouse_repository.npm")
		tf.must(t, admin, "import", "-input=false", "-no-color", "stowhouse_rule.min_age", "min-age")
		tf.must(t, admin, "import", "-input=false", "-no-color", "stowhouse_repository.npm", "npm")
		// An import must adopt the objects, never re-create them. It may
		// leave an update in place (the API answers "7d" as "168h0m0s",
		// and an import has no configuration to compare with), which one
		// apply settles for good.
		planFile := filepath.Join(t.TempDir(), "import.tfplan")
		tf.must(t, viewer, "plan", "-input=false", "-no-color", "-out="+planFile)
		var planned struct {
			ResourceChanges []struct {
				Address string `json:"address"`
				Change  struct {
					Actions []string `json:"actions"`
				} `json:"change"`
			} `json:"resource_changes"`
		}
		shown := tf.stdout(t, viewer, "show", "-json", planFile)
		if err := json.Unmarshal([]byte(shown), &planned); err != nil {
			t.Fatalf("terraform show -json: %v\n%s", err, shown)
		}
		if len(planned.ResourceChanges) != 2 {
			t.Fatalf("plan after importing both objects names %d resources, want 2:\n%s", len(planned.ResourceChanges), shown)
		}
		for _, rc := range planned.ResourceChanges {
			for _, action := range rc.Change.Actions {
				if action != "no-op" && action != "update" {
					t.Errorf("plan after import would %s %s, want it adopted", action, rc.Address)
				}
			}
		}
		tf.must(t, admin, "apply", "-input=false", "-no-color", "-auto-approve")
		if changes, out := tf.plan(t, viewer); changes {
			t.Fatalf("plan after importing both objects and one apply has changes:\n%s", out)
		}
		if rule, _ := terraformGet(t, n, admin, "rules/min-age"); rule.Config.MinAge != terraformMinAge {
			t.Fatalf("rule after import = %+v, want min_age %s", rule, terraformMinAge)
		}

		tf.must(t, admin, "destroy", "-input=false", "-no-color", "-auto-approve")
		for _, path := range []string{"repositories/npm", "rules/min-age"} {
			if code, body, _ := terraformAPI(t, http.MethodGet, n.url+"/api/v1/"+path, admin, "", ""); code != http.StatusNotFound {
				t.Errorf("GET %s after destroy = %d, want 404\n%s", path, code, body)
			}
		}
	})

	// The provider's own acceptance tests (terraform-plugin-testing runs
	// them only with TF_ACC=1), against a node of their own so that they
	// start from an empty server. They get the endpoint and admin token
	// in the variables the provider reads, a viewer token beside them, and
	// this terraform instead of a download.
	t.Run("provider acceptance tests", func(t *testing.T) {
		n, admin, viewer := terraformNode(t)
		cmd := exec.CommandContext(t.Context(), "go", "test", "-count=1", "-timeout", "20m", "./...") //nolint:gosec // Runs the tests of the provider checkout the caller named.
		cmd.Dir = providerDir
		cmd.Env = append(append([]string{}, base...),
			"TF_ACC=1",
			"TF_ACC_TERRAFORM_PATH="+terraform,
			"STOWHOUSE_ENDPOINT="+n.url,
			"STOWHOUSE_TOKEN="+admin,
			"STOWHOUSE_VIEWER_TOKEN="+viewer,
		)
		out, err := cmd.CombinedOutput()
		t.Logf("go test ./... in %s (TF_ACC=1):\n%s", providerDir, out)
		if err != nil {
			t.Fatalf("the provider's acceptance tests failed: %v", err)
		}
	})
}
