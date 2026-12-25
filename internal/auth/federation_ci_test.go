package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// ciDocRule returns the auth.federation rule docs/ci.md gives under
// heading, as the YAML of the documentation, and the issuer and audience
// it names. The rules are tested as they are documented.
func ciDocRule(t *testing.T, doc, heading string) (rule, issuer, audience string) {
	t.Helper()
	_, rest, ok := strings.Cut(doc, "\n"+heading+"\n")
	if !ok {
		t.Fatalf("docs/ci.md has no heading %q", heading)
	}
	if next := regexp.MustCompile(`\n#{2,3} `).FindStringIndex(rest); next != nil {
		rest = rest[:next[0]]
	}
	for _, block := range strings.Split(rest, "```yaml\n")[1:] {
		block, _, _ = strings.Cut(block, "```")
		if !strings.Contains(block, "  federation:\n") {
			continue
		}
		_, rule, _ = strings.Cut(block, "  federation:\n")
		issuer = regexp.MustCompile(`(?m)^ +issuer: (\S+)`).FindStringSubmatch(rule)[1]
		audience = regexp.MustCompile(`(?m)^ +audience: (\S+)`).FindStringSubmatch(rule)[1]
		return rule, issuer, audience
	}
	t.Fatalf("docs/ci.md has no federation rule under %q", heading)
	return "", "", ""
}

// TestFederationCIPlatforms checks the rule docs/ci.md gives for each CI
// platform against tokens with the claims that platform documents. The
// tokens are made up here: the claim names and shapes are from each
// platform's documentation, the values are invented, and a local issuer
// stands in for the platform's (its URL replaces the documented issuer,
// which is validated as documented first). Nothing here was run on a
// platform.
func TestFederationCIPlatforms(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "ci.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	const (
		org     = "11111111-2222-3333-4444-555555555555"
		project = "66666666-7777-8888-9999-000000000000"
		user    = "99999999-8888-7777-6666-555555555555"
		commit  = "0123456789abcdef0123456789abcdef01234567"
	)
	type variant struct {
		name   string
		change map[string]any // nil value: the claim is absent
		ok     bool
	}
	platforms := []struct {
		heading string
		claims  map[string]any
		tries   []variant
	}{
		{
			heading: "## GitLab CI/CD",
			claims: map[string]any{
				"sub": "project_path:acme/app:ref_type:branch:ref:main", "project_id": "42", "project_path": "acme/app",
				"namespace_id": "7", "namespace_path": "acme", "ref": "main", "ref_type": "branch", "ref_path": "refs/heads/main",
				"ref_protected": "true", "pipeline_source": "push", "user_login": "ada", "job_id": "1001", "pipeline_id": "501",
				"runner_environment": "gitlab-hosted",
			},
			tries: []variant{
				{"the documented job", nil, true},
				{"another project", map[string]any{"project_id": "43"}, false},
				{"a feature branch", map[string]any{"ref_path": "refs/heads/feature"}, false},
				{"an unprotected ref", map[string]any{"ref_protected": "false"}, false},
				{"a merge request", map[string]any{"ref_path": "refs/merge-requests/7/head"}, false},
				{"project_id as a number", map[string]any{"project_id": 42}, false},
				{"no project_id", map[string]any{"project_id": nil}, false},
			},
		},
		{
			heading: "## Jenkins",
			claims:  map[string]any{"sub": "https://jenkins.example.com/job/app/job/main/", "build_number": 17},
			tries: []variant{
				{"the documented job", nil, true},
				{"another job", map[string]any{"sub": "https://jenkins.example.com/job/other/job/main/"}, false},
				{"a pull request beside the branch", map[string]any{"sub": "https://jenkins.example.com/job/app/job/PR-7/"}, false},
				{"a job below it", map[string]any{"sub": "https://jenkins.example.com/job/app/job/main/job/x/"}, false},
			},
		},
		{
			heading: "### CircleCI",
			claims: map[string]any{
				"sub":                          "org/" + org + "/project/" + project + "/user/" + user,
				"oidc.circleci.com/project-id": project, "oidc.circleci.com/context-ids": []string{},
				"oidc.circleci.com/vcs-origin": "github.com/acme/app", "oidc.circleci.com/vcs-ref": "refs/heads/main",
				"oidc.circleci.com/ssh-rerun": false,
			},
			tries: []variant{
				{"the documented job", nil, true},
				{"another project of the organization", map[string]any{"oidc.circleci.com/project-id": "aaaaaaaa-7777-8888-9999-000000000000"}, false},
				{"a feature branch", map[string]any{"oidc.circleci.com/vcs-ref": "refs/heads/feature"}, false},
				{"a token without the VCS claims", map[string]any{"oidc.circleci.com/vcs-ref": nil}, false},
				// What a rule cannot refuse: the claim is a boolean.
				{"a rerun with SSH", map[string]any{"oidc.circleci.com/ssh-rerun": true}, true},
			},
		},
		{
			heading: "### Buildkite",
			claims: map[string]any{
				"sub":               "organization:acme:pipeline:app:ref:refs/heads/main:commit:" + commit + ":step:publish",
				"organization_slug": "acme", "pipeline_slug": "app", "build_number": 17, "build_branch": "main",
				"build_commit": commit, "step_key": "publish", "job_id": "0190aaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				"agent_id": "0190ffff-bbbb-cccc-dddd-eeeeeeeeeeee", "build_source": "webhook", "runner_environment": "buildkite-hosted",
			},
			tries: []variant{
				{"the documented step", nil, true},
				{"another customer's organization", map[string]any{"organization_slug": "acme-evil"}, false},
				{"another pipeline", map[string]any{"pipeline_slug": "other"}, false},
				{"a feature branch", map[string]any{"build_branch": "feature"}, false},
				{"a branch of a fork", map[string]any{"build_branch": "mallory:main"}, false},
			},
		},
		{
			heading: "### Bitbucket Pipelines",
			claims: map[string]any{
				"sub":            "{" + project + "}:{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
				"repositoryUuid": "{" + project + "}", "workspaceUuid": "{" + org + "}", "branchName": "main",
				"pipelineUuid": "{bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee}", "stepUuid": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
			},
			tries: []variant{
				{"the documented step", nil, true},
				{"another repository of the workspace", map[string]any{"repositoryUuid": "{aaaaaaaa-7777-8888-9999-000000000000}"}, false},
				{"the UUID without its braces", map[string]any{"repositoryUuid": project}, false},
				{"a feature branch", map[string]any{"branchName": "feature"}, false},
				{"a tag build, with no branch", map[string]any{"branchName": nil}, false},
			},
		},
		{
			heading: "### Azure Pipelines",
			claims:  map[string]any{"sub": "sc://acme/app/stowhouse"},
			tries: []variant{
				{"the documented service connection", nil, true},
				{"another connection of the project", map[string]any{"sub": "sc://acme/app/azure-prod"}, false},
				{"a connection of the name in another project", map[string]any{"sub": "sc://acme/other/stowhouse"}, false},
				{"another organization", map[string]any{"sub": "sc://acme-evil/app/stowhouse"}, false},
				{"a longer name", map[string]any{"sub": "sc://acme/app/stowhouse-2"}, false},
			},
		},
	}
	const base = `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm-all, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
  - {name: npm-internal, format: npm, type: hosted}
auth:
  federation:
`
	for _, p := range platforms {
		t.Run(strings.TrimLeft(p.heading, "# "), func(t *testing.T) {
			rule, issuer, audience := ciDocRule(t, doc, p.heading)
			// As documented, with the platform's own issuer: the
			// configuration is valid.
			if _, err := config.Parse(strings.NewReader(base + rule)); err != nil {
				t.Fatalf("the documented rule is not valid configuration: %v\n%s", err, rule)
			}
			idp := testutil.NewOIDCProvider(t, "unused", false)
			cfg, err := config.Parse(strings.NewReader(base + strings.Replace(rule, "issuer: "+issuer, fmt.Sprintf("issuer: %q", idp.URL), 1)))
			if err != nil {
				t.Fatal(err)
			}
			a, err := New(Options{Config: cfg})
			if err != nil {
				t.Fatal(err)
			}
			mint := func(aud string, change map[string]any) string {
				c := map[string]any{}
				for k, v := range p.claims {
					c[k] = v
				}
				for k, v := range change {
					if v == nil {
						delete(c, k)
					} else {
						c[k] = v
					}
				}
				return idp.MintWorkloadToken(aud, c)
			}
			for _, v := range p.tries {
				tok := mint(audience, v.change)
				// The documented rules grant read and write on both
				// repositories; a token that matches no rule is known
				// (not 401) and granted nothing (403).
				want := 403
				if v.ok {
					want = 200
				}
				for _, repo := range []string{"npm-all", "npm-internal"} {
					if rec := do(t, a.Middleware(repo, principalEcho), "", "Bearer "+tok); rec.Code != want {
						t.Errorf("%s on %s: %d, want %d: %s", v.name, repo, rec.Code, want, rec.Body.String())
					}
				}
			}
			// A token of the right claims for another audience is refused
			// outright.
			if rec := do(t, a.Middleware("npm-all", principalEcho), "", "Bearer "+mint("https://other.example.com", nil)); rec.Code != 401 {
				t.Errorf("another audience: %d, want 401", rec.Code)
			}
			// And so is one that another issuer signed with the same
			// claims and audience.
			other := testutil.NewOIDCProvider(t, "unused", false)
			forged := other.MintWorkloadToken(audience, p.claims)
			if rec := do(t, a.Middleware("npm-all", principalEcho), "", "Bearer "+forged); rec.Code != 401 {
				t.Errorf("another issuer: %d, want 401", rec.Code)
			}
		})
	}
}
