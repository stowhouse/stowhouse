//go:build e2e

package chart_test

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// /metrics is served on the API port and is unauthenticated unless
// config.metrics.require_token (docs/helm.md, "Metrics"). The production
// example requires the token, scrapes with one from a Secret and routes only
// the client-facing prefixes through the Gateway, so /metrics is never
// public. These tests pin that, the render-time refusal of require_token
// without a token source (mirroring stowhouse's own config validation) and
// the release-notes warning for a routed, unauthenticated metrics path.

const uiValues = "charts/stowhouse/examples/ui.yaml"

// routeMatch is one HTTPRouteMatch path.
type routeMatch struct {
	Path *struct {
		Type  string `yaml:"type"`
		Value string `yaml:"value"`
	} `yaml:"path"`
}

// metricsObjects is what the tests read from a render: the stowhouse config
// in the ConfigMap, the ServiceMonitor's endpoints and the HTTPRoute's
// matches.
type metricsObjects struct {
	config   map[string]any
	monitors []map[string]any
	matches  [][]routeMatch
}

func renderMetricsObjects(t *testing.T, values ...string) metricsObjects {
	t.Helper()
	args := []string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse"}
	out, stderr, err := renderChart(t, append(args, values...)...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr)
	}
	var got metricsObjects
	dec := yaml.NewDecoder(strings.NewReader(out))
	for {
		var o struct {
			Kind string            `yaml:"kind"`
			Data map[string]string `yaml:"data"`
			Spec struct {
				Endpoints []map[string]any `yaml:"endpoints"`
				Rules     []struct {
					Matches []routeMatch `yaml:"matches"`
				} `yaml:"rules"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&o); err != nil {
			if errors.Is(err, io.EOF) {
				return got
			}
			t.Fatalf("decode helm output: %v", err)
		}
		switch o.Kind {
		case "ConfigMap":
			if err := yaml.Unmarshal([]byte(o.Data["stowhouse.yaml"]), &got.config); err != nil {
				t.Fatalf("decode stowhouse.yaml: %v", err)
			}
		case "ServiceMonitor":
			got.monitors = append(got.monitors, o.Spec.Endpoints...)
		case "HTTPRoute":
			for _, r := range o.Spec.Rules {
				got.matches = append(got.matches, r.Matches)
			}
		}
	}
}

// routes reports whether an HTTPRoute rule with these matches sends path to
// the backend, as the Gateway API defines it: no matches, or a match
// without a path, is PathPrefix "/"; PathPrefix matches by path element
// with a trailing "/" ignored; Exact matches the whole path. Any other type
// counts as routing everything.
func routes(matches []routeMatch, path string) bool {
	if len(matches) == 0 {
		return true
	}
	for _, m := range matches {
		if m.Path == nil {
			return true
		}
		switch m.Path.Type {
		case "Exact":
			if m.Path.Value == path {
				return true
			}
		case "PathPrefix", "":
			p := strings.TrimSuffix(m.Path.Value, "/")
			if p == "" || path == p || strings.HasPrefix(path, p+"/") {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func TestProductionMetricsNotPublic(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		values   []string
		routed   []string
		unrouted []string
	}{
		{
			name:     "production example",
			values:   []string{"-f", productionValues},
			routed:   []string{"/repository/npm/react", "/v2/", "/v2/team/app/manifests/1.0", "/api/v1/promotions", "/api/v1/hosted/h/sboms/a/1.0"},
			unrouted: []string{"/metrics", "/healthz", "/readyz", "/version", "/ui/", "/"},
		},
		{
			name:     "production example with the UI",
			values:   []string{"-f", productionValues, "-f", uiValues},
			routed:   []string{"/repository/npm/react", "/v2/", "/api/v1/repositories", "/ui/", "/ui/auth/callback", "/"},
			unrouted: []string{"/metrics", "/healthz", "/readyz", "/version"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := renderMetricsObjects(t, tt.values...)

			metrics, _ := got.config["metrics"].(map[string]any)
			if metrics["require_token"] != true {
				t.Errorf("config.metrics = %v, want require_token: true", metrics)
			}
			if len(got.monitors) != 1 {
				t.Fatalf("ServiceMonitor endpoints = %v, want one", got.monitors)
			}
			authz, _ := got.monitors[0]["authorization"].(map[string]any)
			creds, _ := authz["credentials"].(map[string]any)
			if authz["type"] != "Bearer" || creds["name"] == nil || creds["key"] == nil {
				t.Errorf("ServiceMonitor authorization = %v, want a Bearer token from a Secret", authz)
			}

			if len(got.matches) != 1 {
				t.Fatalf("HTTPRoute rules = %d, want 1", len(got.matches))
			}
			for _, p := range tt.routed {
				if !routes(got.matches[0], p) {
					t.Errorf("HTTPRoute does not route %s, which clients need", p)
				}
			}
			for _, p := range tt.unrouted {
				if routes(got.matches[0], p) {
					t.Errorf("HTTPRoute routes %s, want it kept off the Gateway", p)
				}
			}
		})
	}
}

// The routes helper itself, on the Gateway API's own examples.
func TestRoutes(t *testing.T) {
	t.Parallel()
	prefix := func(v string) routeMatch {
		var m routeMatch
		m.Path = &struct {
			Type  string `yaml:"type"`
			Value string `yaml:"value"`
		}{"PathPrefix", v}
		return m
	}
	tests := []struct {
		matches []routeMatch
		path    string
		want    bool
	}{
		{nil, "/metrics", true},
		{[]routeMatch{{}}, "/metrics", true},
		{[]routeMatch{prefix("/")}, "/metrics", true},
		{[]routeMatch{prefix("/foo")}, "/foo/bar", true},
		{[]routeMatch{prefix("/foo/")}, "/foo", true},
		{[]routeMatch{prefix("/foo")}, "/foobar", false},
		{[]routeMatch{prefix("/met")}, "/metrics", false},
	}
	for _, tt := range tests {
		if got := routes(tt.matches, tt.path); got != tt.want {
			t.Errorf("routes(%+v, %q) = %v, want %v", tt.matches, tt.path, got, tt.want)
		}
	}
}

// config.metrics.require_token without auth.tokens, auth.tokens_file or
// auth.federation fails the render, as stowhouse's config validation fails
// startup; with any one of them it renders.
func TestMetricsRequireTokenNeedsTokenSource(t *testing.T) {
	t.Parallel()
	const msg = "config.metrics.require_token needs config.auth.tokens, config.auth.tokens_file or config.auth.federation"
	noFile := []string{"--set", "config.metrics.require_token=true", "--set", "config.auth.tokens_file="}
	tests := []struct {
		name   string
		values []string
		fails  bool
	}{
		{"tokens_file (chart default)", []string{"--set", "config.metrics.require_token=true"}, false},
		{"no token source", noFile, true},
		{"no token source, anonymous read", append([]string{"--set", "config.auth.anonymous_read=true"}, noFile...), true},
		{"inline tokens", append([]string{"--set-json", `config.auth.tokens=[{"name":"prom","sha256":"` + strings.Repeat("a", 64) + `","repositories":["*"]}]`}, noFile...), false},
		{"federation", append([]string{"--set-json", `config.auth.federation=[{"name":"k8s"}]`}, noFile...), false},
		{"require_token off, no token source", []string{"--set", "config.auth.tokens_file=", "--set", "config.auth.anonymous_read=true"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			args := []string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse"}
			_, stderr, err := renderChart(t, append(args, tt.values...)...)
			if tt.fails {
				if err == nil {
					t.Fatal("helm template succeeded, want failure")
				}
				if !strings.Contains(stderr, msg) {
					t.Errorf("stderr does not explain the failure:\n%s", stderr)
				}
				return
			}
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, stderr)
			}
		})
	}
}

// The release notes warn when the metrics path is unauthenticated and an
// HTTPRoute or Ingress may route it, and stay quiet when the token is
// required or the routes leave the path out.
func TestMetricsNotesWarning(t *testing.T) {
	t.Parallel()
	const warning = "is unauthenticated (config.metrics.require_token is"
	route := []string{"--set", "httpRoute.enabled=true", "--set", "httpRoute.parentRefs[0].name=gw"}
	tests := []struct {
		name   string
		values []string
		want   bool
	}{
		{"chart default, nothing routed", nil, false},
		{"HTTPRoute on /", route, true},
		{"HTTPRoute on /, token required", append([]string{"--set", "config.metrics.require_token=true"}, route...), false},
		{"HTTPRoute on /, metrics off", append([]string{"--set", "config.metrics.enabled=false"}, route...), false},
		{"HTTPRoute on API prefixes", append([]string{"--set-json", `httpRoute.matches=[{"path":{"type":"PathPrefix","value":"/repository"}}]`}, route...), false},
		{"HTTPRoute prefix sharing characters, not a path element, with the metrics path", append([]string{"--set-json", `httpRoute.matches=[{"path":{"type":"PathPrefix","value":"/repository"}}]`, "--set", "config.metrics.path=/repository-metrics/x"}, route...), false},
		{"HTTPRoute on a regular expression", append([]string{"--set-json", `httpRoute.matches=[{"path":{"type":"RegularExpression","value":"/repo.*"}}]`}, route...), true},
		{"Ingress on /", []string{"--set", "ingress.enabled=true"}, true},
		{"production example", []string{"-f", productionValues}, false},
		{"production example without the token", []string{"-f", productionValues, "--set", "config.metrics.require_token=false", "--set", "serviceMonitor.authorization=null"}, false},
		{"full: production example with an Ingress on /", []string{"-f", productionValues, "--set", "ingress.enabled=true", "--set", "config.metrics.require_token=false", "--set", "serviceMonitor.authorization=null"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			args := []string{"install", "stowhouse", filepath.Join("charts", "stowhouse"),
				"--namespace", "stowhouse", "--dry-run=client"}
			out, stderr, err := renderChart(t, append(args, tt.values...)...)
			if err != nil {
				t.Fatalf("helm install --dry-run=client: %v\n%s", err, stderr)
			}
			if got := strings.Contains(out, warning); got != tt.want {
				t.Errorf("notes contain %q = %v, want %v", warning, got, tt.want)
			}
		})
	}
}
