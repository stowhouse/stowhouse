//go:build e2e

package chart_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// The chart renders the NetworkPolicy's ipBlock entries from
// networkPolicy.egress.upstream.cidrs and .except. kubeconform (make
// chart-lint) checks only the schema, and the schema accepts an except entry
// the API server rejects: one of the other address family, outside the cidr,
// or not strictly narrower than it. These tests render the chart with helm
// and validate every egress ipBlock the way the API server's NetworkPolicy
// validation does (the ipBlock checks in k8s.io/kubernetes/pkg/apis/
// networking/validation), so a manifest the cluster would refuse fails here.

// Ports of the egress rules the chart renders. The default config has an S3
// blob store, so S3 and Postgres are rendered, and with no cidrs or peers
// each allows its port to any destination. The test moves the upstream rule
// to upstreamPort to tell it apart from S3's 443.
const (
	dnsPort      = 53
	postgresPort = 5432
	s3Port       = 443
	upstreamPort = 8443
)

// helmBin returns the helm to render with: bin/helm (make tools-chart) under
// the repository root, else helm on PATH. With neither, the test is skipped,
// or fails when STOWHOUSE_REQUIRE_CLIENTS=1 as the e2e tests do.
func helmBin(t *testing.T, root string) string {
	t.Helper()
	local := filepath.Join(root, "bin", "helm")
	if fi, err := os.Stat(local); err == nil && !fi.IsDir() {
		return local
	}
	return testutil.LookClient(t, "helm")
}

// repoRoot walks up from the test's directory to the one holding go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// manifest is the part of a rendered object these tests read.
type manifest struct {
	Kind string `yaml:"kind"`
	Spec struct {
		Egress []egressRule `yaml:"egress"`
	} `yaml:"spec"`
}

type egressRule struct {
	To    []peer `yaml:"to"`
	Ports []struct {
		Port int `yaml:"port"`
	} `yaml:"ports"`
}

type peer struct {
	IPBlock *ipBlock `yaml:"ipBlock"`
}

type ipBlock struct {
	CIDR   string   `yaml:"cidr"`
	Except []string `yaml:"except"`
}

// firstPort names a rule by its first port.
func (r egressRule) firstPort() int {
	if len(r.Ports) == 0 {
		return 0
	}
	return r.Ports[0].Port
}

// helmTemplate renders the chart with networkPolicy enabled, the upstream
// port moved to upstreamPort and the given upstream values, and returns the
// egress rules of the NetworkPolicy. A failed render returns helm's stderr.
func helmTemplate(t *testing.T, upstream map[string]any) ([]egressRule, string, error) {
	t.Helper()
	root := repoRoot(t)
	helm := helmBin(t, root)

	up := map[string]any{"ports": []int{upstreamPort}}
	for k, v := range upstream {
		up[k] = v
	}
	values := map[string]any{
		"networkPolicy": map[string]any{
			"enabled": true,
			"egress":  map[string]any{"upstream": up},
		},
	}
	// JSON is YAML, and a values file keeps a CIDR such as "::/0" a string
	// where --set would parse it.
	b, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	vf := filepath.Join(dir, "values.json")
	if err := os.WriteFile(vf, b, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), helm, "template", "stowhouse",
		filepath.Join(root, "charts", "stowhouse"),
		"--namespace", "stowhouse", "--set", "networkPolicy.enabled=true", "-f", vf)
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"HELM_CACHE_HOME="+filepath.Join(dir, "cache"),
		"HELM_CONFIG_HOME="+filepath.Join(dir, "config"),
		"HELM_DATA_HOME="+filepath.Join(dir, "data"),
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, stderr.String(), err
	}

	dec := yaml.NewDecoder(&stdout)
	for {
		var m manifest
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode helm output: %v", err)
		}
		if m.Kind == "NetworkPolicy" {
			return m.Spec.Egress, "", nil
		}
	}
	t.Fatal("helm template rendered no NetworkPolicy")
	return nil, "", nil
}

// validateIPBlock mirrors the API server's ipBlock validation: cidr is a
// valid CIDR, and every except entry is a valid CIDR of the same address
// family as cidr, inside it, with a strictly longer prefix.
func validateIPBlock(b ipBlock) []string {
	cidr, err := netip.ParsePrefix(b.CIDR)
	if err != nil {
		return []string{fmt.Sprintf("cidr %q is not a valid CIDR: %v", b.CIDR, err)}
	}
	var errs []string
	for _, e := range b.Except {
		ex, err := netip.ParsePrefix(e)
		if err != nil {
			errs = append(errs, fmt.Sprintf("except %q of %s is not a valid CIDR: %v", e, b.CIDR, err))
			continue
		}
		switch {
		case ex.Addr().Is4() != cidr.Addr().Is4():
			errs = append(errs, fmt.Sprintf("except %q is not the address family of cidr %s", e, b.CIDR))
		case !cidr.Masked().Contains(ex.Addr()):
			errs = append(errs, fmt.Sprintf("except %q is not within cidr %s", e, b.CIDR))
		case ex.Bits() <= cidr.Bits():
			errs = append(errs, fmt.Sprintf("except %q is not a strict subset of cidr %s", e, b.CIDR))
		}
	}
	return errs
}

func TestValidateIPBlock(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		block ipBlock
		bad   bool
	}{
		{"no except", ipBlock{CIDR: "0.0.0.0/0"}, false},
		{"v4 contained", ipBlock{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}, false},
		{"v6 contained", ipBlock{CIDR: "::/0", Except: []string{"fc00::/7"}}, false},
		{"bad cidr", ipBlock{CIDR: "10.0.0.0/33"}, true},
		{"bad except", ipBlock{CIDR: "0.0.0.0/0", Except: []string{"nonsense"}}, true},
		{"other family", ipBlock{CIDR: "0.0.0.0/0", Except: []string{"fc00::/7"}}, true},
		{"outside", ipBlock{CIDR: "10.0.0.0/8", Except: []string{"11.0.0.0/16"}}, true},
		{"equal", ipBlock{CIDR: "10.0.0.0/8", Except: []string{"10.0.0.0/8"}}, true},
		{"wider", ipBlock{CIDR: "10.1.0.0/16", Except: []string{"10.0.0.0/8"}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := validateIPBlock(tt.block); (len(got) > 0) != tt.bad {
				t.Errorf("validateIPBlock(%+v) = %v, want invalid=%v", tt.block, got, tt.bad)
			}
		})
	}
}

// block is an ipBlock the upstream rule must render.
type block struct {
	cidr   string
	except []string
}

var defaultExcept = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"}

func TestNetworkPolicyUpstreamIPBlocks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		upstream map[string]any
		// wantRules is the number of egress rules: DNS, Postgres and S3,
		// plus the upstream rule unless every cidr is dropped.
		wantRules int
		// want is the upstream rule's blocks in order; nil means the
		// rule is omitted.
		want []block
	}{
		{
			name:      "defaults put each family's exceptions under its own cidr",
			upstream:  nil,
			wantRules: 4,
			want: []block{
				{"0.0.0.0/0", []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}},
				{"::/0", []string{"fc00::/7", "fe80::/10"}},
			},
		},
		{
			name:      "narrow IPv4 cidr drops the exceptions it does not contain",
			upstream:  map[string]any{"cidrs": []string{"203.0.113.0/24"}, "except": defaultExcept},
			wantRules: 4,
			want:      []block{{"203.0.113.0/24", nil}},
		},
		{
			name: "contained exception is kept and the outside one is dropped",
			upstream: map[string]any{
				"cidrs":  []string{"198.51.100.0/24"},
				"except": []string{"198.51.100.128/25", "10.0.0.0/8"},
			},
			wantRules: 4,
			want:      []block{{"198.51.100.0/24", []string{"198.51.100.128/25"}}},
		},
		{
			name: "dual stack gives each block only its own family's contained exception",
			upstream: map[string]any{
				"cidrs":  []string{"198.51.100.0/24", "2001:db8::/32"},
				"except": []string{"198.51.100.128/25", "2001:db8:1::/48", "10.0.0.0/8", "fc00::/7"},
			},
			wantRules: 4,
			want: []block{
				{"198.51.100.0/24", []string{"198.51.100.128/25"}},
				{"2001:db8::/32", []string{"2001:db8:1::/48"}},
			},
		},
		{
			name: "exception wider than its cidr drops that peer and keeps the other",
			upstream: map[string]any{
				"cidrs":  []string{"10.1.0.0/16", "203.0.113.0/24"},
				"except": []string{"10.0.0.0/8"},
			},
			wantRules: 4,
			want:      []block{{"203.0.113.0/24", nil}},
		},
		{
			name: "exception equal to its cidr drops that peer",
			upstream: map[string]any{
				"cidrs":  []string{"10.0.0.0/8", "203.0.113.0/24"},
				"except": []string{"10.0.0.0/8"},
			},
			wantRules: 4,
			want:      []block{{"203.0.113.0/24", nil}},
		},
		{
			name: "every cidr dropped omits the upstream rule",
			upstream: map[string]any{
				"cidrs":  []string{"10.1.0.0/16", "10.0.0.0/8"},
				"except": []string{"10.0.0.0/8"},
			},
			wantRules: 3,
			want:      nil,
		},
		{
			name: "duplicate exceptions are emitted once",
			upstream: map[string]any{
				"except": []string{"10.0.0.0/8", "10.0.0.0/8", "fc00::/7", "fc00::/7", "10.0.0.0/8"},
			},
			wantRules: 4,
			want: []block{
				{"0.0.0.0/0", []string{"10.0.0.0/8"}},
				{"::/0", []string{"fc00::/7"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rules, stderr, err := helmTemplate(t, tt.upstream)
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, stderr)
			}
			checkRules(t, rules, tt.wantRules)

			up := ruleByPort(rules, upstreamPort)
			if tt.want == nil {
				if up != nil {
					t.Fatalf("upstream rule rendered, want it omitted: %+v", *up)
				}
				return
			}
			if up == nil {
				t.Fatalf("no upstream rule on port %d", upstreamPort)
			}
			var got []block
			for _, p := range up.To {
				if p.IPBlock == nil {
					t.Errorf("upstream peer is not an ipBlock: %+v", p)
					continue
				}
				got = append(got, block{p.IPBlock.CIDR, p.IPBlock.Except})
			}
			if len(got) != len(tt.want) {
				t.Fatalf("upstream blocks = %v, want %v", got, tt.want)
			}
			for i, w := range tt.want {
				if got[i].cidr != w.cidr {
					t.Errorf("block %d cidr = %q, want %q", i, got[i].cidr, w.cidr)
				}
				// Sorted and compared whole, so a duplicate or an
				// extra entry fails.
				g, wx := slices.Clone(got[i].except), slices.Clone(w.except)
				slices.Sort(g)
				slices.Sort(wx)
				if !slices.Equal(g, wx) {
					t.Errorf("block %d (%s) except = %v, want %v", i, w.cidr, got[i].except, w.except)
				}
			}
		})
	}
}

func TestNetworkPolicyInvalidUpstreamValues(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		upstream map[string]any
		// named is the value helm's error must mention.
		named string
	}{
		{"except over 32 bits", map[string]any{"except": []string{"10.0.0.0/33"}}, "10.0.0.0/33"},
		{"except not a CIDR", map[string]any{"except": []string{"nonsense"}}, "nonsense"},
		{"except over 128 bits", map[string]any{"except": []string{"2001:db8::/129"}}, "2001:db8::/129"},
		{"except without a prefix length", map[string]any{"except": []string{"10.0.0.1"}}, "10.0.0.1"},
		{"cidr not a CIDR", map[string]any{"cidrs": []string{"not-a-cidr"}}, "not-a-cidr"},
		{"cidr over 32 bits", map[string]any{"cidrs": []string{"203.0.113.0/33"}, "except": []string{}}, "203.0.113.0/33"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, stderr, err := helmTemplate(t, tt.upstream)
			if err == nil {
				t.Fatalf("helm template accepted %v, want an error naming %q", tt.upstream, tt.named)
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("helm template did not run: %v", err)
			}
			if !strings.Contains(stderr, tt.named) {
				t.Errorf("helm stderr does not name %q:\n%s", tt.named, stderr)
			}
		})
	}
}

// checkRules asserts the rule count; that a rule with no "to" (any
// destination) is only the Postgres or S3 one, which have no cidrs or peers
// configured, and that those two are exactly that; and that every ipBlock of
// every egress rule passes the API server's validation.
func checkRules(t *testing.T, rules []egressRule, want int) {
	t.Helper()
	if len(rules) != want {
		t.Errorf("rendered %d egress rules, want %d", len(rules), want)
	}
	for i, r := range rules {
		allowAll := r.firstPort() == postgresPort || r.firstPort() == s3Port
		if len(r.To) == 0 && !allowAll {
			t.Errorf("egress rule %d (port %d) has no to, which allows any destination", i, r.firstPort())
		}
		if len(r.To) > 0 && allowAll {
			t.Errorf("egress rule %d (port %d) has a to, but no cidrs or peers are set for it", i, r.firstPort())
		}
		for _, p := range r.To {
			if p.IPBlock == nil {
				continue
			}
			for _, msg := range validateIPBlock(*p.IPBlock) {
				t.Errorf("egress rule %d (port %d): invalid ipBlock: %s", i, r.firstPort(), msg)
			}
		}
	}
	for _, port := range []int{dnsPort, postgresPort, s3Port} {
		if ruleByPort(rules, port) == nil {
			t.Errorf("no egress rule on port %d", port)
		}
	}
}

// ruleByPort returns the egress rule whose first port is port, or nil.
func ruleByPort(rules []egressRule, port int) *egressRule {
	for i := range rules {
		if rules[i].firstPort() == port {
			return &rules[i]
		}
	}
	return nil
}
