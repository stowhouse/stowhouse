//go:build e2e

package chart_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The recommended production configuration is examples/production.yaml, which
// enables the NetworkPolicy and scopes every destination (docs/helm.md,
// "NetworkPolicy"). These tests render it with helm and pin the policy it
// produces: both directions isolated, ingress from the gateway and
// Prometheus namespaces only, and egress to DNS, PostgreSQL, S3 and the
// upstreams with no rule that allows any destination. Weakening the example
// (an empty peer list, a dropped selector) fails here. The policy is on by
// default (chart 0.8.0); disabling it, the opt-out for a CNI that cannot
// enforce it, renders none and the release notes warn.

const productionValues = "charts/stowhouse/examples/production.yaml"

// npObject is the part of a rendered object these tests read.
type npObject struct {
	Kind string `yaml:"kind"`
	Spec struct {
		PodSelector npSelector `yaml:"podSelector"`
		PolicyTypes []string   `yaml:"policyTypes"`
		Ingress     []npRule   `yaml:"ingress"`
		Egress      []npRule   `yaml:"egress"`
	} `yaml:"spec"`
}

type npSelector struct {
	MatchLabels map[string]string `yaml:"matchLabels"`
}

type npRule struct {
	From  []npPeer `yaml:"from"`
	To    []npPeer `yaml:"to"`
	Ports []struct {
		Port     any    `yaml:"port"`
		Protocol string `yaml:"protocol"`
	} `yaml:"ports"`
}

type npPeer struct {
	IPBlock           *ipBlock    `yaml:"ipBlock"`
	NamespaceSelector *npSelector `yaml:"namespaceSelector"`
	PodSelector       *npSelector `yaml:"podSelector"`
}

// labels formats a selector's labels in a stable order.
func (s *npSelector) labels() string {
	if s == nil {
		return "-"
	}
	var kv []string
	for k, v := range s.MatchLabels {
		kv = append(kv, k+"="+v)
	}
	slices.Sort(kv)
	return strings.Join(kv, ",")
}

// String names a peer the way the expectations below write it.
func (p npPeer) String() string {
	if p.IPBlock != nil {
		if len(p.IPBlock.Except) == 0 {
			return "ipBlock " + p.IPBlock.CIDR
		}
		return fmt.Sprintf("ipBlock %s except %s", p.IPBlock.CIDR, strings.Join(p.IPBlock.Except, ","))
	}
	return fmt.Sprintf("ns[%s] pod[%s]", p.NamespaceSelector.labels(), p.PodSelector.labels())
}

// summary is a rule as ports ("443/TCP") and peers, from or to.
type summary struct {
	ports []string
	peers []string
}

func summarize(rules []npRule, ingress bool) []summary {
	var out []summary
	for _, r := range rules {
		var s summary
		for _, p := range r.Ports {
			s.ports = append(s.ports, fmt.Sprintf("%v/%s", p.Port, p.Protocol))
		}
		peers := r.To
		if ingress {
			peers = r.From
		}
		for _, p := range peers {
			s.peers = append(s.peers, p.String())
		}
		out = append(out, s)
	}
	return out
}

func equalSummaries(a, b []summary) bool {
	return slices.EqualFunc(a, b, func(x, y summary) bool {
		return slices.Equal(x.ports, y.ports) && slices.Equal(x.peers, y.peers)
	})
}

// renderChart runs helm in the repository root with its own cache and config
// directories, and returns stdout. A failed run returns helm's stderr.
func renderChart(t *testing.T, helmArgs ...string) (string, string, error) {
	t.Helper()
	root := repoRoot(t)
	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), helmBin(t, root), helmArgs...) //nolint:gosec // The test names the helm arguments.
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"HELM_CACHE_HOME="+filepath.Join(dir, "cache"),
		"HELM_CONFIG_HOME="+filepath.Join(dir, "config"),
		"HELM_DATA_HOME="+filepath.Join(dir, "data"),
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// networkPolicies renders the chart with values and returns its NetworkPolicy
// objects.
func networkPolicies(t *testing.T, values ...string) []npObject {
	t.Helper()
	args := []string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse"}
	args = append(args, values...)
	out, stderr, err := renderChart(t, args...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr)
	}
	var found []npObject
	dec := yaml.NewDecoder(strings.NewReader(out))
	for {
		var o npObject
		if err := dec.Decode(&o); err != nil {
			if errors.Is(err, io.EOF) {
				return found
			}
			t.Fatalf("decode helm output: %v", err)
		}
		if o.Kind == "NetworkPolicy" {
			found = append(found, o)
		}
	}
}

// onePolicy is networkPolicies that wants exactly one.
func onePolicy(t *testing.T, values ...string) npObject {
	t.Helper()
	nps := networkPolicies(t, values...)
	if len(nps) != 1 {
		t.Fatalf("rendered %d NetworkPolicy objects, want 1", len(nps))
	}
	return nps[0]
}

const (
	nsLabel      = "kubernetes.io/metadata.name"
	dnsPeer      = "ns[" + nsLabel + "=kube-system] pod[k8s-app=kube-dns]"
	postgresPeer = "ns[" + nsLabel + "=databases] pod[cnpg.io/cluster=stowhouse]"
	s3Peer       = "ipBlock 10.10.80.0/24"
	upstreamV4   = "ipBlock 0.0.0.0/0 except 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16"
	upstreamV6   = "ipBlock ::/0 except fc00::/7,fe80::/10"
)

// checkEgressScoped fails on an egress rule that allows any destination (no
// to), and on an ipBlock the API server would refuse.
func checkEgressScoped(t *testing.T, np npObject) {
	t.Helper()
	for i, r := range np.Spec.Egress {
		if len(r.To) == 0 {
			t.Errorf("egress rule %d has no to, which allows any destination: %+v", i, r.Ports)
		}
		for _, p := range r.To {
			if p.IPBlock == nil {
				continue
			}
			for _, msg := range validateIPBlock(*p.IPBlock) {
				t.Errorf("egress rule %d: invalid ipBlock: %s", i, msg)
			}
		}
	}
}

func TestProductionNetworkPolicy(t *testing.T) {
	t.Parallel()
	np := onePolicy(t, "-f", productionValues)

	if len(np.Spec.PodSelector.MatchLabels) == 0 {
		t.Error("podSelector selects every pod in the namespace, want the chart's pods")
	}
	if want := []string{"Ingress", "Egress"}; !slices.Equal(np.Spec.PolicyTypes, want) {
		t.Errorf("policyTypes = %v, want %v", np.Spec.PolicyTypes, want)
	}

	wantIngress := []summary{{
		ports: []string{"http/TCP"},
		peers: []string{
			"ns[" + nsLabel + "=envoy-gateway-system] pod[-]",
			"ns[" + nsLabel + "=monitoring] pod[-]",
		},
	}}
	if got := summarize(np.Spec.Ingress, true); !equalSummaries(got, wantIngress) {
		t.Errorf("ingress = %+v, want %+v", got, wantIngress)
	}

	wantEgress := []summary{
		{ports: []string{"53/UDP", "53/TCP"}, peers: []string{dnsPeer}},
		{ports: []string{"5432/TCP"}, peers: []string{postgresPeer}},
		{ports: []string{"443/TCP"}, peers: []string{s3Peer}},
		{ports: []string{"443/TCP"}, peers: []string{upstreamV4, upstreamV6}},
	}
	if got := summarize(np.Spec.Egress, false); !equalSummaries(got, wantEgress) {
		t.Errorf("egress = %+v, want %+v", got, wantEgress)
	}
	checkEgressScoped(t, np)
}

// With the web UI the pods also reach the OIDC issuer. production.yaml and
// ui.yaml name a public issuer, covered by the upstream rule; a private one
// gets a rule of its own, as in docs/helm.md.
func TestProductionNetworkPolicyWithUI(t *testing.T) {
	t.Parallel()
	np := onePolicy(t, "-f", productionValues, "-f", "charts/stowhouse/examples/ui.yaml",
		"--set", "networkPolicy.egress.oidc.cidrs={203.0.113.0/24}")

	got := summarize(np.Spec.Egress, false)
	want := []summary{
		{ports: []string{"53/UDP", "53/TCP"}, peers: []string{dnsPeer}},
		{ports: []string{"5432/TCP"}, peers: []string{postgresPeer}},
		{ports: []string{"443/TCP"}, peers: []string{s3Peer}},
		{ports: []string{"443/TCP"}, peers: []string{upstreamV4, upstreamV6}},
		{ports: []string{"443/TCP"}, peers: []string{"ipBlock 203.0.113.0/24"}},
	}
	if !equalSummaries(got, want) {
		t.Errorf("egress = %+v, want %+v", got, want)
	}
	checkEgressScoped(t, np)
}

// The chart default renders the policy: ingress to the HTTP port from any
// source, egress to DNS, PostgreSQL and S3 on their ports, and the upstreams
// on 443 outside private, link-local and cloud-metadata ranges. The default
// has no Postgres or S3 destination to name, so those two rules allow their
// port to any destination until the values scope them.
func TestNetworkPolicyDefault(t *testing.T) {
	t.Parallel()
	np := onePolicy(t)

	if want := []string{"Ingress", "Egress"}; !slices.Equal(np.Spec.PolicyTypes, want) {
		t.Errorf("policyTypes = %v, want %v", np.Spec.PolicyTypes, want)
	}
	wantIngress := []summary{{ports: []string{"http/TCP"}}}
	if got := summarize(np.Spec.Ingress, true); !equalSummaries(got, wantIngress) {
		t.Errorf("ingress = %+v, want %+v", got, wantIngress)
	}
	wantEgress := []summary{
		{ports: []string{"53/UDP", "53/TCP"}, peers: []string{dnsPeer}},
		{ports: []string{"5432/TCP"}},
		{ports: []string{"443/TCP"}},
		{ports: []string{"443/TCP"}, peers: []string{upstreamV4, upstreamV6}},
	}
	if got := summarize(np.Spec.Egress, false); !equalSummaries(got, wantEgress) {
		t.Errorf("egress = %+v, want %+v", got, wantEgress)
	}
}

// networkPolicy.enabled=false is the opt-out: no policy is rendered, over the
// chart default or the production example.
func TestNetworkPolicyOptOut(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		values []string
	}{
		{"chart default with the opt-out", []string{"--set", "networkPolicy.enabled=false"}},
		{"production example with the opt-out", []string{"-f", productionValues, "--set", "networkPolicy.enabled=false"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if nps := networkPolicies(t, tt.values...); len(nps) != 0 {
				t.Errorf("rendered %d NetworkPolicy objects, want none", len(nps))
			}
		})
	}
}

// The release notes warn when no policy is rendered, since a disabled policy
// leaves the pods unrestricted unless the cluster applies another. With the
// policy on by default, only an explicit opt-out warns. helm
// template does not print the notes; a client-side dry run install does.
func TestNetworkPolicyNotesWarning(t *testing.T) {
	t.Parallel()
	const warning = "WARNING: networkPolicy.enabled is false"
	tests := []struct {
		name   string
		values []string
		want   bool
	}{
		{"chart default", nil, false},
		{"chart default with the opt-out", []string{"--set", "networkPolicy.enabled=false"}, true},
		{"production example", []string{"-f", productionValues}, false},
		{"production example with the opt-out", []string{"-f", productionValues, "--set", "networkPolicy.enabled=false"}, true},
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
