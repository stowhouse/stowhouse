//go:build e2e

package chart_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/config"
)

type httpGet struct {
	Port   any    `yaml:"port"`
	Scheme string `yaml:"scheme"`
}

type probe struct {
	HTTPGet httpGet `yaml:"httpGet"`
}

// tlsObject has what server.tls changes in the chart's objects.
type tlsObject struct {
	Kind string            `yaml:"kind"`
	Data map[string]string `yaml:"data"`
	Spec struct {
		ExternalTrafficPolicy string `yaml:"externalTrafficPolicy"`
		Ports                 []struct {
			AppProtocol string `yaml:"appProtocol"`
			Port        int    `yaml:"port"`
		} `yaml:"ports"`
		Endpoints []struct {
			Scheme    string         `yaml:"scheme"`
			TLSConfig map[string]any `yaml:"tlsConfig"`
		} `yaml:"endpoints"`
		Groups []struct {
			Rules []struct {
				Alert string `yaml:"alert"`
			} `yaml:"rules"`
		} `yaml:"groups"`
		Template struct {
			Spec struct {
				Containers []struct {
					StartupProbe   probe            `yaml:"startupProbe"`
					LivenessProbe  probe            `yaml:"livenessProbe"`
					ReadinessProbe probe            `yaml:"readinessProbe"`
					VolumeMounts   []map[string]any `yaml:"volumeMounts"`
				} `yaml:"containers"`
				Volumes []map[string]any `yaml:"volumes"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

func tlsObjects(t *testing.T, values ...string) map[string]tlsObject {
	t.Helper()
	out, stderr, err := renderChart(t, append([]string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse"}, values...)...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr)
	}
	objs := map[string]tlsObject{}
	for dec := yaml.NewDecoder(strings.NewReader(out)); ; {
		var o tlsObject
		if err := dec.Decode(&o); errors.Is(err, io.EOF) {
			return objs
		} else if err != nil {
			t.Fatalf("decode helm output: %v", err)
		}
		objs[o.Kind] = o
	}
}

// tlsEntry is the entry called tls of a list of mounts or volumes.
func tlsEntry(list []map[string]any) map[string]any {
	for _, e := range list {
		if e["name"] == "tls" {
			return e
		}
	}
	return nil
}

var tlsExample = []string{"-f", productionValues, "-f", filepath.Join("charts", "stowhouse", "examples", "tls.yaml"), "--set", "image.tag=test"}

// TestTLSValues checks that with config.server.tls everything that reaches
// the pods uses https (ADR 0093), and that nothing does without it.
func TestTLSValues(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{false, true} {
		values, scheme, probes, app := []string{"-f", productionValues}, "http", "", ""
		if on {
			values, scheme, probes, app = tlsExample, "https", "HTTPS", "https"
		}
		objs := tlsObjects(t, values...)
		pod := objs["Deployment"].Spec.Template.Spec
		c := pod.Containers[0]
		for _, p := range []probe{c.StartupProbe, c.LivenessProbe, c.ReadinessProbe} {
			if p.HTTPGet.Port != "http" || p.HTTPGet.Scheme != probes {
				t.Errorf("tls %t: probe %+v", on, p)
			}
		}
		if p := objs["Service"].Spec.Ports[0]; p.AppProtocol != app {
			t.Errorf("tls %t: Service port %+v", on, p)
		}
		// Its NetworkPolicy lets the clients' networks in, by their addresses.
		if p := objs["Service"].Spec.ExternalTrafficPolicy; (p == "Local") != on || (p == "") == on {
			t.Errorf("tls %t: externalTrafficPolicy %q", on, p)
		}
		if e := objs["ServiceMonitor"].Spec.Endpoints[0]; e.Scheme != scheme || (e.TLSConfig["serverName"] != nil) != on {
			t.Errorf("tls %t: endpoint %+v", on, e)
		}
		alerts := 0
		for _, g := range objs["PrometheusRule"].Spec.Groups {
			for _, r := range g.Rules {
				if strings.HasPrefix(r.Alert, "StowhouseTLS") {
					alerts++
				}
			}
		}
		if (alerts == 2) != on || (alerts == 0) == on {
			t.Errorf("tls %t: %d alerts", on, alerts)
		}
		mount, volume := tlsEntry(c.VolumeMounts), tlsEntry(pod.Volumes)
		if !on {
			if mount != nil || volume != nil {
				t.Errorf("without tls: mount %v, volume %v", mount, volume)
			}
			continue
		}
		if mount["mountPath"] != "/etc/stowhouse/tls" || mount["readOnly"] != true || mount["subPath"] != nil {
			t.Errorf("mount = %v", mount)
		}
		s, _ := volume["secret"].(map[string]any)
		if items, _ := s["items"].([]any); s["secretName"] != "stowhouse-tls" || s["defaultMode"] != 0o440 || len(items) != 2 {
			t.Errorf("volume = %v", volume)
		}

		// make chart-config-check has no certificate, so the file is read here.
		path := filepath.Join(t.TempDir(), "stowhouse.yaml")
		if err := os.WriteFile(path, []byte(objs["ConfigMap"].Data["stowhouse.yaml"]), 0o600); err != nil {
			t.Fatal(err)
		}
		if cfg, err := config.Load(path); err != nil || cfg.Server.TLS == nil || cfg.Server.TLS.CertFile != "/etc/stowhouse/tls/tls.crt" {
			t.Errorf("config: %v", err)
		}
	}
}

// TestTLSOtherNames mounts other keys under other file names, a pair that the
// operator mounts, and a probe of another port.
func TestTLSOtherNames(t *testing.T) {
	t.Parallel()
	pod := tlsObjects(t, append(tlsExample, "--set", "tls.certKey=chain.pem", "--set", "tls.keyKey=key.pem",
		"--set", "config.server.tls.cert_file=/certs/a.pem", "--set", "config.server.tls.key_file=/certs/b.pem",
		"--set", "livenessProbe.httpGet.port=9000", "--set", "readinessProbe.httpGet.port=8080", "--set", "startupProbe.httpGet=null", "--set", "startupProbe.tcpSocket.port=http")...)
	spec := pod["Deployment"].Spec.Template.Spec
	s, _ := tlsEntry(spec.Volumes)["secret"].(map[string]any)
	got, err := yaml.Marshal(s["items"])
	if want := "- key: chain.pem\n  path: a.pem\n- key: key.pem\n  path: b.pem\n"; err != nil || string(got) != want {
		t.Errorf("items = %s, %v", got, err)
	}
	if m := tlsEntry(spec.Containers[0].VolumeMounts); m["mountPath"] != "/certs" {
		t.Errorf("mount = %v", m)
	}
	c := spec.Containers[0]
	if c.LivenessProbe.HTTPGet.Scheme != "" || c.ReadinessProbe.HTTPGet.Scheme != "HTTPS" || c.StartupProbe.HTTPGet.Scheme != "" {
		t.Errorf("probes = %+v %+v %+v", c.StartupProbe, c.LivenessProbe, c.ReadinessProbe)
	}

	own := tlsObjects(t, append(tlsExample, "--set", "tls.existingSecret=")...)
	if v := tlsEntry(own["Deployment"].Spec.Template.Spec.Volumes); v != nil {
		t.Errorf("without the Secret: volume %v", v)
	}
	if own["Service"].Spec.Ports[0].AppProtocol != "https" {
		t.Error("without the Secret the Service is not https")
	}
}

func TestTLSRefusals(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ set, want string }{
		"no pair":              {"config.server.tls=null", "needs config.server.tls.cert_file"},
		"no key":               {"config.server.tls.key_file=", "needs config.server.tls.cert_file"},
		"two directories":      {"config.server.tls.key_file=/etc/stowhouse/key/tls.key", "in one directory"},
		"one name":             {"config.server.tls.key_file=/etc/stowhouse/tls/tls.crt", "in one directory"},
		"relative":             {"config.server.tls.cert_file=tls/tls.crt", "in one directory"},
		"the tokens directory": {"config.auth.tokens_file=/etc/stowhouse/tls/tokens.yaml", "directory of its own"},
		"an old image":         {"image.tag=0.11.0", "config.server.tls needs a Stowhouse image newer than 0.11.0"},
		"no tlsConfig":         {"serviceMonitor.tlsConfig=null", "needs serviceMonitor.tlsConfig"},
		"a ClusterIP Service":  {"service.type=ClusterIP", "service.externalTrafficPolicy needs service.type"},
		"another policy":       {"service.externalTrafficPolicy=local", "externalTrafficPolicy"},
		"an http probe":        {"readinessProbe.httpGet.scheme=HTTP", "cannot work with config.server.tls"},
	} {
		args := append([]string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse"}, tlsExample...)
		if _, stderr, err := renderChart(t, append(args, "--set", tc.set)...); err == nil || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: err %v, stderr %q; want %q", name, err, stderr, tc.want)
		}
	}
}

func TestTLSNotes(t *testing.T) {
	t.Parallel()
	const warning = "the pods speak https only"
	for name, tc := range map[string]struct {
		values   []string
		contains string
		warns    bool
	}{
		"no base_url":        {[]string{"--set", "config.server.base_url="}, "https://stowhouse.stowhouse.svc.cluster.local/repository/npm", false},
		"no base_url, 8443":  {[]string{"--set", "config.server.base_url=", "--set", "service.port=8443"}, "https://stowhouse.stowhouse.svc.cluster.local:8443/repository/npm", false},
		"an HTTPRoute":       {[]string{"--set", "httpRoute.enabled=true"}, "BackendTLSPolicy", true},
		"an Ingress as well": {[]string{"--set", "ingress.enabled=true"}, "backend-protocol", true},
	} {
		args := append([]string{"install", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse", "--dry-run=client"}, tlsExample...)
		out, stderr, err := renderChart(t, append(args, tc.values...)...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, stderr)
		}
		if !strings.Contains(out, tc.contains) || strings.Contains(out, warning) != tc.warns {
			t.Errorf("%s: no %q in the notes, or warned = %t", name, tc.contains, !tc.warns)
		}
	}
}
