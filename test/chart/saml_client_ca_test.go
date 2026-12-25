//go:build e2e

package chart_test

import (
	"path/filepath"
	"strings"
	"testing"
)

// samlValues turns the UI on with one SAML provider and nothing else to
// sign in with.
const samlValues = "config.server.base_url=https://stowhouse.example.com,config.ui.enabled=true," +
	"config.ui.saml_providers[0].name=corp,config.ui.saml_providers[0].idp_entity_id=https://idp.example.com/metadata," +
	"config.ui.saml_providers[0].admin_groups[0]=admins,"

// TestSAMLProviders: the values schema takes config.ui.saml_providers (ADR
// 0138), which alone is enough to sign in with; the keys reach the
// configuration file; an image that does not know them, a key the server
// does not have, and a metadata address the NetworkPolicy cannot reach are
// refused.
func TestSAMLProviders(t *testing.T) {
	const file = samlValues + "config.ui.saml_providers[0].idp_metadata_file=/etc/stowhouse/saml/idp.xml"
	const url = samlValues + "config.ui.saml_providers[0].idp_metadata_url=https://idp.example.com/metadata"
	out, stderr, err := renderBlobChart(t, "--set", file+",config.ui.saml_providers[0].clock_skew=30s,config.ui.saml_providers[0].allow_idp_initiated=false", "--set", "image.tag=0.12.0")
	if err != nil {
		t.Fatalf("a SAML provider: %v\n%s", err, stderr)
	}
	for _, want := range []string{"saml_providers:", "idp_entity_id: https://idp.example.com/metadata", "idp_metadata_file: /etc/stowhouse/saml/idp.xml", "clock_skew: 30s"} {
		if !strings.Contains(out, want) {
			t.Errorf("the configuration file lacks %q", want)
		}
	}
	// No OIDC client secret is asked for or rendered.
	if strings.Contains(out, "STOWHOUSE_OIDC_CLIENT_SECRET") {
		t.Error("an OIDC client secret is rendered for a SAML-only UI")
	}
	for set, want := range map[string]string{
		file + ",image.tag=0.11.0": "config.ui.saml_providers needs a Stowhouse image newer than 0.11.0",
		file + ",config.ui.saml_providers[0].idp_metadata=x,image.tag=0.12.0":              "idp_metadata",
		samlValues + "image.tag=0.12.0":                                                    "saml_providers",
		file + ",config.ui.saml_providers[0].idp_metadata_file=relative,image.tag=0.12.0":  "idp_metadata_file",
		file + ",config.ui.saml_providers[0].request_signing_key_env=a b,image.tag=0.12.0": "request_signing_key_env",
	} {
		if _, stderr, err := renderBlobChart(t, "--set", set); err == nil || !strings.Contains(stderr, want) {
			t.Errorf("%s: err %v, want one with %q\n%s", set, err, want, stderr)
		}
	}
	// The default egress reaches a public identity provider. With that
	// closed, the metadata address needs a rule of its own.
	const closed = "networkPolicy.egress.upstream.cidrs=null"
	if _, stderr, err := renderBlobChart(t, "--set", url+",image.tag=0.12.0"); err != nil {
		t.Errorf("a metadata address with the default egress: %v\n%s", err, stderr)
	}
	if _, stderr, err := renderBlobChart(t, "--set", url+",image.tag=0.12.0", "--set", closed); err == nil || !strings.Contains(stderr, "networkPolicy.egress.extra") {
		t.Errorf("a metadata address no egress rule reaches: %v\n%s", err, stderr)
	}
	if _, stderr, err := renderBlobChart(t, "--set", url+",image.tag=0.12.0", "--set", closed, "--set", "networkPolicy.egress.extra[0].to[0].ipBlock.cidr=203.0.113.7/32"); err != nil {
		t.Errorf("a metadata address with an egress rule: %v\n%s", err, stderr)
	}
	if _, stderr, err := renderBlobChart(t, "--set", file+",image.tag=0.12.0", "--set", closed); err != nil {
		t.Errorf("a metadata file needs no egress: %v\n%s", err, stderr)
	}
}

// clientCAEntry is the entry called client-ca of a list of mounts or volumes.
func clientCAEntry(list []map[string]any) map[string]any {
	for _, e := range list {
		if e["name"] == "client-ca" {
			return e
		}
	}
	return nil
}

// TestClientCAMount: tls.clientCA mounts the authorities of
// config.server.tls.client_auth (ADR 0142) where ca_file says, from a
// Secret or a ConfigMap, with the revocation lists beside them; nothing is
// mounted without it; and what cannot work is refused.
func TestClientCAMount(t *testing.T) {
	t.Parallel()
	const auth = "config.server.tls.client_auth.mode=request,config.server.tls.client_auth.ca_file=/etc/stowhouse/client-ca/ca.crt"
	with := func(sets ...string) []string {
		v := append([]string{}, tlsExample...)
		for _, s := range sets {
			v = append(v, "--set", s)
		}
		return v
	}
	pod := tlsObjects(t, tlsExample...)["Deployment"].Spec.Template.Spec
	if clientCAEntry(pod.Volumes) != nil || clientCAEntry(pod.Containers[0].VolumeMounts) != nil {
		t.Error("a client CA is mounted without tls.clientCA")
	}
	// Set without tls.clientCA: the operator's to mount.
	pod = tlsObjects(t, with(auth)...)["Deployment"].Spec.Template.Spec
	if clientCAEntry(pod.Volumes) != nil {
		t.Error("a client CA volume without tls.clientCA")
	}

	pod = tlsObjects(t, with(auth, "tls.clientCA.existingConfigMap=client-cas")...)["Deployment"].Spec.Template.Spec
	mount, volume := clientCAEntry(pod.Containers[0].VolumeMounts), clientCAEntry(pod.Volumes)
	if mount["mountPath"] != "/etc/stowhouse/client-ca" || mount["readOnly"] != true || mount["subPath"] != nil {
		t.Errorf("mount = %v", mount)
	}
	cm, _ := volume["configMap"].(map[string]any)
	items, _ := cm["items"].([]any)
	if cm["name"] != "client-cas" || len(items) != 1 || volume["secret"] != nil {
		t.Fatalf("volume = %v", volume)
	}
	if it, _ := items[0].(map[string]any); it["key"] != "ca.crt" || it["path"] != "ca.crt" {
		t.Errorf("items = %v", items)
	}

	pod = tlsObjects(t, with(auth+",config.server.tls.client_auth.crl_file=/etc/stowhouse/client-ca/clients.crl",
		"tls.clientCA.existingSecret=client-cas", "tls.clientCA.caKey=bundle.pem", "tls.clientCA.crlKey=crl.pem")...)["Deployment"].Spec.Template.Spec
	sec, _ := clientCAEntry(pod.Volumes)["secret"].(map[string]any)
	items, _ = sec["items"].([]any)
	if sec["secretName"] != "client-cas" || sec["defaultMode"] != 0o440 || len(items) != 2 {
		t.Fatalf("secret volume = %v", sec)
	}
	if a, b := items[0].(map[string]any), items[1].(map[string]any); a["key"] != "bundle.pem" || a["path"] != "ca.crt" || b["key"] != "crl.pem" || b["path"] != "clients.crl" {
		t.Errorf("items = %v", items)
	}

	chart := filepath.Join("charts", "stowhouse")
	for name, tc := range map[string]struct {
		sets []string
		want string
	}{
		"both objects":       {[]string{auth, "tls.clientCA.existingSecret=a", "tls.clientCA.existingConfigMap=b"}, "both set"},
		"no client_auth":     {[]string{"tls.clientCA.existingSecret=a"}, "tls.clientCA needs config.server.tls.client_auth"},
		"mode off":           {[]string{"config.server.tls.client_auth.mode=off,config.server.tls.client_auth.ca_file=/etc/stowhouse/client-ca/ca.crt", "tls.clientCA.existingSecret=a"}, "tls.clientCA needs"},
		"the tls directory":  {[]string{"config.server.tls.client_auth.mode=request,config.server.tls.client_auth.ca_file=/etc/stowhouse/tls/clients.pem", "tls.clientCA.existingSecret=a"}, "needs a directory of its own"},
		"the config's":       {[]string{"config.server.tls.client_auth.mode=request,config.server.tls.client_auth.ca_file=/etc/stowhouse/config/ca.crt", "tls.clientCA.existingSecret=a"}, "needs a directory of its own"},
		"crl without key":    {[]string{auth + ",config.server.tls.client_auth.crl_file=/etc/stowhouse/client-ca/c.crl", "tls.clientCA.existingSecret=a"}, "needs tls.clientCA.crlKey"},
		"crl key, no file":   {[]string{auth, "tls.clientCA.existingSecret=a", "tls.clientCA.crlKey=crl.pem"}, "tls.clientCA.crlKey needs"},
		"crl elsewhere":      {[]string{auth + ",config.server.tls.client_auth.crl_file=/etc/other/c.crl", "tls.clientCA.existingSecret=a", "tls.clientCA.crlKey=crl.pem"}, "tls.clientCA.crlKey needs"},
		"require and probes": {[]string{"config.server.tls.client_auth.mode=require,config.server.tls.client_auth.ca_file=/etc/stowhouse/client-ca/ca.crt", "tls.clientCA.existingSecret=a"}, "refuses the kubelet"},
		"unknown key":        {[]string{auth, "tls.clientCA.secret=a"}, "clientCA"},
	} {
		args := append([]string{"template", "stowhouse", chart, "--namespace", "stowhouse"}, with(tc.sets...)...)
		if _, stderr, err := renderChart(t, args...); err == nil || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: err %v, want one with %q\n%s", name, err, tc.want, stderr)
		}
	}
}
