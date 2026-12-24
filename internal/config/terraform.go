package config

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// TerraformSettings configures a terraform repository (ADR 0097).
type TerraformSettings struct {
	// Hostname is the host name source addresses give the registry a proxy
	// repository serves ("registry.terraform.io" in
	// registry.terraform.io/hashicorp/random), with a port when they have
	// one. Clients ask a network mirror for providers by it, and the proxy
	// answers for no other. Default: the host of upstream.url; set it when
	// the upstream is reached under another name, such as another
	// stowhouse. Proxy only.
	Hostname string `yaml:"hostname,omitempty"`
	// SigningKeyEnv names the environment variable holding the armored,
	// passphrase-less OpenPGP secret key a hosted repository signs its
	// providers' checksums with, so the key never sits in the configuration
	// itself. Without it providers are served to a network mirror only,
	// which needs no signature. Hosted only.
	SigningKeyEnv string `yaml:"signing_key_env,omitempty"`
}

// runtimeTerraformSigningMsg refuses signing_key_env in a runtime
// repository, as runtimeRPMSigningMsg does.
const runtimeTerraformSigningMsg = "a runtime repository cannot read the server's environment; configure a signing hosted repository in the configuration file, or leave the key out and serve providers through a network mirror"

// TerraformHostname returns the host name source addresses give the
// registry that proxy repository r serves.
func (r Repository) TerraformHostname() string {
	if r.Terraform != nil && r.Terraform.Hostname != "" {
		return r.Terraform.Hostname
	}
	u, err := url.Parse(r.Upstream.URL)
	if err != nil {
		return ""
	}
	if u.Scheme == "https" && u.Port() == "443" {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(u.Host)
}

// isTerraformHostname reports whether s is a host name as a source address
// spells it: lowercase, with a port unless it is 443.
func isTerraformHostname(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return IsHostname(s)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return IsHostname(host) && err == nil && n > 0 && n != 443 && port == strconv.FormatUint(n, 10)
}

// terraformRepository validates the format-specific constraints of r, a
// terraform repository at path.
func (v *validator) terraformRepository(path string, r *Repository) {
	s := r.Terraform
	if s == nil {
		return
	}
	switch p := path + ".terraform.hostname"; {
	case s.Hostname == "":
	case r.Type != TypeProxy:
		v.add(p, "set only when type is %s: other repositories answer for every host name", TypeProxy)
	case !isTerraformHostname(s.Hostname):
		v.add(p, "%q must be a host name as source addresses spell it, such as registry.terraform.io: lowercase, without scheme or path, and with a port only when it is not 443", s.Hostname)
	}
	switch p := path + ".terraform.signing_key_env"; {
	case s.SigningKeyEnv == "":
	case r.Type != TypeHosted:
		v.add(p, "set only when type is %s: a proxy passes on its registry's signatures, and a group its members'", TypeHosted)
	case !isEnvName(s.SigningKeyEnv):
		v.add(p, "%q is not an environment variable name", s.SigningKeyEnv)
	}
}
