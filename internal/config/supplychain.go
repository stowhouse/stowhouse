package config

import "time"

// SupplyChain configures supply-chain verification (roadmap M4).
type SupplyChain struct {
	// Sigstore configures how sigstore signatures and attestations are
	// verified (ADR 0025).
	Sigstore Sigstore `yaml:"sigstore"`
}

// Sigstore configures the sigstore trusted root: the certificate
// authorities, transparency logs and timestamp authorities a signature may
// chain to. By default it is the public-good snapshot embedded in the
// binary, so verification needs no network.
type Sigstore struct {
	// TrustedRootFile is a sigstore trusted_root.json to use instead of the
	// embedded public-good snapshot (a private sigstore, or a newer
	// public-good root). Read at startup; a file that cannot be read or
	// parsed stops the node.
	TrustedRootFile string `yaml:"trusted_root_file"`
	// TUFRefresh fetches the trusted root from the TUF repository at
	// TUFURL at startup and every TUFRefreshInterval, replacing the file or
	// embedded root. Off by default: air-gapped installs need no egress.
	TUFRefresh bool `yaml:"tuf_refresh"`
	// TUFURL is the TUF repository's base URL, https (http only on a
	// loopback host). Default: DefaultTUFURL.
	TUFURL string `yaml:"tuf_url"`
	// TUFRootFile is the TUF root.json the repository's metadata must chain
	// to. Default: the sigstore public-good TUF root built into sigstore-go,
	// which suits only the public-good repository, so it is required when
	// TUFURL is anything else.
	TUFRootFile string `yaml:"tuf_root_file"`
	// TUFRefreshInterval is how often the root is fetched again; positive.
	// Default: 24h.
	TUFRefreshInterval Duration `yaml:"tuf_refresh_interval"`
}

// DefaultTUFURL is the sigstore public-good TUF repository.
const DefaultTUFURL = "https://tuf-repo-cdn.sigstore.dev"

const defaultTUFRefreshInterval = 24 * time.Hour

func defaultSupplyChain() SupplyChain {
	return SupplyChain{Sigstore: Sigstore{TUFURL: DefaultTUFURL, TUFRefreshInterval: Duration(defaultTUFRefreshInterval)}}
}

func (v *validator) supplyChain(s *SupplyChain) {
	sg := &s.Sigstore
	if !sg.TUFRefresh {
		return
	}
	if msg := checkURL(sg.TUFURL, true); msg != "" {
		v.add("supply_chain.sigstore.tuf_url", "%s", msg)
	} else if !httpsOrLoopback(sg.TUFURL) {
		v.add("supply_chain.sigstore.tuf_url", "must be https (http only on a loopback host)")
	} else if sg.TUFURL != DefaultTUFURL && sg.TUFRootFile == "" {
		// The built-in TUF root signs only the public-good repository:
		// another repository needs its own trust anchor.
		v.add("supply_chain.sigstore.tuf_root_file", "is required when tuf_url is not %s", DefaultTUFURL)
	}
	if sg.TUFRefreshInterval <= 0 {
		v.add("supply_chain.sigstore.tuf_refresh_interval", "must be positive")
	}
}
