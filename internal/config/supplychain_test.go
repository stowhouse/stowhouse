package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSupplyChainDefaults(t *testing.T) {
	sg := mustParse(t, minimal).SupplyChain.Sigstore
	if sg.TrustedRootFile != "" || sg.TUFRefresh || sg.TUFRootFile != "" {
		t.Errorf("sigstore = %+v; want the embedded root and no TUF", sg)
	}
	if sg.TUFURL != DefaultTUFURL || sg.TUFRefreshInterval.Std() != 24*time.Hour {
		t.Errorf("tuf_url = %q, tuf_refresh_interval = %v", sg.TUFURL, sg.TUFRefreshInterval)
	}
}

func TestValidateSupplyChain(t *testing.T) {
	sc := func(body string) string { return "supply_chain:\n  sigstore:\n" + body }
	tests := []struct {
		name string
		yaml string
		want []string
	}{
		{"file", sc("    trusted_root_file: /etc/stowhouse/trusted_root.json\n"), nil},
		{"tuf on", sc("    tuf_refresh: true\n"), nil},
		{"tuf mirror", sc("    tuf_refresh: true\n    tuf_url: https://tuf.example.com/repo\n    tuf_root_file: /etc/root.json\n    tuf_refresh_interval: 1h\n"), nil},
		{"tuf loopback http", sc("    tuf_refresh: true\n    tuf_url: http://127.0.0.1:9000\n    tuf_root_file: /r.json\n"), nil},
		{"tuf mirror without root", sc("    tuf_refresh: true\n    tuf_url: https://tuf.example.com\n"), []string{"supply_chain.sigstore.tuf_root_file"}},
		{"tuf default url with root", sc("    tuf_refresh: true\n    tuf_root_file: /r.json\n"), nil},
		{"tuf http", sc("    tuf_refresh: true\n    tuf_url: http://tuf.example.com\n"), []string{"supply_chain.sigstore.tuf_url"}},
		{"tuf bad url", sc("    tuf_refresh: true\n    tuf_url: ftp://tuf.example.com\n"), []string{"supply_chain.sigstore.tuf_url"}},
		{"tuf interval zero", sc("    tuf_refresh: true\n    tuf_refresh_interval: 0s\n"), []string{"supply_chain.sigstore.tuf_refresh_interval"}},
		{"tuf settings ignored when off", sc("    tuf_url: ftp://x\n    tuf_refresh_interval: 0s\n"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(minimal + tt.yaml))
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, tt.want, err)
			}
		})
	}
	if _, err := Parse(strings.NewReader(minimal + sc("    trusted_root: x\n"))); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("unknown field: err = %v", err)
	}
}
