package api

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestAssetGroupFilter: what a group's proxy members have cached and the
// group does not serve.
func TestAssetGroupFilter(t *testing.T) {
	filter := func(format string, exclusive []string, proxies ...config.Upstream) *assetGroupFilter {
		f := &assetGroupFilter{group: config.Repository{Name: "all", Format: format, Type: config.TypeGroup, Group: &config.Group{Exclusive: exclusive}}}
		for i, u := range proxies {
			f.proxies = append(f.proxies, config.Repository{Name: string(rune('a' + i)), Format: format, Type: config.TypeProxy, Upstream: u})
		}
		return f
	}
	hub := config.Upstream{URL: "https://registry-1.docker.io"}
	hubWithout := config.Upstream{URL: hub.URL, Exclude: []string{"alpine"}}
	for _, tt := range []struct {
		name string
		f    *assetGroupFilter
		a    meta.Asset
		want bool
	}{
		{"hosted", filter(config.FormatNPM, []string{"x"}, config.Upstream{Exclude: []string{"x"}}), meta.Asset{Member: "hosted", Name: "x"}, true},
		{"proxy", filter(config.FormatNPM, []string{"x"}, config.Upstream{}), meta.Asset{Member: "a", Name: "y"}, true},
		{"exclusive", filter(config.FormatNPM, []string{"x"}, config.Upstream{}), meta.Asset{Member: "a", Name: "x"}, false},
		{"exclusive, by the normalized name", filter(config.FormatPyPI, []string{"my-lib"}, config.Upstream{}), meta.Asset{Member: "a", Name: "My_Lib"}, false},
		{"refused by the member", filter(config.FormatNPM, nil, config.Upstream{Include: []string{"@ok/*"}}), meta.Asset{Member: "a", Name: "x"}, false},
		{"refused by one before it", filter(config.FormatNPM, nil, config.Upstream{Exclude: []string{"x"}}, config.Upstream{}), meta.Asset{Member: "b", Name: "x"}, false},
		{"refused by one after it", filter(config.FormatNPM, nil, config.Upstream{}, config.Upstream{Exclude: []string{"x"}}), meta.Asset{Member: "a", Name: "x"}, true},
		{"official image, excluded by its short name", filter(config.FormatOCI, nil, hubWithout), meta.Asset{Member: "a", Name: "library/alpine", Path: "manifest"}, false},
		{"official image, exclusive by its short name", filter(config.FormatOCI, []string{"alpine"}, hub), meta.Asset{Member: "a", Name: "library/alpine", Path: "manifest"}, false},
		{"image", filter(config.FormatOCI, []string{"alpine"}, hub), meta.Asset{Member: "a", Name: "library/nginx", Path: "blob"}, true},
		{"deb", filter(config.FormatApt, nil, config.Upstream{}), meta.Asset{Member: "a", Name: "hello", Path: "pool/main/h/hello/hello_1_amd64.deb#sha256=ab"}, true},
		{"apt index", filter(config.FormatApt, nil, config.Upstream{}), meta.Asset{Member: "a", Name: "dists/bookworm/main/binary-amd64/Packages.gz", Path: "Packages.gz"}, false},
		{"rpm", filter(config.FormatRPM, nil, config.Upstream{}), meta.Asset{Member: "a", Name: "hello", Path: "Packages/hello.rpm#sha256=ab"}, true},
		{"apk", filter(config.FormatAPK, nil, config.Upstream{}), meta.Asset{Member: "a", Name: "hello", Path: "main/x86_64/hello-1.0-r0.apk"}, true},
		{"rpm metadata", filter(config.FormatRPM, nil, config.Upstream{}), meta.Asset{Member: "a", Name: "repodata/primary.xml.gz", Path: "primary.xml.gz"}, false},
	} {
		if got := tt.f.serves(tt.a); got != tt.want {
			t.Errorf("%s: serves = %v", tt.name, got)
		}
	}
}
