package ui

import (
	"reflect"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRemoteFormKeepsWhatItDoesNotShow: an edit that changes nothing on the
// form changes nothing, whatever blocks the format has: the host name a
// terraform proxy answers for, and the keys and checks of apt, rpm and apk.
func TestRemoteFormKeepsWhatItDoesNotShow(t *testing.T) {
	for _, c := range []config.Repository{
		{Format: config.FormatTerraform, Terraform: &config.TerraformSettings{Hostname: "registry.example"}},
		{Format: config.FormatApt, Apt: &config.AptSettings{Keys: []string{"key"}, Distributions: []string{"stable"}, CheckValidUntil: true}},
		{Format: config.FormatRPM, RPM: &config.RPMSettings{Keys: []string{"key"}, VerifyRepomd: true, FilterMetadata: true}},
		{Format: config.FormatAPK, APK: &config.APKSettings{Keys: []string{"key"}, FilterIndex: true, SigningKey: "alpine"}},
		{Format: config.FormatOCI, OCI: &config.OCISettings{ImmutableTags: []string{"v*"}, RedirectDownloads: true, IndexUpstreamSBOMs: true}},
	} {
		t.Run(c.Format, func(t *testing.T) {
			c.Name, c.Type, c.Policy, c.Upstream = "r", config.TypeProxy, []string{}, config.DefaultUpstream()
			c.Upstream.URL, c.Upstream.Include = "https://up.example", []string{"a*"}
			c = c.WithDefaults()
			base := admin.Repository{Name: "r", Config: c}
			got, errs := formFromRepository(base).spec(nil, &base)
			if len(errs) != 0 {
				t.Fatal(errs)
			}
			if got = got.WithDefaults(); !reflect.DeepEqual(got, c) {
				t.Errorf("after an edit:\n%+v\nwant\n%+v", got, c)
			}
		})
	}
}
