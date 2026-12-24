package urlguard

import (
	"net/url"
	"testing"
)

func TestArtifactAllowed(t *testing.T) {
	hosts := []string{"files.pythonhosted.org"}
	for _, tc := range []struct {
		url, base string
		want      bool
	}{
		{"https://pypi.org/packages/a.whl", "https://pypi.org", true},
		{"https://PyPI.org/packages/a.whl", "https://pypi.org/", true},
		{"http://127.0.0.1:8080/x.tgz", "http://127.0.0.1:8080/", true},
		{"http://127.0.0.1:8081/x.tgz", "http://127.0.0.1:8080/", false},
		{"http://pypi.org/packages/a.whl", "https://pypi.org", false},
		{"https://files.pythonhosted.org/packages/a.whl", "https://pypi.org", true},
		{"https://FILES.pythonhosted.org:443/packages/a.whl", "https://pypi.org", true},
		{"https://files.pythonhosted.org:8443/packages/a.whl", "https://pypi.org", false},
		{"http://files.pythonhosted.org/packages/a.whl", "https://pypi.org", false},
		{"https://files.pythonhosted.org.evil.example/a.whl", "https://pypi.org", false},
		{"https://169.254.169.254/latest/meta-data", "https://pypi.org", false},
		{"https://u:p@files.pythonhosted.org/a.whl", "https://pypi.org", false},
		{"/relative/a.whl", "https://pypi.org", false},
		{"://bad", "https://pypi.org", false},
	} {
		if got := ArtifactAllowed(tc.url, tc.base, hosts); got != tc.want {
			t.Errorf("ArtifactAllowed(%q, %q) = %v, want %v", tc.url, tc.base, got, tc.want)
		}
	}
	if ArtifactAllowed("https://files.pythonhosted.org/a.whl", "https://pypi.org", nil) {
		t.Error("allowed an extra host with no artifact_hosts")
	}
}

func TestSameOrigin(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://registry.npmjs.org/x", "https://REGISTRY.npmjs.org", true},
		{"http://127.0.0.1:8080/a", "http://127.0.0.1:8080/b", true},
		{"http://127.0.0.1:8080/a", "http://127.0.0.1:8081/a", false},
		{"http://registry.npmjs.org/x", "https://registry.npmjs.org", false},
		{"https://evil.example/x", "https://registry.npmjs.org", false},
		{"https://u@registry.npmjs.org/x", "https://registry.npmjs.org", false},
		{"/x", "https://registry.npmjs.org", false},
	} {
		if got := SameOrigin(tc.a, tc.b); got != tc.want {
			t.Errorf("SameOrigin(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestDowngrade(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{"https://a.example/", "http://a.example/", true},
		{"HTTPS://a.example/", "http://b.example/", true},
		{"https://a.example/", "https://b.example/", false},
		{"http://a.example/", "https://a.example/", false},
		{"http://a.example/", "http://a.example/x", false},
	} {
		from, _ := url.Parse(tc.from)
		to, _ := url.Parse(tc.to)
		if got := Downgrade(from, to); got != tc.want {
			t.Errorf("Downgrade(%q, %q) = %v, want %v", tc.from, tc.to, got, tc.want)
		}
	}
}
