//go:build e2e

package chart_test

import (
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Production pins the image by digest (docs/helm.md, "Image digest"). These
// tests render the chart and pin the image reference it produces for a tag,
// a digest and both, that the production example carries a digest, and that
// image.requireDigest refuses a release without one.

const (
	digestA = "sha256:186d9e050d3398198dedf9a92e8e47da954d4353f13c784f6b2d207f82c692c3"
	imageRe = "ghcr.io/stowhouse/stowhouse"
)

// podImages renders the chart and returns the container images of its
// Deployment.
func podImages(t *testing.T, values ...string) []string {
	t.Helper()
	args := []string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse"}
	out, stderr, err := renderChart(t, append(args, values...)...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr)
	}
	var images []string
	dec := yaml.NewDecoder(strings.NewReader(out))
	for {
		var o struct {
			Kind string `yaml:"kind"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Image string `yaml:"image"`
						} `yaml:"containers"`
					} `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&o); err != nil {
			if errors.Is(err, io.EOF) {
				return images
			}
			t.Fatalf("decode helm output: %v", err)
		}
		if o.Kind != "Deployment" {
			continue
		}
		for _, c := range o.Spec.Template.Spec.Containers {
			images = append(images, c.Image)
		}
	}
}

// A tag alone, a digest alone and both render the reference the runtime
// resolves: repository:tag, repository:appVersion@digest and
// repository:tag@digest.
func TestImageReference(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		values []string
		want   string
	}{
		{"chart default", nil, imageRe + ":0.6.0"},
		{"tag only", []string{"--set", "image.tag=0.5.0"}, imageRe + ":0.5.0"},
		{"digest only", []string{"--set", "image.digest=" + digestA}, imageRe + ":0.6.0@" + digestA},
		{"tag and digest", []string{"--set", "image.tag=0.5.0", "--set", "image.digest=" + digestA}, imageRe + ":0.5.0@" + digestA},
		{"digest required and set", []string{"--set", "image.requireDigest=true", "--set", "image.digest=" + digestA}, imageRe + ":0.6.0@" + digestA},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			images := podImages(t, tt.values...)
			if len(images) != 1 || images[0] != tt.want {
				t.Errorf("images = %v, want [%s]", images, tt.want)
			}
		})
	}
}

// The production example pins the release it names by a sha256 digest and
// requires the pin, so a values file derived from it cannot silently lose it.
func TestProductionExamplePinsDigest(t *testing.T) {
	t.Parallel()
	images := podImages(t, "-f", productionValues)
	if len(images) != 1 {
		t.Fatalf("images = %v, want one", images)
	}
	if !regexp.MustCompile(`^` + regexp.QuoteMeta(imageRe) + `:[0-9]+\.[0-9]+\.[0-9]+@sha256:[a-f0-9]{64}$`).MatchString(images[0]) {
		t.Errorf("production image %q is not repository:tag@sha256:<digest>", images[0])
	}
}

// image.requireDigest fails the render without a digest, with a message that
// names the fix, and not with one.
func TestRequireDigest(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		values []string
		fails  bool
	}{
		{"required, no digest", []string{"--set", "image.requireDigest=true"}, true},
		{"required, tag but no digest", []string{"--set", "image.requireDigest=true", "--set", "image.tag=0.6.0"}, true},
		{"required, digest set", []string{"--set", "image.requireDigest=true", "--set", "image.digest=" + digestA}, false},
		{"not required, no digest", nil, false},
		{"production example without its digest", []string{"-f", productionValues, "--set", "image.digest="}, true},
		{"production example opted out", []string{"-f", productionValues, "--set", "image.digest=", "--set", "image.requireDigest=false"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			args := []string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse"}
			_, stderr, err := renderChart(t, append(args, tt.values...)...)
			if tt.fails {
				if err == nil {
					t.Fatal("helm template succeeded, want failure")
				}
				if !strings.Contains(stderr, "image.requireDigest needs image.digest") {
					t.Errorf("stderr does not explain the failure:\n%s", stderr)
				}
				return
			}
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, stderr)
			}
		})
	}
}

// requireDigest is a boolean: the values schema rejects other types.
func TestRequireDigestSchema(t *testing.T) {
	t.Parallel()
	args := []string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--set-string", "image.requireDigest=yes"}
	if _, _, err := renderChart(t, args...); err == nil {
		t.Error("helm template accepted a string image.requireDigest, want a schema error")
	}
}

// The release notes warn when the image is not pinned, since a tag is
// mutable. helm template does not print the notes; a client-side dry run
// install does.
func TestDigestNotesWarning(t *testing.T) {
	t.Parallel()
	const warning = "WARNING: image.digest is not set"
	tests := []struct {
		name   string
		values []string
		want   bool
	}{
		{"chart default", nil, true},
		{"production example", []string{"-f", productionValues}, false},
		{"digest set", []string{"--set", "image.digest=" + digestA}, false},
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
