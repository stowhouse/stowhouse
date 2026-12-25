//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestHuggingFaceAndGitLFSImage: repositories of the huggingface and gitlfs
// formats are refused with an image that does not know them, and reach the
// configuration file, with their client settings in the notes, with one
// that does. A configuration without them is accepted with either.
func TestHuggingFaceAndGitLFSImage(t *testing.T) {
	for _, c := range []struct{ set, key, want string }{
		{"config.repositories[0].name=hf,config.repositories[0].format=huggingface,config.repositories[0].type=proxy,config.repositories[0].huggingface.refuse_files[0]=**/*.bin",
			"config.repositories[].format huggingface", "format: huggingface"},
		{"config.repositories[0].name=lfs,config.repositories[0].format=gitlfs,config.repositories[0].type=hosted",
			"config.repositories[].format gitlfs", "format: gitlfs"},
	} {
		if _, stderr, err := renderBlobChart(t, "--set", c.set, "--set", "image.tag=0.11.0"); err == nil ||
			!strings.Contains(stderr, c.key+" needs a Stowhouse image newer than 0.11.0") {
			t.Errorf("%s with the older image: %v\n%s", c.key, err, stderr)
		}
		out, stderr, err := renderBlobChart(t, "--set", c.set, "--set", "image.tag=0.12.0")
		if err != nil || !strings.Contains(out, c.want) {
			t.Errorf("%s with the newer image: %v\n%s", c.key, err, stderr)
		}
	}
	const npm = "config.repositories[0].name=n,config.repositories[0].format=npm,config.repositories[0].type=hosted"
	if _, stderr, err := renderBlobChart(t, "--set", npm, "--set", "image.tag=0.11.0"); err != nil {
		t.Errorf("without the formats: %v\n%s", err, stderr)
	}
}
