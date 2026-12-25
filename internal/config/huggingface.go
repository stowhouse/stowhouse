package config

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// FormatHuggingFace is the Hugging Face Hub's model and dataset
// repositories, as the huggingface_hub client reads them with
// HF_ENDPOINT (ADR 0147).
const FormatHuggingFace = "huggingface"

// RuleHuggingFaceFile is the built-in rule name of a file refused because
// huggingface.refuse_files matches its path. Its ':' keeps it from being a
// configured rule's name.
const RuleHuggingFaceFile = "huggingface:file"

// RuleHuggingFaceIntegrity is the built-in rule name of a file refused
// because its content is not what its repository's description lists.
const RuleHuggingFaceIntegrity = "huggingface:integrity"

// DefaultHuggingFaceURL is the upstream a huggingface proxy fetches from
// when it sets none.
const DefaultHuggingFaceURL = "https://huggingface.co"

// DefaultHuggingFaceArtifactHosts is the artifact_hosts default of a
// huggingface proxy of the Hub itself: the hosts the Hub redirects a large
// file's download to.
var DefaultHuggingFaceArtifactHosts = []string{
	"cdn-lfs.hf.co", "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co",
	"cdn-lfs.huggingface.co", "cdn-lfs-us-1.huggingface.co", "cdn-lfs-eu-1.huggingface.co",
	"cas-bridge.xethub.hf.co",
}

// DefaultHuggingFaceMaxArtifactBytes is the max_artifact_bytes a
// huggingface proxy gets when it sets none (or 0): 50 GiB, the largest
// single file the Hub itself accepts.
const DefaultHuggingFaceMaxArtifactBytes = 50 << 30

// DefaultLargeFileMaxUploadBytes is the hosted.max_upload_bytes default of
// a huggingface or gitlfs repository: 10 GiB for one file. Weights and
// other large files are what both hold.
const DefaultLargeFileMaxUploadBytes = 10 << 30

// HuggingFaceSettings configures a huggingface proxy or hosted repository
// (ADR 0147).
type HuggingFaceSettings struct {
	// RefuseFiles are patterns (MatchPathPattern syntax) of file paths
	// within a model or dataset that the repository does not serve, lists
	// or accept: "**/*.bin" refuses every .bin file at any depth. It is how
	// an operator keeps pickle-based weights, which run code when they are
	// loaded, out in favour of safetensors or GGUF. Empty: every file is
	// served.
	RefuseFiles []string `yaml:"refuse_files,omitempty"`
}

func (h *HuggingFaceSettings) clone() *HuggingFaceSettings {
	if h == nil {
		return nil
	}
	return &HuggingFaceSettings{RefuseFiles: slices.Clone(h.RefuseFiles)}
}

// RefusesFile reports whether the settings refuse the file at path, and by
// which pattern.
func (h *HuggingFaceSettings) RefusesFile(path string) (pattern string, refused bool) {
	if h == nil {
		return "", false
	}
	for _, p := range h.RefuseFiles {
		if MatchPathPattern(p, path) {
			return p, true
		}
	}
	return "", false
}

func isHuggingFaceURL(u string) bool {
	p, err := url.Parse(u)
	return err == nil && (strings.EqualFold(p.Hostname(), "huggingface.co") || strings.EqualFold(p.Hostname(), "hf.co"))
}

// huggingFaceSettings validates the huggingface block of r at path.
func (v *validator) huggingFaceSettings(path string, r *Repository) {
	h := r.HuggingFace
	if h == nil {
		return
	}
	path += ".huggingface"
	switch {
	case r.Format != FormatHuggingFace:
		v.add(path, "set only when format is %s", FormatHuggingFace)
		return
	case r.Type == TypeGroup:
		v.add(path, "set only when type is %s or %s: a group's members refuse files themselves", TypeProxy, TypeHosted)
		return
	}
	for i, pat := range h.RefuseFiles {
		p := fmt.Sprintf("%s.refuse_files[%d]", path, i)
		if msg := checkPathPattern(pat); msg != "" {
			v.add(p, "%s", msg)
		} else if slices.Index(h.RefuseFiles, pat) < i {
			v.add(p, "%q is listed twice", pat)
		}
	}
}
