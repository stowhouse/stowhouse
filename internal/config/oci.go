package config

import "go.yaml.in/yaml/v3"

// DefaultOCIMaxUploadBytes is the hosted.max_upload_bytes default of an
// oci repository: 10 GiB per blob. An image layer is one blob, and layers
// of several GiB (CUDA, model weights) are common where 512 MiB packages
// are not.
const DefaultOCIMaxUploadBytes = 10 << 30

// OCISettings holds the settings of an oci repository beyond its type's
// block (ADR 0021).
type OCISettings struct {
	// ImmutableTags lists the tag patterns (path.Match syntax, "*" for every
	// tag) whose tags cannot move once set: pushing a different manifest
	// under a matching tag, or deleting the tag, is refused. Tags not
	// matched move freely, which is the default for every tag, so pushing
	// "latest" again works. Hosted repositories only.
	ImmutableTags []string `yaml:"immutable_tags"`
	// RedirectDownloads answers the GET of a blob (a layer, a chart), once
	// access to it is decided, with a redirect to a signed URL of the blob
	// store that lives for a few minutes (ADR 0126). It needs
	// BlobSignedURLs. Not on a group, whose members decide.
	RedirectDownloads bool `yaml:"redirect_downloads,omitempty"`
	// IndexUpstreamSBOMs makes a proxy look, once an image it was asked for
	// is cached, for the SBOM that BuildKit attached to it, and index it (ADR
	// 0131). What it finds can refuse an image and never lets one through.
	// Proxy repositories only.
	IndexUpstreamSBOMs bool `yaml:"index_upstream_sboms,omitempty"`
}

// hasKey reports whether n, a mapping node, has the key name.
func hasKey(n *yaml.Node, name string) bool {
	if n.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == name {
			return true
		}
	}
	return false
}
