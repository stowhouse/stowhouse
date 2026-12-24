package config

// Releases configures releases, named sets of versions that are promoted
// together (ADR 0127). They need no configuration.
type Releases struct {
	// SigningKeyEnvs names environment variables, each holding a PKCS#8 PEM
	// Ed25519 private key (as replication.signing_key_envs). With any, the
	// manifest of every release made is signed with every key; several keys
	// are for rotation. At most MaxReplicationKeys. Default none: releases
	// are not signed.
	SigningKeyEnvs []string `yaml:"signing_key_envs"`
}

func (v *validator) releases(r Releases) {
	v.signingKeyEnvs("releases.signing_key_envs", r.SigningKeyEnvs)
}
