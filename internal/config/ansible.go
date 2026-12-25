package config

import (
	"net/url"
	"strings"
)

// FormatAnsible is Ansible Galaxy collection repositories, as
// ansible-galaxy reads and publishes them through the Galaxy v3 API
// (ADR 0153).
const FormatAnsible = "ansible"

// RuleAnsibleIntegrity is the built-in rule name of a collection refused
// because its tarball is not what the upstream's metadata says. Its ':'
// keeps it from being a configured rule's name.
const RuleAnsibleIntegrity = "ansible:integrity"

// DefaultAnsibleURL is the upstream an ansible proxy fetches from when it
// sets none.
const DefaultAnsibleURL = "https://galaxy.ansible.com"

// DefaultAnsibleArtifactHosts is the artifact_hosts default of an ansible
// proxy of galaxy.ansible.com itself: the host Galaxy redirects a
// collection's download to.
var DefaultAnsibleArtifactHosts = []string{"ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com"}

func isAnsibleGalaxyURL(u string) bool {
	p, err := url.Parse(u)
	return err == nil && strings.EqualFold(p.Hostname(), "galaxy.ansible.com")
}
