package clientconfig

import (
	"net"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
)

// terraformRC is where the blocks go. OpenTofu reads the first file too when
// it does not find its own.
const terraformRC = "~/.terraformrc or ~/.tofurc"

// terraformSnippets are the settings of Terraform and OpenTofu for repo,
// which is served at repoURL on host. They read the same settings, from
// other files.
func terraformSnippets(repo config.Repository, repoURL, host string, pub bool) []Snippet {
	mirrored := "*/*/*"
	switch repo.Type {
	case config.TypeProxy:
		mirrored = repo.TerraformHostname() + "/*/*"
	case config.TypeHosted: // It has no other provider than its own.
		mirrored = "<hostname>/<namespace>/*"
	}
	out := []Snippet{{ID: "terraform-mirror", Title: "Providers through the network mirror", Where: terraformRC,
		Text: "provider_installation {\n  network_mirror {\n    url     = \"" + repoURL + "/\"\n    include = [\"" + mirrored + "\"]\n  }\n" +
			"  direct {\n    exclude = [\"" + mirrored + "\"]\n  }\n}\n",
		Note: "Source addresses in the configuration stay as they are. The clients take a mirror only over https. To record the checksums of other platforms, run terraform providers lock with -net-mirror=" + repoURL + "/ and a -platform for each."}}
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = host, ""
	}
	out = append(out, Snippet{ID: "terraform-credentials", Title: "Credentials", Where: terraformRC,
		Text: "credentials \"" + host + "\" {\n  token = \"" + TokenPlaceholder + "\"\n}\n",
		Note: terraformVariable(name, port) + " Zips are downloaded without it: if that is refused, the server has no auth.download_links.key_file."})
	if repo.Type == config.TypeProxy {
		return terraformFiles(repo, out)
	}
	services := "    \"modules.v1\"   = \"" + repoURL + "/v1/modules/\"\n"
	note := "Lets source addresses start with this host's name: <namespace>/<name>/<system> of a module is at " + host + "/<namespace>/<name>/<system>."
	if repo.Type == config.TypeGroup || repo.Terraform != nil && repo.Terraform.SigningKeyEnv != "" {
		services += "    \"providers.v1\" = \"" + repoURL + "/v1/providers/\"\n"
	} else {
		note += " Providers need the network mirror: this repository has no key to sign them with."
	}
	out = append(out, Snippet{ID: "terraform-host", Title: "Modules and providers by this host's name", Where: terraformRC,
		Text: "host \"" + host + "\" {\n  services = {\n" + services + "  }\n}\n", Note: note + " Not needed where server.terraform_repository names this repository."})
	if pub {
		out = append(out,
			Snippet{ID: "terraform-publish-provider", Title: "Publish a provider", Where: "shell",
				Text: authHeader + "-T 'terraform-provider-<type>_<version>_<os>_<arch>.zip' " + shq(repoURL+"/v1/providers/<namespace>/<type>/<version>/") + "\n",
				Note: authHeaderNote + " Once for each platform."},
			Snippet{ID: "terraform-publish-module", Title: "Publish a module", Where: "shell",
				Text: "tar -czf module.tar.gz -C '<module directory>' .\n" + authHeader + "-T module.tar.gz " + shq(repoURL+"/v1/modules/<namespace>/<name>/<system>/<version>/") + "\n",
				Note: "A .zip is stored as module.zip."})
	}
	return terraformFiles(repo, out)
}

// terraformFiles adds the file every block of out goes in. A hosted
// repository's mirror has placeholders for the reader to fill in.
func terraformFiles(repo config.Repository, out []Snippet) []Snippet {
	for i, s := range out {
		if repo.Type != config.TypeHosted && s.Where == terraformRC {
			out[i].Files = []File{{Path: ".terraformrc", Text: s.Text}}
		}
	}
	return out
}

// terraformVariable says which environment variable can hold the token for
// a host.
func terraformVariable(name, port string) string {
	if port != "" && port != "443" {
		return "An environment variable cannot hold the token here, since its name cannot have the port."
	}
	return "Or set the environment variable TF_TOKEN_" + strings.NewReplacer(".", "_", "-", "__").Replace(name) + " to the token."
}
