package clientconfig

import "strings"

// Client configuration of hosted go and cargo repositories (ADR 0053).
// Neither format has groups, so the blocks name the repository beside the
// client's other sources instead of in place of them.

// hostedGoSnippets are the blocks of the hosted go repository at repoURL
// on host; pub is whether it takes publishes.
func hostedGoSnippets(repoURL, host string, pub bool) []Snippet {
	out := []Snippet{
		{ID: "goproxy", Title: "go", Where: "shell",
			Text: "export GOPROXY=" + shq(repoURL) + "\nexport GONOSUMDB='example.com/your/modules'\n",
			Note: "Replace the GONOSUMDB value with the path prefix of the modules published here: they are not in the public checksum database. Do not use GOPRIVATE for them, which would bypass this repository. It serves only what was published to it: to also resolve public modules, list a go proxy repository after it in GOPROXY, separated by a comma; the go command asks the next entry only for what this one does not have."},
		{ID: "netrc", Title: "Credentials", Where: "~/.netrc (mode 0600)",
			Text: "machine " + host + " login token password " + tokenPlaceholder + "\n",
			Note: "The go command sends credentials over https only."},
	}
	if pub {
		out = append(out, Snippet{ID: "go-publish", Title: "Publish", Where: "shell",
			Text: authHeader + "-T module.zip \\\n  " + shq(repoURL+"/example.com/your/module/@v/v1.2.3.zip") + "\n",
			Note: "module.zip is the version's module zip, every file under example.com/your/module@v1.2.3/, as golang.org/x/mod/zip.CreateFromDir writes it; the operations guide shows how to build one. In the URL an uppercase letter of the module path is written as '!' and its lowercase. A publishing token needs the write scope. " + authHeaderNote})
	}
	return out
}

// groupGoSnippets are the blocks of the go group repository at repoURL;
// pub is whether its writable member takes publishes.
func groupGoSnippets(repoURL, host string, pub bool) []Snippet {
	text := "export GOPROXY=" + shq(repoURL) + "\nexport GONOSUMDB='example.com/your/modules'\n"
	out := []Snippet{
		{ID: "goproxy", Title: "go", Where: "shell", Text: text,
			Note: "List this group alone, without ,direct, and leave GOSUMDB at its default: the go command reads the checksum database through the group. Replace the GONOSUMDB value with the path prefix of the modules published to the group's hosted members, which are in no checksum database; drop the line when there are none. Do not use GOPRIVATE for them, which would bypass the group."},
		{ID: "netrc", Title: "Credentials", Where: "~/.netrc (mode 0600)",
			Text:  "machine " + host + " login token password " + tokenPlaceholder + "\n",
			Note:  "The go command sends credentials over https only.",
			Files: []File{{Path: netrcFile, Text: "machine " + host + " login token password " + tokenPlaceholder + "\n"}}},
	}
	if pub {
		out = append(out, Snippet{ID: "go-publish", Title: "Publish", Where: "shell",
			Text: authHeader + "-T module.zip \\\n  " + shq(repoURL+"/example.com/your/module/@v/v1.2.3.zip") + "\n",
			Note: "The group hands the upload to its writable member. module.zip is the version's module zip, every file under example.com/your/module@v1.2.3/, as golang.org/x/mod/zip.CreateFromDir writes it; the operations guide shows how to build one. In the URL an uppercase letter of the module path is written as '!' and its lowercase. A publishing token needs the write scope. " + authHeaderNote})
	}
	return out
}

// cargoRegistryName is a cargo registry name for repository name: cargo
// allows letters, digits, '-' and '_'.
func cargoRegistryName(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '.' {
			return '-'
		}
		return r
	}, name)
}

// hostedCargoSnippets are the blocks of the hosted cargo repository name
// at repoURL; pub is whether it takes publishes.
func hostedCargoSnippets(name, repoURL string, pub bool) []Snippet {
	reg := cargoRegistryName(name)
	env := "CARGO_REGISTRIES_" + strings.ToUpper(strings.ReplaceAll(reg, "-", "_")) + "_TOKEN"
	out := []Snippet{
		{ID: "cargo-config", Title: "cargo", Where: "~/.cargo/config.toml",
			Text: "[registries." + reg + "]\nindex = " + quoted("sparse+"+repoURL+"/", false) + "\n\n" +
				"[registry]\nglobal-credential-providers = [\"cargo:token\"]\n",
			Note: "A registry beside crates.io, not in place of it: this repository serves only the crates published to it."},
		{ID: "cargo-dependency", Title: "Depend on a crate", Where: "Cargo.toml",
			Text: "[dependencies]\nyour-crate = { version = \"1\", registry = \"" + reg + "\" }\n"},
		{ID: "cargo-credentials", Title: "Credentials", Where: "~/.cargo/credentials.toml",
			Text: "[registries." + reg + "]\ntoken = \"" + tokenPlaceholder + "\"\n",
			Note: "Or set " + env + " in the environment and keep the file out of it. In the file, an imported token with a backslash or a double quote needs each of them written with a backslash before it; a token Stowhouse generated has neither."},
	}
	if pub {
		out = append(out, Snippet{ID: "cargo-publish", Title: "Publish", Where: "shell",
			Text: "cargo publish --registry " + reg + "\n",
			Note: "A publishing token needs the read and write scopes. cargo yank --registry " + reg + " marks a version yanked."})
	}
	return out
}
