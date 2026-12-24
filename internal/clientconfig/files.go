package clientconfig

import (
	"slices"
	"strings"
)

// BasicPlaceholder stands in a File for the base64 form of "token:" and the
// token, as HTTP basic authentication and docker's config.json have it.
const BasicPlaceholder = "<YOUR_BASIC_CREDENTIALS>"

// File is a configuration file of a client in a user's home directory.
type File struct {
	// Path is where the client looks for it on Linux, below the home
	// directory, with slashes. It is one of Paths.
	Path string `json:"path"`
	// Text is the whole file. TokenPlaceholder and BasicPlaceholder stand
	// where the token goes. A token of the characters A-Z, a-z, 0-9, ".",
	// "_", "~" and "-" needs no quoting in any of the files.
	Text string `json:"text"`
}

const netrcFile = ".netrc"

// Paths are the files Snippets may name. A program that writes what a server
// answers takes no other: the list is what the server can touch.
var Paths = []string{
	".bundle/config", ".cargo/config.toml", ".cargo/credentials.toml", ".composer/auth.json", ".composer/config.json",
	".condarc", ".config/go/env", ".config/helm/repositories.yaml", ".config/pip/pip.conf", ".config/uv/uv.toml",
	".docker/config.json", ".gemrc", ".gradle/init.d/stowhouse.gradle", ".m2/settings.xml", netrcFile, ".npmrc",
	".nuget/NuGet/NuGet.Config", ".terraformrc",
}

// Merge returns the files of all snippets, sorted by path. Two clients that
// share a file, as pip and go do ~/.netrc, each find their part in it, and a
// part both have is there once.
func Merge(snippets []Snippet) []File {
	var out []File
	for _, s := range snippets {
		for _, f := range s.Files {
			i := slices.IndexFunc(out, func(o File) bool { return o.Path == f.Path })
			switch {
			case i < 0:
				out = append(out, f)
			case f.Path == netrcFile:
				for line := range strings.Lines(f.Text) {
					if !slices.Contains(slices.Collect(strings.Lines(out[i].Text)), line) {
						out[i].Text += line
					}
				}
			case !strings.Contains(out[i].Text, f.Text):
				out[i].Text += "\n" + f.Text
			}
		}
	}
	slices.SortFunc(out, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// bundlerKey is the key of url's credentials in Bundler's config file, as
// bundle config set --global writes it.
func bundlerKey(url string) string {
	return "BUNDLE_" + strings.ToUpper(strings.NewReplacer("-", "___", ".", "__").Replace(url)) + "/"
}

// gradleInit is the init script that sends every build of a user to the
// repository at repoURL. It changes the address of the repositories a build
// names rather than adding one: a build may forbid those of init scripts and
// projects, and one left as it is would still be asked.
func gradleInit(repoURL, scheme string) Snippet {
	literal := func(s string) string {
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
	}
	insecure := ""
	if scheme == "http" {
		insecure = "        repo.allowInsecureProtocol = true\n"
	}
	const env = "System.getenv('" + TokenEnv + "')"
	text := "def stowhouse = { repositories ->\n" +
		"    repositories.withType(MavenArtifactRepository).configureEach { repo ->\n" +
		"        if (repo.url?.scheme == 'file') return  // mavenLocal()\n" +
		"        repo.url = " + literal(repoURL) + "\n" + insecure +
		"        repo.credentials { c -> c.username = 'token'; c.password = " + env + " }\n    }\n}\n" +
		"beforeSettings { settings ->\n" +
		"    stowhouse(settings.buildscript.repositories)\n" +
		"    stowhouse(settings.pluginManagement.repositories)\n" +
		"    settings.pluginManagement.repositories.gradlePluginPortal()\n" +
		"    stowhouse(settings.dependencyResolutionManagement.repositories)\n}\n" +
		"beforeProject { project ->\n" +
		"    stowhouse(project.buildscript.repositories)\n" +
		"    stowhouse(project.repositories)\n}\n"
	return Snippet{ID: "gradle-init", Title: "Gradle, for every build", Where: "~/.gradle/init.d/stowhouse.gradle", Text: text,
		Note: "Every Maven repository a build names, Maven Central and the Gradle Plugin Portal among them, is then asked for here, so this repository must have what they have: for plugins, a group with a proxy of https://plugins.gradle.org/m2/. " +
			"Ivy repositories, the Gradle distribution a wrapper downloads and Java toolchains are not covered.",
		Files: []File{{Path: ".gradle/init.d/stowhouse.gradle", Text: strings.Replace(text, env, literal(TokenPlaceholder), 1)}}}
}
