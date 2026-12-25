// Package clientconfig builds the client configuration to paste for one
// repository: per format, the files and commands a package manager needs
// to read from it and publish to it, from server.base_url and the
// repository's settings. The web UI's CLI setup page and the admin API
// (GET /api/v1/repositories/{name}/client-config) both show what Snippets
// returns, so they cannot differ. The files of a profile (GET
// /api/v1/profiles/{name}/client-config, `stowhouse sandbox setup`) are those
// of the same snippets (Merge).
package clientconfig

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// Token placeholders. A snippet never carries a token: it is built from
// server.base_url and the repository's settings only, and no token is in
// reach of it. Where the client expands environment variables the snippet
// names TokenEnv; where it does not, TokenPlaceholder stands where the
// token is typed.
const (
	TokenPlaceholder = "<YOUR_TOKEN>"        //nolint:gosec // A placeholder, not a credential.
	TokenEnv         = "STOWHOUSE_TOKEN"     //nolint:gosec // An environment variable name, not a credential.
	tokenPlaceholder = TokenPlaceholder      //nolint:gosec // A placeholder, not a credential.
	tokenEnv         = "${" + TokenEnv + "}" //nolint:gosec // An environment variable name, not a credential.
)

// Snippet is one block of client configuration.
type Snippet struct {
	// ID is unique among a repository's blocks: the page's element ids are
	// built from it.
	ID string `json:"id"`
	// Title says what the block is.
	Title string `json:"title"`
	// Where is the file the text goes in, or "shell" for commands.
	Where string `json:"where"`
	Text  string `json:"text"`
	// Note is what to know about the block, empty for nothing.
	Note string `json:"note"`
	// Files are what configures the same client for every project of a
	// user, for a program to write (ADR 0135): a snippet whose text is
	// such a file has it here too, one of commands has what they leave.
	Files []File `json:"-"`
}

// Publishes reports whether clients can publish to repo: a hosted
// repository that is not read-only, or a group whose writable member,
// looked up in all, is one. A writable member that is not in all (or is
// not hosted) takes no publishes.
func Publishes(repo config.Repository, all []admin.Repository) bool {
	switch repo.Type {
	case config.TypeHosted:
		return repo.Hosted == nil || repo.Hosted.Deployment != config.DeployReadOnly
	case config.TypeGroup:
		if repo.Group == nil || repo.Group.WritableMember == "" {
			return false
		}
		for _, m := range all {
			if m.Name == repo.Group.WritableMember {
				return m.Config.Type == config.TypeHosted && Publishes(m.Config, nil)
			}
		}
	}
	return false
}

// hostedOnlyNote is the caution on a hosted repository's read
// configuration, which would otherwise make it the client's only source.
const hostedOnlyNote = " A hosted repository serves only what was published to it: to also resolve public packages, point clients at a group or a proxy repository of this format and use this one for publishing."

// Snippets returns repo's client URL and the configuration blocks
// for its format, built from baseURL (server.base_url) and the
// repository's settings. A format it does not know gets the URL and no
// blocks. pub is whether the repository takes publishes (Publishes).
//
// server.base_url is an operator's text: it may hold characters with a
// meaning in a shell, XML or a quoted string ("&", "'", "$"). Each block
// therefore quotes or escapes the URL for the place it is pasted into
// (shq, xmlText, quoted); files with no quoting of their own take the URL
// in its percent-encoded form, which has no space, quote or brace.
//
// A shell block never puts the token in a command's arguments, which
// other local users can read while the command runs: it goes through a
// pipe from the shell's own printf (authHeader) or the environment.
func Snippets(baseURL string, repo config.Repository, pub bool) (string, []Snippet) {
	return SnippetsOn(baseURL, "", repo, pub)
}

// SnippetsOn is Snippets for an oci repository that ociHost, a hostname
// of oci.hosts, names (config.OCIRepositoryHost; ADR 0144): images are
// then shown as <ociHost>/<image>, without the repository's name. The
// hostname is taken to be served where server.base_url is: with its
// scheme, and its port when it names one. "" and any other format are as
// Snippets.
func SnippetsOn(baseURL, ociHost string, repo config.Repository, pub bool) (string, []Snippet) {
	base := strings.TrimSuffix(baseURL, "/")
	scheme := "https"
	// host is the base URL's host with its port; hostPath adds the base
	// URL's path, for clients that key credentials by host and path.
	host, hostPath := base, base
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		// "=", ";" and "," stay literal in a path, but split an .npmrc
		// key, start an INI comment and separate GOPROXY entries, where
		// nothing can quote them: they are percent-encoded everywhere, so
		// every block names the same URL.
		// The path is taken as it is spelled, byte for byte: the server
		// routes on it, and a reverse proxy in front of it is keyed on it,
		// so "/stow//" is not "/stow/". base already lost one trailing
		// slash above, and format.PublicBase (the repository page and the
		// URLs in generated metadata) trims exactly that one too: trimming
		// again here would name a prefix no other page names.
		path := strings.NewReplacer("=", "%3D", ";", "%3B", ",", "%2C").Replace(u.EscapedPath())
		host, hostPath = u.Host, u.Host+path
		base, scheme = u.Scheme+"://"+hostPath, u.Scheme
	}
	hosted := repo.Type == config.TypeHosted
	name := repo.Name
	repoURL := base + "/repository/" + name
	switch repo.Format {
	case config.FormatNPM:
		note := "npm expands ${STOWHOUSE_TOKEN} from the environment, so the file holds no token. Yarn 2 and later read .yarnrc.yml instead (npmRegistryServer and npmAuthToken)."
		if hosted {
			note += hostedOnlyNote
		}
		key, parsed := npmKey(scheme, host, strings.TrimPrefix(hostPath, host)+"/repository/"+name+"/")
		if !parsed {
			note = npmUnparsedNote + note
		}
		out := []Snippet{{ID: "npmrc", Title: "npm, pnpm and Yarn Classic", Where: ".npmrc",
			Text: "registry=" + repoURL + "/\n" + key + ":_authToken=" + tokenEnv + "\n",
			Note: note, Files: []File{{Path: ".npmrc", Text: "registry=" + repoURL + "/\n" + key + ":_authToken=" + TokenPlaceholder + "\n"}}}}
		if pub {
			out = append(out, Snippet{ID: "npm-publish", Title: "Publish", Where: "shell",
				Text: "npm publish --registry " + shq(repoURL+"/") + "\n",
				Note: "A publishing token needs the read and write scopes."})
		}
		return repoURL + "/", out
	case config.FormatPyPI:
		// The index URL carries no credentials: a token in URL user
		// information is misread when it holds "#", "?" or "@", and
		// without them the same line serves anonymous readers.
		index := repoURL + "/simple/"
		note := "This replaces the public index, so every install goes through this repository."
		if hosted {
			note += hostedOnlyNote
		}
		out := []Snippet{
			{ID: "pip-conf", Title: "pip", Where: "pip.conf", Text: "[global]\nindex-url = " + index + "\n", Note: note,
				Files: []File{{Path: ".config/pip/pip.conf", Text: "[global]\nindex-url = " + index + "\n"}}},
			{ID: "uv", Title: "uv", Where: "shell", Text: "export UV_DEFAULT_INDEX=" + shq(index) + "\n",
				Files: []File{{Path: ".config/uv/uv.toml", Text: "[[index]]\nurl = " + quoted(index, false) + "\ndefault = true\n"}}},
			{ID: "netrc", Title: "Credentials for pip and uv", Where: "~/.netrc (mode 0600)",
				Text: netrcLines(host),
				Note: netrcNote(host), Files: []File{{Path: netrcFile, Text: netrcLines(host)}}},
		}
		if pub {
			out = append(out, Snippet{ID: "uv-publish", Title: "Publish", Where: "shell",
				Text: "UV_PUBLISH_PASSWORD=\"$STOWHOUSE_TOKEN\" uv publish --publish-url " + shq(repoURL+"/legacy/") + " \\\n  --username __token__ 'dist/*'\n",
				Note: "Keep the quotes around dist/*: uv then finds the files itself and uploads the attestations beside them. The token is in uv's environment, not its arguments."})
		}
		return repoURL + "/simple/", out
	case config.FormatGo:
		if hosted {
			return repoURL, hostedGoSnippets(repoURL, host, pub)
		}
		if repo.Type == config.TypeGroup {
			return repoURL, groupGoSnippets(repoURL, host, pub)
		}
		text, note := "export GOPROXY="+shq(repoURL)+"\n", "List this proxy alone, without ,direct, and leave GOSUMDB at its default."
		// The file go env -w writes. It is read after the environment.
		env := "GOPROXY=" + repoURL + "\n"
		if g := repo.Go; g != nil {
			if k := g.SumDB.PublicKey; k != "" && k != config.DefaultGoSumDBKey {
				text += "export GOSUMDB=" + shq(k) + "\n"
				env += "GOSUMDB=" + k + "\n"
				note = "List this proxy alone, without ,direct. GOSUMDB is this repository's checksum database, which the go command reaches through the proxy."
			}
			if len(g.PrivatePatterns) > 0 {
				// go env prints the value in effect, from the environment or
				// saved with go env -w: appending to $GOPRIVATE alone would
				// drop saved patterns and send those module names here.
				// GONOPROXY and GONOSUMDB, when set (in the environment or
				// with go env -w), are used in place of GOPRIVATE, so a set
				// one gets the patterns too. Unset, go env prints GOPRIVATE's
				// new value for it, and it is left unset: exporting it would
				// stop it following GOPRIVATE, and a pattern added there
				// later would be sent to the proxy and the database.
				patterns := shq(strings.Join(g.PrivatePatterns, ","))
				env += "GOPRIVATE=" + strings.Join(g.PrivatePatterns, ",") + "\n"
				text += "private=$(go env GOPRIVATE)\nexport GOPRIVATE=\"${private:+$private,}\"" + patterns + "\n" +
					"for v in GONOPROXY GONOSUMDB; do\n  cur=$(go env \"$v\")\n" +
					"  [ \"$cur\" = \"$GOPRIVATE\" ] || export \"$v=$cur,\"" + patterns + "\ndone\n"
				note += " The last lines add the repository's private_patterns, which are fetched directly and not looked up in the checksum database, to the patterns you already have. GONOPROXY and GONOSUMDB get them only where you have set one, since a set one is used in place of GOPRIVATE; unset, they keep following GOPRIVATE."
			}
		}
		return repoURL, []Snippet{
			{ID: "goproxy", Title: "go", Where: "shell", Text: text, Note: note, Files: []File{{Path: ".config/go/env", Text: env}}},
			{ID: "netrc", Title: "Credentials", Where: "~/.netrc (mode 0600)",
				Text:  "machine " + host + " login token password " + tokenPlaceholder + "\n",
				Note:  "The go command sends credentials over https only.",
				Files: []File{{Path: netrcFile, Text: "machine " + host + " login token password " + tokenPlaceholder + "\n"}}},
		}
	case config.FormatCargo:
		if hosted {
			return repoURL + "/", hostedCargoSnippets(name, repoURL, pub)
		}
		settings := "[registries.stowhouse]\nindex = " + quoted("sparse+"+repoURL+"/", false) + "\n\n" +
			"[source.crates-io]\nreplace-with = \"stowhouse\"\n\n" +
			"[registry]\nglobal-credential-providers = [\"cargo:token\"]\n"
		credentials := "[registries.stowhouse]\ntoken = \"" + tokenPlaceholder + "\"\n"
		out := []Snippet{
			{ID: "cargo-config", Title: "cargo", Where: "~/.cargo/config.toml", Text: settings,
				Files: []File{{Path: ".cargo/config.toml", Text: settings}}},
			{ID: "cargo-credentials", Title: "Credentials", Where: "~/.cargo/credentials.toml", Text: credentials,
				Files: []File{{Path: ".cargo/credentials.toml", Text: credentials}},
				Note:  "Or set CARGO_REGISTRIES_STOWHOUSE_TOKEN in the environment and keep the file out of it. cargo reads the value in the file as a TOML string: in an imported token that has a backslash or a double quote, write a backslash before each of them. A token Stowhouse generated has neither."},
		}
		if pub {
			out = append(out, Snippet{ID: "cargo-publish", Title: "Publish", Where: "shell",
				Text: "cargo publish --registry stowhouse\n",
				Note: "The group hands the publish to its writable member. A publishing token needs the read and write scopes. cargo yank --registry stowhouse marks a version yanked."})
		}
		return repoURL + "/", out
	case config.FormatMaven:
		mavenNote := "Maven reads the token from the STOWHOUSE_TOKEN environment variable."
		if hosted {
			mavenNote += " As the mirror of everything, this repository must hold every dependency and build plugin." + hostedOnlyNote
		}
		// Gradle refuses an http repository unless it is allowed by name;
		// only an http base URL (loopback) gets the line.
		insecure := ""
		if scheme == "http" {
			insecure = "        isAllowInsecureProtocol = true\n"
		}
		settings := "<settings>\n  <mirrors>\n    <mirror>\n      <id>stowhouse</id>\n      <mirrorOf>*</mirrorOf>\n" +
			"      <url>" + xmlText(repoURL) + "</url>\n    </mirror>\n  </mirrors>\n  <servers>\n    <server>\n" +
			"      <id>stowhouse</id>\n      <username>token</username>\n" +
			"      <password>${env.STOWHOUSE_TOKEN}</password>\n    </server>\n  </servers>\n</settings>\n"
		out := []Snippet{
			{ID: "maven-settings", Title: "Maven", Where: "~/.m2/settings.xml", Text: settings, Note: mavenNote,
				Files: []File{{Path: ".m2/settings.xml", Text: strings.Replace(settings, "${env.STOWHOUSE_TOKEN}", TokenPlaceholder, 1)}}},
			{ID: "maven-snapshots", Title: "Resolve SNAPSHOT versions", Where: "~/.m2/settings.xml, inside <settings>",
				Text: "<profiles>\n  <profile>\n    <id>snapshots</id>\n    <repositories>\n" +
					"      <repository><id>central</id><url>http://central</url><snapshots><enabled>true</enabled></snapshots></repository>\n" +
					"    </repositories>\n    <pluginRepositories>\n" +
					"      <pluginRepository><id>central</id><url>http://central</url><snapshots><enabled>true</enabled></snapshots></pluginRepository>\n" +
					"    </pluginRepositories>\n  </profile>\n</profiles>\n<activeProfiles><activeProfile>snapshots</activeProfile></activeProfiles>\n",
				Note: "Maven leaves snapshots off for a mirror; this turns them on. The central URL is never contacted: the mirror answers for it."},
			{ID: "gradle", Title: "Gradle", Where: "build.gradle.kts",
				Text: "repositories {\n    maven {\n        url = uri(" + quoted(repoURL, true) + ")\n" + insecure + "        credentials {\n" +
					"            username = \"token\"\n" +
					"            password = providers.environmentVariable(\"STOWHOUSE_TOKEN\").get()\n        }\n    }\n}\n"},
			gradleInit(repoURL, scheme),
		}
		if pub {
			out = append(out, Snippet{ID: "maven-deploy", Title: "Deploy", Where: "pom.xml",
				Text: "<distributionManagement>\n" +
					"  <repository><id>stowhouse</id><url>" + xmlText(repoURL) + "</url></repository>\n" +
					"  <snapshotRepository><id>stowhouse</id><url>" + xmlText(repoURL) + "</url></snapshotRepository>\n" +
					"</distributionManagement>\n",
				Note: "The server id is the mirror's, so the same token is sent."})
		}
		return repoURL, out
	case config.FormatGeneric:
		note := authHeaderNote
		if repo.Type == config.TypeProxy {
			note += " The path is the file's path below the repository's upstream URL, without a query string."
		}
		out := []Snippet{{ID: "curl-get", Title: "Download", Where: "shell",
			Text: authHeader + "-O " + shq(repoURL+"/<path>/<file>") + "\n", Note: note}}
		if pub {
			out = append(out, Snippet{ID: "curl-put", Title: "Upload", Where: "shell",
				Text: authHeader + "-T <file> \\\n" +
					"  -H \"X-Checksum-Sha256: $(sha256sum <file> | cut -d' ' -f1)\" \\\n  " + shq(repoURL+"/<path>/<file>") + "\n"})
		}
		return repoURL + "/", out
	case config.FormatOCI:
		reg := dockerHost(scheme, host)
		prefix := reg + "/" + name + "/"
		note := "The username is ignored. crane auth login, oras login and helm registry login take the same host and token."
		if ociHost != "" {
			// The hostname names the repository. It has a dot, so no
			// client reads it as a Docker Hub namespace.
			long := prefix
			if _, port, err := net.SplitHostPort(host); err == nil {
				ociHost = net.JoinHostPort(ociHost, port)
			}
			reg, prefix = ociHost, ociHost+"/"
			note += " This hostname names the repository, so image names do not start with it; " + long + "<image> names the same images."
		} else if reg != host {
			note += " The port is written out because a name with no dot and no colon is read as a Docker Hub namespace, not as a registry: without it a pull would go to Docker Hub."
		}
		image := prefix + "<image>:<tag>"
		out := []Snippet{
			{ID: "docker-login", Title: "docker, podman, crane, oras and helm", Where: "shell",
				Text:  "printf '%s\\n' \"$STOWHOUSE_TOKEN\" | docker login " + shq(reg) + " --username token --password-stdin\n",
				Note:  note,
				Files: []File{{Path: ".docker/config.json", Text: "{\n  \"auths\": {\n    " + quoted(reg, false) + ": {\"auth\": \"" + BasicPlaceholder + "\"}\n  }\n}\n"}}},
			{ID: "docker-pull", Title: "Pull", Where: "shell", Text: "docker pull " + shq(image) + "\n"},
		}
		if pub {
			out = append(out, Snippet{ID: "docker-push", Title: "Push", Where: "shell",
				Text: "docker tag '<image>:<tag>' " + shq(image) + "\ndocker push " + shq(image) + "\n"})
		}
		return prefix, out
	case config.FormatApt:
		return repoURL, aptSnippets(repo, repoURL, scheme, hostPath)
	case config.FormatRPM:
		return repoURL + "/", rpmSnippets(repo, repoURL)
	case config.FormatAPK:
		return repoURL, apkSnippets(repo, repoURL, host, pub)
	case config.FormatHuggingFace:
		// HF_ENDPOINT is all huggingface_hub, hf, transformers and
		// datasets need (ADR 0147).
		note := "huggingface_hub, the hf command, transformers and datasets read both variables. Files are cached by the commit the server resolved, so a snapshot is the same on every machine."
		if hosted {
			note += hostedOnlyNote
		}
		out := []Snippet{{ID: "hf-download", Title: "huggingface_hub", Where: "shell",
			Text: "export HF_ENDPOINT=" + shq(repoURL) + "\nexport HF_TOKEN=\"$STOWHOUSE_TOKEN\"\nhf download '<organization>/<model>'\n", Note: note}}
		if pub {
			out = append(out, Snippet{ID: "hf-publish", Title: "Publish", Where: "shell",
				Text: authHeader + "-T <file> \\\n  " + shq(repoURL+"/<organization>/<model>/resolve/<revision>/<path>") + "\n",
				Note: authHeaderNote + " Upload the README.md first: its license states the licence the revision is judged by. A dataset is at datasets/<organization>/<name>/resolve/<revision>/<path>. hf upload and the Hub's commit API are not served."})
		}
		return repoURL, out
	case config.FormatGitLFS:
		// The endpoint of a Git repository's large files (ADR 0148).
		endpoint := repoURL + "/<project>"
		return repoURL + "/", []Snippet{{ID: "git-lfs", Title: "git-lfs", Where: "shell, in the Git repository",
			Text: "git config -f .lfsconfig lfs.url " + shq(endpoint) + "\ngit add .lfsconfig\ngit lfs push --all origin\n",
			Note: "The project is a path of your choice, for example <team>/<repository>; a token's path patterns match it. git asks for a user name and a password once: any user name, and the token as the password. A credential helper (git config credential.helper) keeps them."}}
	case config.FormatHelm:
		out := []Snippet{{ID: "helm-repo", Title: "helm", Where: "shell",
			Text: "printf '%s\\n' \"$STOWHOUSE_TOKEN\" | helm repo add " + name + " " + shq(repoURL) + " --username token --password-stdin\n" +
				"helm repo update " + name + "\nhelm search repo " + name + "/\n",
			Note: "The username is ignored. helm keeps the token in its repositories.yaml, which only you can read. In a Chart.yaml or in Argo CD and Flux, use the same URL as the repository.",
			Files: []File{{Path: ".config/helm/repositories.yaml", Text: "apiVersion: \"\"\ngenerated: \"0001-01-01T00:00:00Z\"\nrepositories:\n  - name: " + quoted(name, false) +
				"\n    url: " + quoted(repoURL, false) + "\n    username: token\n    password: " + TokenPlaceholder + "\n"}}}}
		if pub {
			out = append(out, Snippet{ID: "helm-publish", Title: "Publish", Where: "shell",
				Text: "helm package <chart directory>\n" + authHeader + "-T <chart>-<version>.tgz " + shq(repoURL+"/") + "\n",
				Note: authHeaderNote + " The helm cm-push plugin works too, with the repository added as above."})
		}
		return repoURL, out
	case config.FormatConda:
		// The channel URL carries no credentials, as for pip: conda prints
		// it, and pixi writes it to files that are committed.
		condarc := "channels:\n  - " + repoURL + "\nchannel_priority: strict\n"
		out := []Snippet{
			{ID: "condarc", Title: "conda, mamba and micromamba", Where: "~/.condarc", Text: condarc,
				Files: []File{{Path: ".condarc", Text: condarc}},
				Note:  "The first request for a large channel can take a minute: repeat the command if it timed out."},
			{ID: "pixi", Title: "pixi", Where: "shell", Text: "pixi init -c " + shq(repoURL) + " '<project>'\n"},
			{ID: "netrc", Title: "Credentials", Where: "~/.netrc (mode 0600)", Text: netrcLines(host),
				Note:  "The login is ignored. conda, mamba, micromamba and pixi read the token from here.",
				Files: []File{{Path: netrcFile, Text: netrcLines(host)}}},
		}
		if pub {
			out = append(out,
				Snippet{ID: "conda-publish", Title: "Publish", Where: "shell",
					Text: "ARTIFACTORY_TOKEN=\"$STOWHOUSE_TOKEN\" rattler-build upload artifactory --url " + shq(strings.TrimSuffix(repoURL, "/"+name)) + " --channel " + name + " '<package>.conda'\n",
					Note: "The repository takes packages as an Artifactory channel does. The package says which platform it is for."},
				Snippet{ID: "conda-publish-curl", Title: "Publish with curl", Where: "shell",
					Text: authHeader + "-T '<name>-<version>-<build>.conda' " + shq(repoURL+"/<platform>/") + "\n",
					Note: authHeaderNote + " The platform is the directory conda-build put the package in: noarch, linux-64 and so on."})
		}
		return repoURL, out
	case config.FormatRubyGems:
		// Bundler and gem look credentials up by the URL's host (Bundler
		// by the whole URL first); neither writes them to a lockfile.
		at := scheme + "://token:${STOWHOUSE_TOKEN}@" + strings.TrimPrefix(repoURL, scheme+"://") + "/"
		out := []Snippet{
			{ID: "bundler", Title: "Bundler", Where: "shell",
				Text: "bundle config set --global " + shq("mirror.https://rubygems.org") + " " + shq(repoURL) + "\n" +
					"bundle config set --global " + shq(repoURL) + " \"token:$STOWHOUSE_TOKEN\"\n",
				Note: "Every Gemfile that says source \"https://rubygems.org\" then gets its gems from here, and its lockfile stays as it is. The username is ignored. Bundler keeps both in ~/.bundle/config.",
				Files: []File{{Path: ".bundle/config", Text: "---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: " + quoted(repoURL, false) + "\n" +
					bundlerKey(repoURL) + ": \"token:" + TokenPlaceholder + "\"\n"}}},
			{ID: "gemrc", Title: "gem", Where: "shell",
				Text:  "gem sources --add \"" + at + "\" --remove https://rubygems.org/\n",
				Note:  "gem keeps the address with the token in ~/.gemrc: make sure that only you can read it. It has no other place for a source's credentials. In an imported token, percent-encode what a URL cannot have there, such as '/' and '@'.",
				Files: []File{{Path: ".gemrc", Text: "---\n:sources:\n  - " + quoted(strings.Replace(at, tokenEnv, TokenPlaceholder, 1), false) + "\n"}}},
		}
		if pub {
			out = append(out, Snippet{ID: "gem-push", Title: "Publish", Where: "shell",
				Text: "gem build <name>.gemspec\nGEM_HOST_API_KEY=\"$STOWHOUSE_TOKEN\" gem push '<name>-<version>.gem' --host " + shq(repoURL) + "\n",
				Note: "gem yank takes the same key and host, and a token that may delete. gem signin is not supported: the key is the token."})
		}
		return repoURL, out
	case config.FormatTerraform:
		return repoURL + "/", terraformSnippets(repo, repoURL, host, pub)
	case config.FormatComposer:
		return repoURL, composerSnippets(repoURL, scheme, host, hosted, pub)
	case config.FormatCRAN:
		// R sends the user and password of the repository's URL (ADR
		// 0151); the token is read from the environment, so the profile
		// can be committed.
		withToken := strings.Replace(repoURL, "://", "://stowhouse:%s@", 1)
		note := "In ~/.Rprofile, or the project's .Rprofile. R sends the token as the password in the repository's URL; the user name is not read. This repository is the only one named, so that no package comes from a CRAN mirror. Binary packages for Windows and macOS are served where the upstream has them; on Linux R installs source packages."
		if hosted {
			note += hostedOnlyNote
		}
		out := []Snippet{{ID: "rprofile", Title: "R", Where: ".Rprofile", Note: note,
			Text: "local({\n  token <- Sys.getenv(\"STOWHOUSE_TOKEN\")\n  options(repos = c(CRAN = sprintf(\"" + withToken + "\", token)))\n})\n\n# R\ninstall.packages(\"<package>\")\n"}}
		if pub {
			out = append(out, Snippet{ID: "cran-upload", Title: "Publish", Where: "shell",
				Text: "R CMD build .\ncurl -fsS -u \"stowhouse:$STOWHOUSE_TOKEN\" --upload-file '<package>_<version>.tar.gz' \\\n  '" + repoURL + "/src/contrib/<package>_<version>.tar.gz'\n",
				Note: "R has no command that publishes. A binary package goes to bin/windows/contrib/<R x.y>/<package>_<version>.zip or bin/macosx/<platform>/contrib/<R x.y>/<package>_<version>.tgz. The index PACKAGES is written by the server."})
		}
		return repoURL, out
	case config.FormatHex:
		// The repository under its own name, with its own public key
		// (ADR 0152): mix checks that the registry it reads is signed for
		// the repository it asked.
		note := "mix keeps the repository in ~/.hex/hex.config; its name must be " + name + ", which every registry resource states. A dependency names it with repo: \"" + name + "\", or the built-in repository is replaced: mix hex.repo set hexpm --url " + repoURL + " --public-key stowhouse.pem --auth-key \"$STOWHOUSE_TOKEN\", with HEX_NO_VERIFY_REPO_ORIGIN=1 unless this repository is itself named hexpm. The registry is signed by this server with the key downloaded here, not by hex.pm."
		if hosted {
			note += hostedOnlyNote
		}
		out := []Snippet{{ID: "hex-repo", Title: "mix", Where: "shell", Note: note,
			Text: "curl -fsS -u \"stowhouse:$STOWHOUSE_TOKEN\" -o stowhouse.pem " + shq(repoURL+"/public_key") + "\nmix hex.repo add " + name + " " + shq(repoURL) + " --public-key stowhouse.pem --auth-key \"$STOWHOUSE_TOKEN\"\n\n# mix.exs\n{:<package>, \"~> 1.0\", repo: \"" + name + "\"}\n"}}
		if pub {
			out = append(out, Snippet{ID: "hex-publish", Title: "Publish", Where: "shell",
				Text: "HEX_API_URL=" + shq(repoURL+"/api") + " HEX_API_KEY=\"$STOWHOUSE_TOKEN\" mix hex.publish package\n\n# or, without mix\nmix hex.build\ncurl -fsS -u \"stowhouse:$STOWHOUSE_TOKEN\" --upload-file '<name>-<version>.tar' \\\n  '" + repoURL + "/tarballs/<name>-<version>.tar'\n",
				Note: "The token must be one that may write. Documentation is not stored: publish the package alone. mix hex.retire and mix hex.publish --revert take the same two variables; a revert needs a token that may delete."})
		}
		return repoURL, out
	case config.FormatAnsible:
		// One Galaxy server, the repository's root (ADR 0153). The token
		// is read from the environment, so ansible.cfg can be committed.
		cfg := "[galaxy]\nserver_list = stowhouse\n\n[galaxy_server.stowhouse]\nurl = " + repoURL + "/\n"
		note := "In the project's ansible.cfg, or ~/.ansible.cfg for every project. ansible-galaxy reads the token of the server named stowhouse from ANSIBLE_GALAXY_SERVER_STOWHOUSE_TOKEN; a line token = <YOUR_TOKEN> below url does the same. server_list names this server only, so that no collection comes from galaxy.ansible.com. Roles are not served: ansible-galaxy role install needs the Galaxy v1 API."
		if hosted {
			note += hostedOnlyNote
		}
		out := []Snippet{{ID: "ansible-cfg", Title: "ansible-galaxy", Where: "ansible.cfg", Note: note,
			Text:  cfg + "\n# shell\nexport ANSIBLE_GALAXY_SERVER_STOWHOUSE_TOKEN=\"$STOWHOUSE_TOKEN\"\nansible-galaxy collection install '<namespace>.<name>'\n",
			Files: []File{{Path: ".ansible.cfg", Text: cfg + "token = " + TokenPlaceholder + "\n"}}}}
		if pub {
			out = append(out, Snippet{ID: "ansible-publish", Title: "Publish", Where: "shell",
				Text: "ansible-galaxy collection build\nansible-galaxy collection publish '<namespace>-<name>-<version>.tar.gz'\n",
				Note: "The server and the token of ansible.cfg are used; the token must be one that may write. The command waits until the collection is stored, which it is when the upload is answered."})
		}
		return repoURL + "/", out
	case config.FormatConan:
		return repoURL, conanSnippets(name, repoURL, hosted, pub)
	case config.FormatPub:
		return repoURL, pubSnippets(repoURL, hosted, pub)
	case config.FormatSwift:
		return repoURL, swiftSnippets(repoURL, scheme, hosted, pub)
	case config.FormatNuGet:
		index, insecure := repoURL+"/index.json", ""
		if scheme != "https" {
			insecure = ` allowInsecureConnections="true"`
		}
		settings := `<?xml version="1.0" encoding="utf-8"?>` + "\n<configuration>\n  <packageSources>\n    <clear />\n" +
			`    <add key="stowhouse" value="` + xmlText(index) + `" protocolVersion="3"` + insecure + " />\n  </packageSources>\n" +
			"  <packageSourceCredentials>\n    <stowhouse>\n      <add key=\"Username\" value=\"token\" />\n" +
			"      <add key=\"ClearTextPassword\" value=\"%" + TokenEnv + "%\" />\n    </stowhouse>\n  </packageSourceCredentials>\n</configuration>\n"
		out := []Snippet{{ID: "nuget-config", Title: "dotnet, NuGet and Visual Studio", Where: "nuget.config", Text: settings,
			Files: []File{{Path: ".nuget/NuGet/NuGet.Config", Text: strings.Replace(settings, "%"+TokenEnv+"%", TokenPlaceholder, 1)}},
			Note: "Put it beside the solution. NuGet reads the token from the environment variable on every system, and the username is ignored. " +
				"<clear /> drops the sources of the user's own configuration, nuget.org among them, so that every package comes from here."}}
		if pub {
			out = append(out, Snippet{ID: "nuget-push", Title: "Publish", Where: "shell",
				Text: "dotnet pack -c Release\ndotnet nuget push '<package>.<version>.nupkg' --source stowhouse\n",
				Note: "The credentials in nuget.config are used. When their token may only read, give one that may write with --api-key."})
		}
		return index, out
	}
	return repoURL + "/", nil
}

// composerSnippets are the settings of Composer. The zips are on the
// repository's host, so one entry of auth.json is for them and the metadata.
// swiftSnippets are the blocks of a Swift package registry, for SwiftPM
// 5.9 and later.
func swiftSnippets(repoURL, scheme string, hosted, pub bool) []Snippet {
	insecure := ""
	if scheme != "https" {
		insecure = " --allow-insecure-http"
	}
	note := "In the package's directory: it writes .swiftpm/configuration/registries.json there, to be committed. With --global it is for every package of the user. A dependency is then named by its identifier, .package(id: \"<scope>.<name>\", from: \"1.0.0\"), or, when it is named by the URL of its source repository, taken from here with swift build --replace-scm-with-registry."
	if hosted {
		note += " A hosted registry serves only what was published to it. To take one scope from here, add --scope <scope>."
	}
	if scheme != "https" {
		note += " SwiftPM refuses a registry at an http URL without --allow-insecure-http, which SwiftPM 5.10 and later have, and sends no credentials to one."
	}
	out := []Snippet{
		{ID: "swift-registry", Title: "SwiftPM", Where: "shell", Text: "swift package-registry set" + insecure + " " + shq(repoURL) + "\n", Note: note},
		{ID: "swift-login", Title: "Credentials", Where: "shell", Text: "swift package-registry login " + shq(repoURL) + " --token \"$" + TokenEnv + "\" --no-confirm\n",
			Note: "SwiftPM checks the token with the registry and stores it in the keychain on macOS, and in ~/.netrc elsewhere. It wants an https URL."},
	}
	if pub {
		out = append(out, Snippet{ID: "swift-publish", Title: "Publish", Where: "shell",
			Text: "swift package-registry publish '<scope>.<name>' '<version>' --url " + shq(repoURL) + "\n",
			Note: "In the package's directory, with a token that has the read and write scopes stored as above. SwiftPM makes the source archive and sends it with the metadata of a package-metadata.json beside Package.swift, if there is one. A release is published once."})
	}
	return out
}

// pubSnippets are the blocks of a pub repository, for dart and flutter.
func pubSnippets(repoURL string, hosted, pub bool) []Snippet {
	note := "dart and flutter then ask this repository for every package that names no other, in place of pub.dev. A pubspec.lock written before names pub.dev for each package, and pub get keeps to it: delete the lock file once, or run dart pub upgrade."
	if hosted {
		note = "A hosted repository serves only what was published to it: to also resolve public packages, use a group with a proxy. To take single packages from here and the rest from pub.dev, leave the variable unset and name the repository in the pubspec: hosted: " + repoURL + " below the dependency."
	}
	out := []Snippet{
		{ID: "pub-hosted-url", Title: "dart and flutter", Where: "shell", Text: "export PUB_HOSTED_URL=" + shq(repoURL) + "\ndart pub get\n", Note: note},
		{ID: "pub-token", Title: "Credentials", Where: "shell", Text: "dart pub token add " + shq(repoURL) + " --env-var " + TokenEnv + "\n",
			Note: "pub then sends the value of " + TokenEnv + " with every request to this repository, and stores the variable's name, not the token. Without --env-var it asks for the token and stores it in pub-tokens.json in dart's configuration directory. pub sends a token only over https, or to localhost."},
	}
	if pub {
		out = append(out, Snippet{ID: "pub-publish", Title: "Publish", Where: "pubspec.yaml", Text: "publish_to: " + repoURL + "\n",
			Note: "Then run dart pub publish in the package's directory, with a token that has the read and write scopes added as above. A version is published once."})
	}
	return out
}

func composerSnippets(repoURL, scheme, host string, hosted, pub bool) []Snippet {
	note := "In the project's composer.json, or in the config.json of Composer's home for every project. The second entry turns packagist.org off: without it Composer asks there for packages this repository does not have. A composer.lock written before has GitHub's URLs, and an install takes those: run composer update --lock once, which keeps the versions."
	if hosted {
		note = "In the project's composer.json. A hosted repository serves only what was published to it: to also resolve public packages, use a group with a proxy, and turn packagist.org off with a second entry, {\"packagist.org\": false}."
	}
	if scheme == "http" {
		note += " Composer refuses an http URL unless \"config\": {\"secure-http\": false} is set."
	}
	text := "{\n  \"repositories\": [\n    {\"type\": \"composer\", \"url\": \"" + repoURL + "\"}"
	if !hosted {
		text += ",\n    {\"packagist.org\": false}"
	}
	text += "\n  ]\n}\n"
	home := text
	if scheme == "http" {
		home = "{\n  \"config\": {\"secure-http\": false}," + strings.TrimPrefix(text, "{")
	}
	auth := "{\n  \"http-basic\": {\n    \"" + host + "\": {\"username\": \"token\", \"password\": \"" + tokenPlaceholder + "\"}\n  }\n}\n"
	// Composer's home is ~/.config/composer on some systems and ~/.composer
	// on others, and there the first of the two that exists.
	out := []Snippet{
		{ID: "composer-json", Title: "Composer 2", Where: "composer.json", Text: text, Note: note,
			Files: []File{{Path: ".composer/config.json", Text: home}}},
		{ID: "composer-auth", Title: "Credentials", Where: "auth.json in Composer's home, ~/.config/composer or ~/.composer (mode 0600)", Text: auth,
			Files: []File{{Path: ".composer/auth.json", Text: auth}},
			Note:  "The username is ignored. In CI, the environment variable COMPOSER_AUTH takes the same JSON."},
	}
	if pub {
		out = append(out, Snippet{ID: "composer-publish", Title: "Publish", Where: "shell",
			Text: "composer archive --format=zip --file=package\n" + authHeader + "-T package.zip " + shq(repoURL+"/dists/<vendor>/<package>/<version>.zip") + "\n",
			Note: authHeaderNote + " Run it in the package's directory. The version is the path's, for example 1.4.0; composer.json needs none."})
	}
	return out
}

// apkSnippets are the files of an Alpine system that installs from the
// repository.
func apkSnippets(repo config.Repository, repoURL, host string, pub bool) []Snippet {
	text, note := repoURL+"\n", "apk adds the architecture to the address."
	if repo.Type != config.TypeHosted {
		text = repoURL + "/v3.22/main\n" + repoURL + "/v3.22/community\n"
		note += " What follows the repository's name is the upstream's own path, here that of Alpine 3.22 below https://dl-cdn.alpinelinux.org/alpine: write your release, or edge."
	}
	out := []Snippet{
		{ID: "apk-repositories", Title: "apk", Where: "/etc/apk/repositories", Text: text,
			Note: note + " Remove the lines of the public mirrors, or apk installs from them too. A line must not start with v3: that asks for an index stowhouse does not have, and apk 3 reads this one."},
		{ID: "apk-netrc", Title: "Credentials", Where: "/root/.netrc (mode 0600)", Text: netrcLines(host),
			Note: "The login is ignored. In a Dockerfile, mount the file for the one step that needs it: RUN --mount=type=secret,id=netrc,target=/root/.netrc apk add ..."},
	}
	if repo.APK == nil || repo.Type != config.TypeProxy || repo.APK.FilterIndex {
		keys := shq(repoURL + "/keys/")
		out = append(out, Snippet{ID: "apk-keys", Title: "Signing key", Where: "shell",
			Text: "for key in $(" + authHeader + keys + "); do\n  " + authHeader + "-o \"/etc/apk/keys/$key\" " + keys + "\"$key\"\ndone\n",
			Note: authHeaderNote + " The repository signs its indexes with a key of its own, which apk looks for by this file name. An Alpine image has no curl: fetch the file elsewhere and copy it in, or use wget --header, which shows the token to other processes while it runs."})
	}
	if pub {
		out = append(out, Snippet{ID: "apk-publish", Title: "Publish", Where: "shell",
			Text: authHeader + "-T '<name>-<version>.apk' " + shq(repoURL+"/<arch>/") + "\n",
			Note: authHeaderNote + " Use the architecture the package was built for, for example x86_64. One at noarch is in the index of every architecture."})
	}
	return out
}

// conanSnippets are the commands that make the repository a remote of
// Conan 2.
func conanSnippets(name, repoURL string, hosted, pub bool) []Snippet {
	text := "conan remote add " + name + " " + shq(repoURL) + " --index 0\n"
	note := "The first remote that has a recipe is taken. A hosted repository serves only what was uploaded to it: to also resolve public recipes, use a group with a proxy, and disable conancenter."
	if !hosted {
		text += "conan remote disable conancenter\n"
		note = "Without the second command Conan asks ConanCenter for recipes this repository does not have."
	}
	out := []Snippet{
		{ID: "conan-remote", Title: "Conan 2", Where: "shell", Text: text, Note: note},
		{ID: "conan-login", Title: "Credentials", Where: "shell",
			Text: "CONAN_LOGIN_USERNAME=token CONAN_PASSWORD=\"$STOWHOUSE_TOKEN\" conan remote auth " + name + " --force\n",
			Note: "The username is ignored. Conan keeps the token in its home, ~/.conan2, until conan remote logout. In CI, set the two variables for the whole job instead."},
	}
	if pub {
		out = append(out, Snippet{ID: "conan-upload", Title: "Publish", Where: "shell",
			Text: "conan upload '<name>/<version>' --remote " + name + " --confirm\n",
			Note: "Uploads the recipe and the binaries that are in Conan's cache, as conan create leaves them there."})
	}
	return out
}

func aptSnippets(repo config.Repository, repoURL, scheme, hostPath string) []Snippet {
	// An auth.conf machine without a scheme matches https only, so an
	// http base URL (loopback) names its scheme.
	machine := hostPath + "/repository/" + repo.Name
	if scheme != "https" {
		machine = scheme + "://" + machine
	}
	hosted := repo.Type == config.TypeHosted
	component, dists := config.DefaultAptComponent, []string{"<distribution>"}
	if repo.Apt != nil {
		if hosted {
			// Every component, as apt takes them: "<dist> main contrib".
			component = strings.Join(repo.Apt.HostedComponents(), " ")
		}
		if len(repo.Apt.Distributions) > 0 {
			dists = repo.Apt.Distributions
		}
	}
	keyring, note := "/usr/share/keyrings/<archive-keyring>.gpg",
		"Keep the upstream archive's own keyring in signed-by: its signed indexes pass through unchanged. Replace main with the components you use."
	if hosted {
		keyring, note = "/etc/apt/keyrings/stowhouse-"+repo.Name+".asc", "Save the repository's key there first (below)."
	}
	var b strings.Builder
	for _, d := range dists {
		b.WriteString("deb [signed-by=" + keyring + "] " + repoURL + " " + d + " " + component + "\n")
	}
	if repo.Apt != nil && len(repo.Apt.Flat) > 0 {
		// A flat repository names its directory with a trailing slash and
		// has no components.
		b.Reset()
		note = "Keep the upstream archive's own keyring in signed-by: its signed indexes pass through unchanged."
		for _, d := range repo.Apt.Flat {
			b.WriteString("deb [signed-by=" + keyring + "] " + repoURL + " " + strings.TrimSuffix(d, "/") + "/\n")
		}
	}
	out := []Snippet{{ID: "apt-sources", Title: "apt", Where: "/etc/apt/sources.list.d/stowhouse-" + repo.Name + ".list",
		Text: b.String(), Note: note}}
	if hosted {
		out = append(out, Snippet{ID: "apt-key", Title: "Signing key", Where: "shell",
			Text: authHeader + "-o " + shq(keyring) + " " + shq(repoURL+"/archive-key.asc") + "\n", Note: authHeaderNote})
	}
	return append(out, Snippet{ID: "apt-auth", Title: "Credentials", Where: "/etc/apt/auth.conf.d/stowhouse.conf (mode 0600)",
		Text: "machine " + machine + " login token password " + tokenPlaceholder + "\n",
		Note: "The login is ignored."})
}

func rpmSnippets(repo config.Repository, repoURL string) []Snippet {
	// dnf substitutes $variables in a .repo file; a "$" of the URL is
	// percent-encoded so it stays part of the path.
	repoURL = strings.ReplaceAll(repoURL, "$", "%24")
	note := "Keep the distribution's own package key in gpgkey: packages pass through with their signatures."
	// A proxy with rpm.paths serves one rpm repository below each path, and
	// none at its root: one section per path. The $releasever and $basearch
	// of a path are dnf's own variables, so they stay as written.
	var paths []string
	if repo.Type == config.TypeProxy && repo.RPM != nil {
		paths = repo.RPM.Paths
	}
	section := func(id, name, baseURL string) string {
		text := "[stowhouse-" + id + "]\nname=" + name + " through stowhouse\nbaseurl=" + baseURL + "/\n"
		if repo.Type == config.TypeHosted {
			text += "repo_gpgcheck=1\ngpgkey=" + repoURL + "/repodata/repomd.xml.key\ngpgcheck=1\n"
		} else {
			text += "gpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/<distribution-key>\nrepo_gpgcheck=0\n"
		}
		return text + "username=token\npassword=" + tokenPlaceholder + "\n"
	}
	var text string
	if len(paths) == 0 {
		text = section(repo.Name, repo.Name, repoURL)
	}
	for i, p := range paths {
		if i > 0 {
			text += "\n"
		}
		p = strings.Trim(p, "/")
		text += section(repo.Name+"-"+strconv.Itoa(i+1), repo.Name+" "+p, repoURL+"/"+p)
	}
	if repo.Type == config.TypeHosted {
		note = "repo_gpgcheck=1 checks the index with the repository's key. Set gpgcheck=0 for packages that carry no rpm signature, or add the builder's key to gpgkey."
	}
	if len(paths) > 0 {
		note = "One section for each rpm repository this proxy serves (rpm.paths); remove those you do not use. " + note
	}
	return []Snippet{{ID: "rpm-repo", Title: "dnf and yum", Where: "/etc/yum.repos.d/stowhouse-" + repo.Name + ".repo",
		Text: text, Note: note + " The username is ignored; make the file readable by root only, since it holds the token."}}
}

// authHeader starts a curl command that sends the token. The shell's own
// printf writes the header to curl's standard input (-H @-), so the token
// is in no process's arguments; a -H "Authorization: …" argument would
// show it to every local user for as long as the transfer runs.
const (
	authHeader     = "printf 'Authorization: Bearer %s\\n' \"$STOWHOUSE_TOKEN\" | curl -fsS -H @- "
	authHeaderNote = "curl (7.55 or later) reads the Authorization header from its input, so the token is not in the command's arguments."
)

// npmHost is host, the base URL's host with its port, as npm prints it
// in the key it looks a registry's credentials up under, and whether npm
// can parse the URL at all. npm parses the registry URL as a browser does
// (urlHost), and the scheme's default port is left out. A key spelled any
// other way is never found, and the request goes out without a token.
// Where npm cannot parse the URL the host is returned in lower case, for a
// key that names it, and ok is false.
func npmHost(scheme, host string) (key string, ok bool) {
	u, err := url.Parse("//" + host)
	if err != nil || u.Hostname() == "" {
		return strings.ToLower(host), false
	}
	name, ok := urlHost(u.Hostname())
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	// A port is a number to a URL parser, so leading zeroes are dropped:
	// ":0443" is the default https port and is left out, where the text
	// ":0443" would be a key npm never looks under. A port Go accepts but
	// a URL parser does not (more than 65535) is left as it was written:
	// there is no spelling of it that npm would find.
	port := u.Port()
	if n, err := strconv.ParseUint(port, 10, 16); err == nil {
		port = strconv.FormatUint(n, 10)
	} else if port != "" {
		ok = false
	}
	if port == "" || scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		return name, ok
	}
	return name + ":" + port, ok
}

// npmKey is the key npm looks a registry's credentials up under: "//",
// then the host as npmHost prints it, then the registry URL's path, and
// whether npm can parse the registry URL. path is the base URL's path
// followed by the repository's mount, already percent-encoded; empty
// segments are kept, since a URL parser keeps them and the server routes
// on them. The path has no dot segment for a URL parser to resolve:
// server.base_url is refused with one (config.Validate) and a repository
// name is never one.
func npmKey(scheme, host, path string) (key string, ok bool) {
	h, ok := npmHost(scheme, host)
	return "//" + h + path, ok
}

// npmUnparsedNote is the caution on an .npmrc whose registry URL npm
// refuses.
const npmUnparsedNote = "npm cannot use this URL: its URL parser refuses the host of server.base_url (an IPv6 address with a zone, a host that ends in a number but is not an IPv4 address, or a port above 65535), so npm stops with \"Invalid URL\" before it sends a request. Reach the server by a name or an address npm accepts. "

// urlHost is name, a host without brackets or port, as a URL parser (the
// WHATWG URL standard, which npm, uv and browsers follow) prints it, and
// whether such a parser accepts it. A name is in lower case and, outside
// ASCII, in its ASCII (punycode) form; an IPv6 address is in its shortest
// form; a host whose last label is a number is an IPv4 address, whose
// parts may be decimal, octal ("0177") or hexadecimal ("0x7f") and fewer
// than four ("127.1"), and is printed as four decimal parts. A host that
// ends in a number and is no IPv4 address ("1.2.3.4.5", "256.1.1.1"), and
// an IPv6 address with a zone, which the standard has no syntax for, are
// refused: name comes back in lower case with ok false.
func urlHost(name string) (out string, ok bool) {
	name = strings.ToLower(name)
	if strings.Contains(name, ":") {
		addr, err := netip.ParseAddr(name)
		if err != nil || addr.Zone() != "" {
			return name, false
		}
		if addr.Is4In6() {
			// The parser prints the last four bytes as two hex groups.
			b := addr.As16()
			return fmt.Sprintf("::ffff:%x:%x", uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15])), true
		}
		return addr.String(), true
	}
	if ascii, err := urlIDNA.ToASCII(name); err == nil {
		name = ascii
	}
	parts := strings.Split(name, ".")
	if n := len(parts); n > 1 && parts[n-1] == "" {
		parts = parts[:n-1]
	}
	last := parts[len(parts)-1]
	if _, isNumber := ipv4Number(last); !isNumber && (last == "" || strings.Trim(last, "0123456789") != "") {
		return name, true
	}
	// The host ends in a number: it is an IPv4 address or nothing.
	if len(parts) > 4 {
		return name, false
	}
	var addr uint64
	for i, p := range parts {
		n, isNumber := ipv4Number(p)
		// Every part but the last is one byte; the last fills the rest.
		limit := uint64(1) << (8 * (5 - len(parts)))
		if i < len(parts)-1 {
			limit = 256
		}
		if !isNumber || n >= limit {
			return name, false
		}
		if i < len(parts)-1 {
			n <<= 8 * (3 - i)
		}
		addr += n
	}
	return netip.AddrFrom4([4]byte{byte(addr >> 24), byte(addr >> 16), byte(addr >> 8), byte(addr)}).String(), true
}

// ipv4Number reads one part of an IPv4 address as a URL parser does:
// hexadecimal after "0x", octal after a leading "0", decimal otherwise.
func ipv4Number(s string) (uint64, bool) {
	base := 10
	switch {
	case s == "":
		return 0, false
	case strings.HasPrefix(s, "0x"):
		if s = s[2:]; s == "" {
			return 0, true
		}
		base = 16
	case len(s) > 1 && s[0] == '0':
		s, base = s[1:], 8
	}
	// A number too large for ParseUint is still a number, and then no part
	// of an address.
	n, err := strconv.ParseUint(s, base, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 1 << 40, true
		}
		return 0, false
	}
	return n, true
}

// dockerHost is host as a registry in an image reference. Docker, podman,
// crane and oras read the first component of a reference as a registry
// only when it holds a dot or a colon, or is "localhost": every other
// name is a Docker Hub namespace, so "registry/images/app:tag" would be
// pulled from and pushed to Docker Hub, disclosing the image's name.
// Such a host therefore carries the scheme's default port, which makes it
// a registry and names the same endpoint.
func dockerHost(scheme, host string) string {
	if host == "localhost" || strings.ContainsAny(host, ".:") {
		return host
	}
	if scheme == "http" {
		return host + ":80"
	}
	return host + ":443"
}

// netrcLines is the ~/.netrc entry for pip and uv: one machine line per
// name in netrcMachines.
func netrcLines(host string) string {
	var b strings.Builder
	for _, m := range netrcMachines(host) {
		b.WriteString("machine " + m + " login token password " + tokenPlaceholder + "\n")
	}
	return b.String()
}

// netrcNote is the sentence under the ~/.netrc entry.
func netrcNote(host string) string {
	note := "The login is ignored. pip and uv read the token from here, so it stays out of the index URL."
	if len(netrcMachines(host)) > 1 {
		note += " Both lines are needed: netrc matches a machine exactly, and pip asks for the host as it is written while uv asks for it as a URL parser prints it (a name outside ASCII in its punycode form, an IPv4 address as four decimal numbers)."
	}
	return note + " A token Stowhouse generated is pasted as it is. pip and uv both read a backslash in this file as an escape and a leading double quote as the start of a quoted value: in an imported token that has a backslash or a double quote, write a backslash before each of them."
}

// netrcMachines are the machine names pip and uv look the token up under.
// Both ask netrc for the request URL's host, and netrc matching is exact,
// so a name that differs in any byte is ignored and the request goes out
// without a token.
//
// Both lower-case the name, so the entry is in lower case whatever
// server.base_url spells. Where a URL parser prints the host another way
// the two part company: uv parses the URL as a browser does (urlHost) and
// asks for a name outside ASCII in its punycode form and for an IPv4
// address as four decimal numbers ("127.0.0.1" for "0x7f.1" or "127.1"),
// while pip asks for the host as it was written. One line cannot serve
// both, so such a host gets one of each. An IPv6 address is left as it is,
// bracket-free, which is the host pip asks for.
func netrcMachines(host string) []string {
	name := strings.ToLower(hostname(host))
	if strings.Contains(name, ":") {
		return []string{name}
	}
	parsed, ok := urlHost(name)
	if !ok || parsed == name {
		return []string{name}
	}
	return []string{name, parsed}
}

// urlIDNA maps a host name as a URL parser does (UTS 46, nontransitional:
// "ß" is kept, not written "ss").
var urlIDNA = idna.New(idna.MapForLookup(), idna.Transitional(false))

// shq returns s as one shell word: as it is when every byte is safe
// unquoted, in single quotes otherwise.
func shq(s string) string {
	safe := s != ""
	for i := 0; i < len(s) && safe; i++ {
		c := s[i]
		safe = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._~:/@%+=,-", c) >= 0
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// xmlText escapes s as XML character data.
func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// quoted returns s as a double-quoted string of TOML or, with dollar, of
// Kotlin, where "$" would start a template.
func quoted(s string, dollar bool) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`)
	if dollar {
		s = strings.ReplaceAll(s, "$", `\$`)
	}
	return `"` + s + `"`
}

// hostname is host without its port, as .netrc names a machine for pip
// and uv.
func hostname(host string) string {
	if u, err := url.Parse("//" + host); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return host
}
