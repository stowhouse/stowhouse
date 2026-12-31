package clientconfig

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestClientSnippets checks, per format and type, the client URL, the
// lines a client needs and that publishing appears only where the
// repository takes publishes.
func TestClientSnippets(t *testing.T) {
	const base = "https://stow.example.com:8443"
	hosted := config.DefaultHosted()
	readOnly := config.Hosted{Deployment: config.DeployReadOnly}
	for _, tc := range []struct {
		what     string
		repo     config.Repository
		endpoint string
		want     []string
		absent   []string
	}{
		{"npm proxy", config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy},
			base + "/repository/npm/",
			[]string{"registry=" + base + "/repository/npm/\n", "//stow.example.com:8443/repository/npm/:_authToken=${STOWHOUSE_TOKEN}\n"},
			[]string{"npm publish"}},
		{"npm hosted", config.Repository{Name: "npm-int", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/npm-int/", []string{"npm publish --registry " + base + "/repository/npm-int/\n"}, nil},
		{"npm read-only", config.Repository{Name: "npm-ro", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &readOnly},
			base + "/repository/npm-ro/", nil, []string{"npm publish"}},
		{"npm group", config.Repository{Name: "npm-all", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm"}}},
			base + "/repository/npm-all/", nil, []string{"npm publish"}},
		{"npm group, read-only writable member", config.Repository{Name: "npm-all", Format: config.FormatNPM, Type: config.TypeGroup,
			Group: &config.Group{Members: []string{"npm-ro"}, WritableMember: "npm-ro"}},
			base + "/repository/npm-all/", nil, []string{"npm publish"}},
		{"npm group, unknown writable member", config.Repository{Name: "npm-all", Format: config.FormatNPM, Type: config.TypeGroup,
			Group: &config.Group{Members: []string{"gone"}, WritableMember: "gone"}},
			base + "/repository/npm-all/", nil, []string{"npm publish"}},
		{"npm writable group", config.Repository{Name: "npm-all", Format: config.FormatNPM, Type: config.TypeGroup,
			Group: &config.Group{Members: []string{"npm-int"}, WritableMember: "npm-int"}},
			base + "/repository/npm-all/", []string{"npm publish --registry " + base + "/repository/npm-all/\n"}, nil},
		{"helm", config.Repository{Name: "charts", Format: config.FormatHelm, Type: config.TypeProxy},
			base + "/repository/charts",
			[]string{"| helm repo add charts " + base + "/repository/charts --username token --password-stdin\n", "helm search repo charts/\n"},
			[]string{"helm package", "--password "}},
		{"helm hosted", config.Repository{Name: "charts", Format: config.FormatHelm, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/charts", []string{"-T <chart>-<version>.tgz " + base + "/repository/charts/\n"}, nil},
		{"conda", config.Repository{Name: "forge", Format: config.FormatConda, Type: config.TypeProxy},
			base + "/repository/forge",
			[]string{"  - " + base + "/repository/forge\n", "pixi init -c " + base + "/repository/forge ",
				"machine stow.example.com login token password <YOUR_TOKEN>\n"},
			[]string{"upload", "-T "}},
		{"conda hosted", config.Repository{Name: "channel", Format: config.FormatConda, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/channel", []string{"upload artifactory --url " + base + "/repository --channel channel ", "-T '<name>-<version>-<build>.conda' '" + base + "/repository/channel/<platform>/'\n"}, nil},
		{"rubygems", config.Repository{Name: "gems", Format: config.FormatRubyGems, Type: config.TypeProxy},
			base + "/repository/gems",
			[]string{"bundle config set --global mirror.https://rubygems.org " + base + "/repository/gems\n", "bundle config set --global " + base + "/repository/gems \"token:$STOWHOUSE_TOKEN\"\n",
				"gem sources --add \"https://token:${STOWHOUSE_TOKEN}@stow.example.com:8443/repository/gems/\" --remove https://rubygems.org/\n"},
			[]string{"gem push"}},
		{"rubygems hosted", config.Repository{Name: "gems", Format: config.FormatRubyGems, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/gems", []string{"GEM_HOST_API_KEY=\"$STOWHOUSE_TOKEN\" gem push '<name>-<version>.gem' --host " + base + "/repository/gems\n"}, nil},
		{"terraform", config.Repository{Name: "reg", Format: config.FormatTerraform, Type: config.TypeProxy, Upstream: config.Upstream{URL: "https://registry.example"}},
			base + "/repository/reg/",
			[]string{`url     = "` + base + `/repository/reg/"`, `include = ["registry.example/*/*"]`, `credentials "stow.example.com:8443" {`},
			[]string{"services", "-T "}},
		{"terraform hosted", config.Repository{Name: "tf", Format: config.FormatTerraform, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/tf/",
			[]string{`host "stow.example.com:8443" {`, `"modules.v1"   = "` + base + `/repository/tf/v1/modules/"`, "-T 'terraform-provider-<type>_<version>_<os>_<arch>.zip' '" + base + "/repository/tf/v1/providers/"},
			[]string{"providers.v1"}},
		{"terraform group", config.Repository{Name: "all", Format: config.FormatTerraform, Type: config.TypeGroup, Group: &config.Group{Members: []string{"tf"}}},
			base + "/repository/all/", []string{`include = ["*/*/*"]`, `"providers.v1" = "` + base + `/repository/all/v1/providers/"`}, []string{"-T "}},
		{"composer", config.Repository{Name: "php", Format: config.FormatComposer, Type: config.TypeProxy},
			base + "/repository/php",
			[]string{`{"type": "composer", "url": "` + base + `/repository/php"}`, `{"packagist.org": false}`, `"stow.example.com:8443": {"username": "token", "password": "<YOUR_TOKEN>"}`},
			[]string{"-T "}},
		{"composer hosted", config.Repository{Name: "php", Format: config.FormatComposer, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/php", []string{"composer archive --format=zip", "-T package.zip '" + base + "/repository/php/dists/<vendor>/<package>/<version>.zip'\n"}, []string{"packagist.org"}},
		{"pub", config.Repository{Name: "dart", Format: config.FormatPub, Type: config.TypeProxy},
			base + "/repository/dart",
			[]string{"export PUB_HOSTED_URL=" + base + "/repository/dart\n", "dart pub token add " + base + "/repository/dart --env-var STOWHOUSE_TOKEN\n"},
			[]string{"publish_to"}},
		{"pub hosted", config.Repository{Name: "dart", Format: config.FormatPub, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/dart", []string{"publish_to: " + base + "/repository/dart\n"}, nil},
		{"swift", config.Repository{Name: "spm", Format: config.FormatSwift, Type: config.TypeProxy},
			base + "/repository/spm",
			[]string{"swift package-registry set " + base + "/repository/spm\n", "swift package-registry login " + base + "/repository/spm --token \"$STOWHOUSE_TOKEN\" --no-confirm\n"},
			[]string{"publish", "--allow-insecure-http"}},
		{"swift hosted", config.Repository{Name: "spm", Format: config.FormatSwift, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/spm", []string{"swift package-registry publish '<scope>.<name>' '<version>' --url " + base + "/repository/spm\n"}, nil},
		{"apk", config.Repository{Name: "alpine", Format: config.FormatAPK, Type: config.TypeProxy, APK: &config.APKSettings{FilterIndex: true}},
			base + "/repository/alpine",
			[]string{base + "/repository/alpine/v3.22/main\n" + base + "/repository/alpine/v3.22/community\n", "login token password", "-o \"/etc/apk/keys/$key\" " + base + "/repository/alpine/keys/\"$key\"\n"},
			[]string{"-T "}},
		{"apk passed through", config.Repository{Name: "alpine", Format: config.FormatAPK, Type: config.TypeProxy, APK: &config.APKSettings{}},
			base + "/repository/alpine", []string{"v3.22/main"}, []string{"/keys/"}},
		{"apk hosted", config.Repository{Name: "alpine", Format: config.FormatAPK, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/alpine", []string{base + "/repository/alpine\n", "/keys/", "-T '<name>-<version>.apk' "}, []string{"v3.22"}},
		{"huggingface", config.Repository{Name: "hf", Format: config.FormatHuggingFace, Type: config.TypeProxy},
			base + "/repository/hf", []string{"export HF_ENDPOINT=" + base + "/repository/hf\nexport HF_TOKEN=\"$STOWHOUSE_TOKEN\"\n", "hf download"}, []string{"-T ", "hosted repository"}},
		{"huggingface hosted", config.Repository{Name: "hf-int", Format: config.FormatHuggingFace, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/hf-int", []string{"export HF_ENDPOINT=" + base + "/repository/hf-int\n", "-T <file> \\\n  '" + base + "/repository/hf-int/<organization>/<model>/resolve/<revision>/<path>'\n"}, nil},
		{"cran", config.Repository{Name: "r", Format: config.FormatCRAN, Type: config.TypeProxy},
			base + "/repository/r", []string{"options(repos = c(CRAN = sprintf(\"" + strings.Replace(base, "://", "://stowhouse:%s@", 1) + "/repository/r\", token)))\n", "Sys.getenv(\"STOWHOUSE_TOKEN\")"}, []string{"--upload-file", "<YOUR_TOKEN>"}},
		{"cran hosted", config.Repository{Name: "r-int", Format: config.FormatCRAN, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/r-int", []string{"--upload-file '<package>_<version>.tar.gz' \\\n  '" + base + "/repository/r-int/src/contrib/<package>_<version>.tar.gz'\n"}, nil},
		{"hex", config.Repository{Name: "hexpkgs", Format: config.FormatHex, Type: config.TypeProxy},
			base + "/repository/hexpkgs", []string{"mix hex.repo add hexpkgs " + base + "/repository/hexpkgs --public-key stowhouse.pem --auth-key \"$STOWHOUSE_TOKEN\"\n", "/repository/hexpkgs/public_key\n"}, []string{"hex.publish", "hosted repository"}},
		{"hex hosted", config.Repository{Name: "hex-int", Format: config.FormatHex, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/hex-int", []string{"HEX_API_URL=" + base + "/repository/hex-int/api HEX_API_KEY=\"$STOWHOUSE_TOKEN\" mix hex.publish package\n"}, nil},
		{"ansible", config.Repository{Name: "galaxy", Format: config.FormatAnsible, Type: config.TypeProxy},
			base + "/repository/galaxy/", []string{"[galaxy]\nserver_list = stowhouse\n\n[galaxy_server.stowhouse]\nurl = " + base + "/repository/galaxy/\n", "ANSIBLE_GALAXY_SERVER_STOWHOUSE_TOKEN=\"$STOWHOUSE_TOKEN\""}, []string{"collection publish", "hosted repository"}},
		{"ansible hosted", config.Repository{Name: "cols", Format: config.FormatAnsible, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/cols/", []string{"url = " + base + "/repository/cols/\n", "ansible-galaxy collection publish '<namespace>-<name>-<version>.tar.gz'\n"}, nil},
		{"gitlfs", config.Repository{Name: "lfs", Format: config.FormatGitLFS, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/lfs/", []string{"git config -f .lfsconfig lfs.url '" + base + "/repository/lfs/<project>'\n", "git lfs push --all origin\n"}, []string{"<YOUR_TOKEN>", "$STOWHOUSE_TOKEN"}},
		{"conan", config.Repository{Name: "cpp", Format: config.FormatConan, Type: config.TypeProxy},
			base + "/repository/cpp",
			[]string{"conan remote add cpp " + base + "/repository/cpp --index 0\nconan remote disable conancenter\n", "CONAN_PASSWORD=\"$STOWHOUSE_TOKEN\" conan remote auth cpp --force\n"},
			[]string{"conan upload"}},
		{"conan hosted", config.Repository{Name: "cpp", Format: config.FormatConan, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/cpp", []string{"conan upload '<name>/<version>' --remote cpp --confirm\n"}, []string{"disable conancenter\n"}},
		{"nuget", config.Repository{Name: "dotnet", Format: config.FormatNuGet, Type: config.TypeProxy},
			base + "/repository/dotnet/index.json",
			[]string{`<add key="stowhouse" value="` + base + `/repository/dotnet/index.json" protocolVersion="3" />` + "\n",
				`<add key="ClearTextPassword" value="%STOWHOUSE_TOKEN%" />`},
			[]string{"nuget push", "allowInsecureConnections"}},
		{"nuget hosted", config.Repository{Name: "dotnet", Format: config.FormatNuGet, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/dotnet/index.json", []string{"dotnet nuget push '<package>.<version>.nupkg' --source stowhouse\n"}, nil},
		{"pypi", config.Repository{Name: "pypi", Format: config.FormatPyPI, Type: config.TypeProxy},
			base + "/repository/pypi/simple/",
			[]string{"index-url = " + base + "/repository/pypi/simple/\n",
				"export UV_DEFAULT_INDEX=" + base + "/repository/pypi/simple/\n",
				"machine stow.example.com login token password <YOUR_TOKEN>\n"},
			[]string{"uv publish", "@stow.example.com"}},
		{"pypi hosted", config.Repository{Name: "py-int", Format: config.FormatPyPI, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/py-int/simple/", []string{`UV_PUBLISH_PASSWORD="$STOWHOUSE_TOKEN" uv publish --publish-url ` + base + "/repository/py-int/legacy/", ` 'dist/*'` + "\n"},
			[]string{"--password"}},
		{"go", config.Repository{Name: "go", Format: config.FormatGo, Type: config.TypeProxy},
			base + "/repository/go",
			[]string{"export GOPROXY=" + base + "/repository/go\n", "machine stow.example.com:8443 login token password <YOUR_TOKEN>\n"},
			[]string{"GOSUMDB", "GOPRIVATE"}},
		{"go, default database named", config.Repository{Name: "go", Format: config.FormatGo, Type: config.TypeProxy,
			Go: &config.GoSettings{SumDB: config.GoSumDB{PublicKey: config.DefaultGoSumDBKey}}},
			base + "/repository/go", nil, []string{"GOSUMDB", "GOPRIVATE"}},
		{"go, own database and private modules", config.Repository{Name: "go", Format: config.FormatGo, Type: config.TypeProxy,
			Go: &config.GoSettings{SumDB: config.GoSumDB{Name: "sum.corp", PublicKey: "sum.corp+0123abcd+AbCd/ef+gh"},
				PrivatePatterns: []string{"*.corp.example.com", "github.com/acme/*"}}},
			base + "/repository/go",
			[]string{"export GOSUMDB=sum.corp+0123abcd+AbCd/ef+gh\n",
				"private=$(go env GOPRIVATE)\n" + `export GOPRIVATE="${private:+$private,}"'*.corp.example.com,github.com/acme/*'` + "\n" +
					"for v in GONOPROXY GONOSUMDB; do\n  cur=$(go env \"$v\")\n" +
					`  [ "$cur" = "$GOPRIVATE" ] || export "$v=$cur,"'*.corp.example.com,github.com/acme/*'` + "\n" + "done\n"},
			// An override that is not set must stay unset, so that it
			// keeps following GOPRIVATE: no line exports one by name.
			[]string{"export GONOPROXY", "export GONOSUMDB"}},
		{"cargo", config.Repository{Name: "cargo", Format: config.FormatCargo, Type: config.TypeProxy},
			base + "/repository/cargo/",
			[]string{`index = "sparse+` + base + `/repository/cargo/"`, `replace-with = "stowhouse"`, `token = "<YOUR_TOKEN>"`}, nil},
		{"maven proxy", config.Repository{Name: "maven", Format: config.FormatMaven, Type: config.TypeProxy},
			base + "/repository/maven",
			[]string{"<url>" + base + "/repository/maven</url>", "<password>${env.STOWHOUSE_TOKEN}</password>", `url = uri("` + base + `/repository/maven")`,
				"<snapshots><enabled>true</enabled></snapshots>", "<activeProfiles><activeProfile>snapshots</activeProfile></activeProfiles>"},
			[]string{"distributionManagement"}},
		{"maven hosted", config.Repository{Name: "mvn-int", Format: config.FormatMaven, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/mvn-int", []string{"<distributionManagement>", "<snapshotRepository><id>stowhouse</id><url>" + base + "/repository/mvn-int</url>"}, nil},
		{"generic", config.Repository{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/files/",
			[]string{`printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -O '` + base + "/repository/files/<path>/<file>'\n",
				`printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -T <file> ` + "\\\n", "X-Checksum-Sha256"},
			[]string{`-H "Authorization`}},
		{"generic read-only", config.Repository{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &readOnly},
			base + "/repository/files/", nil, []string{"X-Checksum-Sha256", " -T "}},
		{"generic proxy", config.Repository{Name: "raw", Format: config.FormatGeneric, Type: config.TypeProxy, Upstream: config.Upstream{URL: "https://up.example"}},
			base + "/repository/raw/", []string{"-O '" + base + "/repository/raw/<path>/<file>'\n"}, []string{"X-Checksum-Sha256", " -T ", "up.example"}},
		{"oci hosted", config.Repository{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &hosted},
			"stow.example.com:8443/images/",
			[]string{`printf '%s\n' "$STOWHOUSE_TOKEN" | docker login stow.example.com:8443 --username token --password-stdin` + "\n", "docker pull 'stow.example.com:8443/images/<image>:<tag>'\n",
				"docker push 'stow.example.com:8443/images/<image>:<tag>'\n"},
			[]string{"/repository/", "https://", "echo "}},
		{"oci proxy", config.Repository{Name: "hub", Format: config.FormatOCI, Type: config.TypeProxy},
			"stow.example.com:8443/hub/", []string{"docker pull 'stow.example.com:8443/hub/<image>:<tag>'\n"}, []string{"docker push"}},
		{"apt proxy", config.Repository{Name: "debian", Format: config.FormatApt, Type: config.TypeProxy,
			Apt: &config.AptSettings{Distributions: []string{"bookworm", "bookworm-updates"}}},
			base + "/repository/debian",
			[]string{"deb [signed-by=/usr/share/keyrings/<archive-keyring>.gpg] " + base + "/repository/debian bookworm main\n",
				base + "/repository/debian bookworm-updates main\n",
				"machine stow.example.com:8443/repository/debian login token password <YOUR_TOKEN>\n"},
			[]string{"archive-key.asc"}},
		{"apt flat proxy", config.Repository{Name: "vendor", Format: config.FormatApt, Type: config.TypeProxy,
			Apt: &config.AptSettings{Flat: []string{".", "stable"}}},
			base + "/repository/vendor",
			[]string{"deb [signed-by=/usr/share/keyrings/<archive-keyring>.gpg] " + base + "/repository/vendor ./\n",
				"deb [signed-by=/usr/share/keyrings/<archive-keyring>.gpg] " + base + "/repository/vendor stable/\n"},
			[]string{"<distribution>", " main\n", "archive-key.asc"}},
		{"apt hosted", config.Repository{Name: "debs", Format: config.FormatApt, Type: config.TypeHosted, Hosted: &hosted,
			Apt: &config.AptSettings{Distributions: []string{"stable"}, Component: "contrib"}},
			base + "/repository/debs",
			[]string{"deb [signed-by=/etc/apt/keyrings/stowhouse-debs.asc] " + base + "/repository/debs stable contrib\n",
				`printf 'Authorization: Bearer %s\n' "$STOWHOUSE_TOKEN" | curl -fsS -H @- -o /etc/apt/keyrings/stowhouse-debs.asc ` + base + "/repository/debs/archive-key.asc\n"},
			[]string{`-H "Authorization`}},
		{"apt hosted with distributions and components", config.Repository{Name: "debs", Format: config.FormatApt, Type: config.TypeHosted, Hosted: &hosted,
			Apt: &config.AptSettings{Distributions: []string{"bookworm", "trixie"}, Components: []string{"main", "contrib"}}},
			base + "/repository/debs",
			[]string{"deb [signed-by=/etc/apt/keyrings/stowhouse-debs.asc] " + base + "/repository/debs bookworm main contrib\n",
				"deb [signed-by=/etc/apt/keyrings/stowhouse-debs.asc] " + base + "/repository/debs trixie main contrib\n"},
			[]string{"<distribution>"}},
		{"rpm proxy", config.Repository{Name: "rocky", Format: config.FormatRPM, Type: config.TypeProxy},
			base + "/repository/rocky/",
			[]string{"[stowhouse-rocky]\n", "baseurl=" + base + "/repository/rocky/\n", "gpgcheck=1\n", "repo_gpgcheck=0\n", "password=<YOUR_TOKEN>\n"},
			[]string{"repomd.xml.key"}},
		{"rpm proxy with paths", config.Repository{Name: "rocky", Format: config.FormatRPM, Type: config.TypeProxy,
			RPM: &config.RPMSettings{Paths: []string{"$releasever/BaseOS/$basearch/os", "9/extras/x86_64/os"}}},
			base + "/repository/rocky/",
			[]string{"[stowhouse-rocky-1]\n", "baseurl=" + base + "/repository/rocky/$releasever/BaseOS/$basearch/os/\n",
				"[stowhouse-rocky-2]\n", "baseurl=" + base + "/repository/rocky/9/extras/x86_64/os/\n"},
			[]string{"[stowhouse-rocky]\n", "baseurl=" + base + "/repository/rocky/\n", "%24"}},
		{"rpm hosted", config.Repository{Name: "rpms", Format: config.FormatRPM, Type: config.TypeHosted, Hosted: &hosted},
			base + "/repository/rpms/",
			[]string{"repo_gpgcheck=1\n", "gpgkey=" + base + "/repository/rpms/repodata/repomd.xml.key\n"}, nil},
	} {
		repos := []admin.Repository{{Name: "npm-int", Config: config.Repository{Type: config.TypeHosted, Hosted: &hosted}},
			{Name: "npm-ro", Config: config.Repository{Type: config.TypeHosted, Hosted: &readOnly}},
			{Name: "npm", Config: config.Repository{Type: config.TypeProxy}}}
		endpoint, snippets := Snippets(base+"/", tc.repo, Publishes(tc.repo, repos))
		if endpoint != tc.endpoint {
			t.Errorf("%s: endpoint %q, want %q", tc.what, endpoint, tc.endpoint)
		}
		if len(snippets) == 0 {
			t.Errorf("%s: no snippets", tc.what)
		}
		var all strings.Builder
		ids := map[string]bool{}
		for _, s := range snippets {
			if s.ID == "" || ids[s.ID] || s.Title == "" || s.Where == "" || !strings.HasSuffix(s.Text, "\n") {
				t.Errorf("%s: snippet %+v: empty or repeated id, no title or place, or text without a final newline", tc.what, s)
			}
			ids[s.ID] = true
			all.WriteString(s.Text)
		}
		for _, w := range tc.want {
			if !strings.Contains(all.String(), w) {
				t.Errorf("%s: snippets lack %q\n%s", tc.what, w, all.String())
			}
		}
		for _, a := range tc.absent {
			if strings.Contains(all.String(), a) {
				t.Errorf("%s: snippets have %q\n%s", tc.what, a, all.String())
			}
		}
		// A token starts with stw_: no snippet may carry anything that
		// looks like one.
		if strings.Contains(all.String(), "stw_") {
			t.Errorf("%s: a snippet has a token-like value\n%s", tc.what, all.String())
		}
	}
}

// TestClientSnippetsBasePath checks a server.base_url with a path: it is
// part of every repository URL and of the credential keys that include a
// path, and an unknown format gets the URL and no snippet.
func TestClientSnippetsBasePath(t *testing.T) {
	_, s := Snippets("https://example.com/stow", config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy}, false)
	if want := "registry=https://example.com/stow/repository/npm/\n//example.com/stow/repository/npm/:_authToken=${STOWHOUSE_TOKEN}\n"; len(s) != 1 || s[0].Text != want {
		t.Errorf("npm under a base path: %+v, want %q", s, want)
	}
	endpoint, s := Snippets("https://example.com", config.Repository{Name: "x", Format: "cobol"}, false)
	if endpoint != "https://example.com/repository/x/" || len(s) != 0 {
		t.Errorf("unknown format: %q %+v", endpoint, s)
	}
	// "=", ";" and "," in the base path would split an .npmrc key, start
	// a comment and separate GOPROXY entries: they are percent-encoded,
	// the same in the registry URL, the auth key and the publish URL.
	h := config.DefaultHosted()
	_, s = Snippets("https://example.com/a=b;c,d", config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h}, true)
	if want := "registry=https://example.com/a%3Db%3Bc%2Cd/repository/npm/\n//example.com/a%3Db%3Bc%2Cd/repository/npm/:_authToken=${STOWHOUSE_TOKEN}\n"; s[0].Text != want {
		t.Errorf("npm, delimiters in the base path: %q, want %q", s[0].Text, want)
	}
	if want := "npm publish --registry https://example.com/a%3Db%3Bc%2Cd/repository/npm/\n"; s[1].Text != want {
		t.Errorf("npm publish, delimiters in the base path: %q, want %q", s[1].Text, want)
	}
	_, s = Snippets("https://example.com/a,b", config.Repository{Name: "go", Format: config.FormatGo, Type: config.TypeProxy}, false)
	if want := "export GOPROXY=https://example.com/a%2Cb/repository/go\n"; s[0].Text != want {
		t.Errorf("go, a comma in the base path: %q, want %q", s[0].Text, want)
	}
	// Gradle refuses http unless allowed: the line is there for http only.
	for base, want := range map[string]bool{"http://127.0.0.1:8080": true, "https://example.com": false} {
		_, s = Snippets(base, config.Repository{Name: "maven", Format: config.FormatMaven, Type: config.TypeProxy}, false)
		var gradle string
		for _, x := range s {
			if x.ID == "gradle" {
				gradle = x.Text
			}
		}
		if got := strings.Contains(gradle, "        isAllowInsecureProtocol = true\n"); got != want || gradle == "" {
			t.Errorf("gradle for %s: isAllowInsecureProtocol = %v, want %v\n%s", base, got, want, gradle)
		}
	}
	// An http base URL: apt's auth.conf entry names the scheme, since an
	// entry without one matches https only.
	_, s = Snippets("http://127.0.0.1:8080", config.Repository{Name: "debian", Format: config.FormatApt, Type: config.TypeProxy}, false)
	if got, want := s[len(s)-1].Text, "machine http://127.0.0.1:8080/repository/debian login token password <YOUR_TOKEN>\n"; got != want {
		t.Errorf("apt auth over http: %q, want %q", got, want)
	}
}

// TestClientSnippetsNPMScope checks the .npmrc credential key: npm looks
// a token up under the registry URL as WHATWG URL parsing prints it, with
// the host in lower case and the scheme's default port left out, so the
// key is written that way whatever server.base_url spells.
func TestClientSnippetsNPMScope(t *testing.T) {
	for base, want := range map[string]string{
		"https://registry.example:443":      "//registry.example/repository/npm/",
		"https://Registry.EXAMPLE":          "//registry.example/repository/npm/",
		"http://Registry.Example:80/Stow":   "//registry.example/Stow/repository/npm/",
		"https://registry.example:80":       "//registry.example:80/repository/npm/",
		"http://registry.example:443":       "//registry.example:443/repository/npm/",
		"https://registry.example:8443/a=b": "//registry.example:8443/a%3Db/repository/npm/",
		"https://[2001:DB8::1]:443":         "//[2001:db8::1]/repository/npm/",
		"http://[::1]:8080":                 "//[::1]:8080/repository/npm/",
		// An address is written in its shortest form and a name outside
		// ASCII in its ASCII form, as npm's URL parser prints them.
		"https://[2001:0db8:0:0:0:0:0:1]":      "//[2001:db8::1]/repository/npm/",
		"https://[1:0:0:2:0:0:0:3]:8443":       "//[1:0:0:2::3]:8443/repository/npm/",
		"https://[::FFFF:1.2.3.4]":             "//[::ffff:102:304]/repository/npm/",
		"https://b\u00fccher.example":          "//xn--bcher-kva.example/repository/npm/",
		"https://B\u00dcCHER.Example:443/stow": "//xn--bcher-kva.example/stow/repository/npm/",
		"https://stra\u00dfe.example:8443":     "//xn--strae-oqa.example:8443/repository/npm/",
	} {
		_, s := Snippets(base, config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy}, false)
		if len(s) != 1 || !strings.Contains(s[0].Text, "\n"+want+":_authToken=${STOWHOUSE_TOKEN}\n") {
			t.Errorf("%s: .npmrc %+v, want the key %q", base, s, want)
		}
	}
}

// TestClientSnippetsBasePathAsConfigured checks that the path of
// server.base_url reaches every snippet as it is spelled. The repository
// page and the URLs in generated metadata are format.PublicBase, which
// drops one trailing slash and nothing else: an empty segment is part of
// the path a reverse proxy is keyed on, so the snippets keep it too.
func TestClientSnippetsBasePathAsConfigured(t *testing.T) {
	for _, base := range []string{"https://example.com/stow//", "https://example.com//"} {
		want := strings.TrimSuffix(base, "/") // What format.PublicBase returns.
		endpoint, s := Snippets(base, config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy}, false)
		if got := want + "/repository/npm/"; endpoint != got {
			t.Errorf("%s: endpoint %q, want %q", base, endpoint, got)
		}
		if line := "registry=" + want + "/repository/npm/\n"; len(s) != 1 || !strings.HasPrefix(s[0].Text, line) {
			t.Errorf("%s: .npmrc %+v, want the registry line %q", base, s, line)
		}
		// apt keys its credentials by host and path too.
		_, s = Snippets(base, config.Repository{Name: "debian", Format: config.FormatApt, Type: config.TypeProxy}, false)
		machine := strings.TrimPrefix(want, "https://") + "/repository/debian"
		if got, line := s[len(s)-1].Text, "machine "+machine+" login token password <YOUR_TOKEN>\n"; got != line {
			t.Errorf("%s: apt auth %q, want %q", base, got, line)
		}
	}
}

// TestClientSnippetsNPMKeyPath checks the path of the .npmrc credential
// key: it is the registry URL's path as it is configured, empty segments
// included, since npm's URL parser keeps them. A path with a dot segment,
// which that parser would resolve, never gets here: config validation
// refuses such a server.base_url.
func TestClientSnippetsNPMKeyPath(t *testing.T) {
	for base, want := range map[string]string{
		"https://registry.example/stow/packages": "//registry.example/stow/packages/repository/npm/",
		"https://registry.example/a.b/..c":       "//registry.example/a.b/..c/repository/npm/",
		"https://example.com/stow//":             "//example.com/stow//repository/npm/",
	} {
		_, s := Snippets(base, config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy}, false)
		if len(s) != 1 || !strings.Contains(s[0].Text, "\n"+want+":_authToken=${STOWHOUSE_TOKEN}\n") {
			t.Errorf("%s: .npmrc %+v, want the key %q", base, s, want)
		}
		// The registry URL keeps the configured path.
		if line := "registry=" + strings.TrimSuffix(base, "/") + "/repository/npm/\n"; !strings.HasPrefix(s[0].Text, line) {
			t.Errorf("%s: .npmrc %q, want the registry line %q", base, s[0].Text, line)
		}
	}
}

// TestClientSnippetsNPMKeyAddress checks the host of the .npmrc key where
// server.base_url spells an IPv4 address another way than a URL parser
// prints it, and the note on a host npm's parser refuses. Each expectation
// is what node's URL (npm's parser) prints for the registry URL; with
// "http://0x7f.1:<port>" npm 10.9 sent the token for the key under
// 127.0.0.1 and none for the key as written.
func TestClientSnippetsNPMKeyAddress(t *testing.T) {
	for base, want := range map[string]string{
		"http://0x7f.1:8080":        "//127.0.0.1:8080/repository/npm/",
		"http://0X7F.0.0.1:8080":    "//127.0.0.1:8080/repository/npm/",
		"http://0177.0.0.1":         "//127.0.0.1/repository/npm/",
		"http://2130706433:8080":    "//127.0.0.1:8080/repository/npm/",
		"http://127.1:8080":         "//127.0.0.1:8080/repository/npm/",
		"https://1.2.3":             "//1.2.0.3/repository/npm/",
		"https://10.0.0.5.:8443":    "//10.0.0.5:8443/repository/npm/",
		"https://192.168.1.10":      "//192.168.1.10/repository/npm/",
		"https://registry.example.": "//registry.example./repository/npm/",
		"https://v1.example":        "//v1.example/repository/npm/",
		"https://0x.example":        "//0x.example/repository/npm/",
	} {
		_, s := Snippets(base, config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy}, false)
		if len(s) != 1 || !strings.Contains(s[0].Text, "\n"+want+":_authToken=${STOWHOUSE_TOKEN}\n") {
			t.Errorf("%s: .npmrc %+v, want the key %q", base, s, want)
		}
		if strings.Contains(s[0].Note, "npm cannot use this URL") {
			t.Errorf("%s: the note says npm cannot use the URL: %q", base, s[0].Note)
		}
	}
	// node's URL throws ERR_INVALID_URL for each of these, and npm stops
	// with "Invalid URL": no key would be found, so the note says so.
	for _, base := range []string{
		"https://[fe80::1%25eth0]:8443", "http://[::1%25lo]:8080", "http://1.2.3.4.5", "http://256.1.1.1",
		"http://0x100000000", "http://09.1", "http://example.0x1", "https://registry.example:65536",
	} {
		_, s := Snippets(base, config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy}, false)
		if len(s) != 1 || !strings.HasPrefix(s[0].Note, "npm cannot use this URL") {
			t.Errorf("%s: .npmrc %+v, want a note that npm cannot use the URL", base, s)
		}
	}
}

// TestClientSnippetsNPMKeyPort checks that a port is normalised as a
// number for the .npmrc key, as npm's URL parser does: ":0443" is the
// default https port and is left out.
func TestClientSnippetsNPMKeyPort(t *testing.T) {
	for base, want := range map[string]string{
		"https://registry.example:0443":  "//registry.example/repository/npm/",
		"https://registry.example:00443": "//registry.example/repository/npm/",
		"http://registry.example:080":    "//registry.example/repository/npm/",
		"https://registry.example:00080": "//registry.example:80/repository/npm/",
		"https://registry.example:08443": "//registry.example:8443/repository/npm/",
		"https://registry.example:0":     "//registry.example:0/repository/npm/",
	} {
		_, s := Snippets(base, config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy}, false)
		if len(s) != 1 || !strings.Contains(s[0].Text, "\n"+want+":_authToken=${STOWHOUSE_TOKEN}\n") {
			t.Errorf("%s: .npmrc %+v, want the key %q", base, s, want)
		}
	}
}

// TestClientSnippetsOCIHost checks the registry in the OCI blocks: docker,
// podman, crane and oras read the first component of a reference as a
// registry only when it holds a dot or a colon, or is "localhost", so a
// single-label host carries the scheme's default port. Login, the image
// references and the endpoint all name the same registry.
func TestClientSnippetsOCIHost(t *testing.T) {
	hosted := config.DefaultHosted()
	for base, want := range map[string]string{
		"https://registry":            "registry:443",
		"https://stow":                "stow:443",
		"http://localhost":            "localhost",
		"https://registry.example":    "registry.example",
		"https://registry:8443":       "registry:8443",
		"http://127.0.0.1:8080":       "127.0.0.1:8080",
		"https://[2001:db8::1]":       "[2001:db8::1]",
		"https://stow.example.com/ui": "stow.example.com",
	} {
		endpoint, s := Snippets(base, config.Repository{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &hosted}, true)
		if endpoint != want+"/images/" {
			t.Errorf("%s: endpoint %q, want %q", base, endpoint, want+"/images/")
		}
		var all strings.Builder
		for _, x := range s {
			all.WriteString(x.Text)
		}
		for _, line := range []string{
			"docker login " + shq(want) + " --username token --password-stdin\n",
			"docker pull " + shq(want+"/images/<image>:<tag>") + "\n",
			"docker push " + shq(want+"/images/<image>:<tag>") + "\n",
		} {
			if !strings.Contains(all.String(), line) {
				t.Errorf("%s: OCI blocks lack %q\n%s", base, line, all.String())
			}
		}
	}
}

// TestClientSnippetsNetrcMachine checks the ~/.netrc machine names for pip
// and uv: both ask netrc for the request URL's host in lower case, and
// matching is exact. Outside ASCII pip asks for the name as written and uv
// for its punycode form. For an IPv4 address spelled another way than four
// decimal numbers pip asks for it as written and uv for the decimal form
// (seen with pip 24.0 and uv 0.11 against "http://0x7f.1:<port>"). Such a
// host therefore gets a line for each.
func TestClientSnippetsNetrcMachine(t *testing.T) {
	for base, want := range map[string][]string{
		"https://registry.example":         {"registry.example"},
		"https://Registry.EXAMPLE":         {"registry.example"},
		"https://STOW.example.com:8443/a":  {"stow.example.com"},
		"https://b\u00fccher.example":      {"b\u00fccher.example", "xn--bcher-kva.example"},
		"https://B\u00dcCHER.Example:8443": {"b\u00fccher.example", "xn--bcher-kva.example"},
		"https://stra\u00dfe.example":      {"stra\u00dfe.example", "xn--strae-oqa.example"},
		"http://127.0.0.1:8080":            {"127.0.0.1"},
		"http://0x7f.1:8080":               {"0x7f.1", "127.0.0.1"},
		"http://127.1:8080":                {"127.1", "127.0.0.1"},
		"http://1.2.3.4.5":                 {"1.2.3.4.5"},
		"https://[2001:DB8::1]:8443":       {"2001:db8::1"},
		"http://[::1]:8080":                {"::1"},
	} {
		_, s := Snippets(base, config.Repository{Name: "pypi", Format: config.FormatPyPI, Type: config.TypeProxy}, false)
		var netrc Snippet
		for _, x := range s {
			if x.ID == "netrc" {
				netrc = x
			}
		}
		var b strings.Builder
		for _, m := range want {
			b.WriteString("machine " + m + " login token password <YOUR_TOKEN>\n")
		}
		if netrc.Text != b.String() {
			t.Errorf("%s: netrc %q, want %q", base, netrc.Text, b.String())
		}
		if got := strings.Contains(netrc.Note, "Both lines are needed"); got != (len(want) > 1) {
			t.Errorf("%s: note says two lines are needed = %v, want %v: %q", base, got, len(want) > 1, netrc.Note)
		}
	}
}

// TestClientSnippetsTokenNotes checks that the blocks a token is typed
// into say what a client does to a token with a backslash or a quote,
// which an imported token may have (auth.ValidToken), and how to write it:
// with a backslash before each. test/e2e (TestClientConfigSnippets) types
// such a token that way and has cargo, pip and uv send it.
func TestClientSnippetsTokenNotes(t *testing.T) {
	for format, id := range map[string]string{config.FormatPyPI: "netrc", config.FormatCargo: "cargo-credentials"} {
		_, snippets := Snippets("https://example.com", config.Repository{Name: "r", Format: format, Type: config.TypeProxy}, false)
		var note string
		for _, s := range snippets {
			if s.ID == id {
				note = s.Note
			}
		}
		if !strings.Contains(note, "backslash before each of them") || !strings.Contains(note, "double quote") {
			t.Errorf("%s %s: note %q does not say how a backslash and a double quote are written", format, id, note)
		}
		if strings.Contains(note, "use a generated token") {
			t.Errorf("%s %s: note %q still sends the reader to a generated token", format, id, note)
		}
	}
}

// TestClientSnippetsHostileBaseURL checks that a server.base_url with
// characters that mean something to a shell, XML or a quoted string is
// quoted or escaped for each place it is pasted into. Every URL below
// passes config validation.
func TestClientSnippetsHostileBaseURL(t *testing.T) {
	hosted := config.DefaultHosted()
	const (
		base = `https://example.com/stow&prod/it's a "$HOME" <x>`
		// enc is base as url.URL.EscapedPath prints it: no space or
		// quote is left, "&" and "$" are. Shell blocks hold it in
		// single quotes (sh).
		enc = `https://example.com/stow&prod/it%27s%20a%20%22$HOME%22%20%3Cx%3E`
		sh  = enc
	)
	for _, tc := range []struct {
		format string
		want   []string
	}{
		{config.FormatNPM, []string{"registry=" + enc + "/repository/r/\n", "npm publish --registry '" + sh + "/repository/r/'\n"}},
		{config.FormatPyPI, []string{"index-url = " + enc + "/repository/r/simple/\n", "export UV_DEFAULT_INDEX='" + sh + "/repository/r/simple/'\n",
			"uv publish --publish-url '" + sh + "/repository/r/legacy/' \\\n"}},
		{config.FormatGo, []string{"export GOPROXY='" + sh + "/repository/r'\n"}},
		{config.FormatHuggingFace, []string{"export HF_ENDPOINT='" + sh + "/repository/r'\n"}},
		{config.FormatAnsible, []string{"url = " + enc + "/repository/r/\n"}},
		{config.FormatGitLFS, []string{"lfs.url '" + sh + "/repository/r/<project>'\n"}},
		{config.FormatCargo, []string{`index = "sparse+` + enc + `/repository/r/"` + "\n"}},
		{config.FormatMaven, []string{`<url>https://example.com/stow&amp;prod/it%27s%20a%20%22$HOME%22%20%3Cx%3E/repository/r</url>`,
			`url = uri("https://example.com/stow&prod/it%27s%20a%20%22\$HOME%22%20%3Cx%3E/repository/r")`,
			`<snapshotRepository><id>stowhouse</id><url>https://example.com/stow&amp;prod/`}},
		{config.FormatGeneric, []string{"-O '" + sh + "/repository/r/<path>/<file>'\n", "  '" + sh + "/repository/r/<path>/<file>'\n"}},
		{config.FormatApt, []string{"] " + enc + "/repository/r <distribution> main\n", " '" + sh + "/repository/r/archive-key.asc'\n",
			"machine example.com/stow&prod/it%27s%20a%20%22$HOME%22%20%3Cx%3E/repository/r login"}},
		{config.FormatRPM, []string{"baseurl=https://example.com/stow&prod/it%27s%20a%20%22%24HOME%22%20%3Cx%3E/repository/r/\n"}},
	} {
		_, snippets := Snippets(base, config.Repository{Name: "r", Format: tc.format, Type: config.TypeHosted, Hosted: &hosted}, true)
		var all strings.Builder
		for _, s := range snippets {
			all.WriteString(s.Text)
		}
		for _, w := range tc.want {
			if !strings.Contains(all.String(), w) {
				t.Errorf("%s: snippets lack %q\n%s", tc.format, w, all.String())
			}
		}
		// The raw URL, with its space and quotes, is in no block.
		if strings.Contains(all.String(), `it's a "`) {
			t.Errorf("%s: a block has the unescaped URL\n%s", tc.format, all.String())
		}
	}
	for in, want := range map[string]string{"": "''", "a b": "'a b'", "it's": `'it'\''s'`, "https://h:1/a%20b+c=d,e@f~g": "https://h:1/a%20b+c=d,e@f~g", "a&b": "'a&b'", "$(x)": "'$(x)'"} {
		if got := shq(in); got != want {
			t.Errorf("shq(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTerraformVariable: the name a client reads a host's token from.
func TestTerraformVariable(t *testing.T) {
	for _, tc := range []struct{ name, port, want string }{
		{"my-stow.example.com", "", "TF_TOKEN_my__stow_example_com "}, {"stow.example", "443", "TF_TOKEN_stow_example "}, {"stow.example", "8443", "cannot hold"},
	} {
		if got := terraformVariable(tc.name, tc.port); !strings.Contains(got, tc.want) {
			t.Errorf("%s:%s: %s", tc.name, tc.port, got)
		}
	}
}

// TestSnippetsOnOCIHost: an oci repository that a hostname names is shown
// by that hostname, with the port of the base URL and without the
// repository's name, and says that the long form works too.
func TestSnippetsOnOCIHost(t *testing.T) {
	hosted := config.DefaultHosted()
	repo := config.Repository{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &hosted}
	for base, want := range map[string]string{
		"https://stow.example.com:8443": "images.example.com:8443",
		"https://stow.example.com":      "images.example.com",
		"http://stowhouse":              "images.example.com",
	} {
		endpoint, s := SnippetsOn(base, "images.example.com", repo, true)
		var all strings.Builder
		for _, sn := range s {
			all.WriteString(sn.Text + sn.Note)
			for _, f := range sn.Files {
				all.WriteString(f.Text)
			}
		}
		text := all.String()
		for _, part := range []string{"docker login " + want + " ", "docker pull '" + want + "/<image>:<tag>'", "docker push '" + want + "/<image>:<tag>'", `"` + want + `": {"auth"`, "/images/<image> names the same images"} {
			if !strings.Contains(text, part) {
				t.Errorf("%s: no %q in\n%s", base, part, text)
			}
		}
		if endpoint != want+"/" || strings.Contains(text, want+"/images/") {
			t.Errorf("%s: endpoint %q\n%s", base, endpoint, text)
		}
	}
	// No hostname, and another format, are as Snippets.
	plain, _ := Snippets("https://stow.example.com", repo, true)
	if on, _ := SnippetsOn("https://stow.example.com", "", repo, true); on != plain || plain != "stow.example.com/images/" {
		t.Errorf("without a hostname: %q, %q", on, plain)
	}
	npm := config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &hosted}
	if on, _ := SnippetsOn("https://stow.example.com", "images.example.com", npm, true); on != "https://stow.example.com/repository/npm/" {
		t.Errorf("npm: %q", on)
	}
}
