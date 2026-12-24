//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// nugetConfig is a node with a NuGet proxy, a hosted repository and a group
// of both. %[1]s is the upstream's service index, %[2]s and %[3]s the
// sha256 of a token that may write and of one that may only read. The
// doubled verbs are boot's.
const nugetConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: nuget-up
    format: nuget
    type: proxy
    upstream: {url: %[1]q}
    policy: [cooldown]
  - {name: nuget-int, format: nuget, type: hosted}
  - name: nuget
    format: nuget
    type: group
    group: {members: [nuget-up, nuget-int], writable_member: nuget-int, exclusive: ["corp.*"]}
policy:
  rules:
    - {name: cooldown, type: min-age, min_age: 7d}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// dotnetCLI runs dotnet with a home, package folder and caches of its own.
type dotnetCLI struct {
	t    *testing.T
	bin  string
	home string
	env  []string
}

func newDotnetCLI(t *testing.T) *dotnetCLI {
	t.Helper()
	home := t.TempDir()
	c := &dotnetCLI{t: t, bin: testutil.LookClient(t, "dotnet"), home: home}
	c.env = append([]string{
		"HOME=" + home, "PATH=" + os.Getenv("PATH"), "TMPDIR=" + home,
		"DOTNET_CLI_HOME=" + home, "DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_NOLOGO=1",
		// A CI image may have no ICU. This also makes the messages English.
		"DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1",
		"NUGET_PACKAGES=" + filepath.Join(home, "packages"), "NUGET_HTTP_CACHE_PATH=" + filepath.Join(home, "http"),
		// No build server outlives a command, or is shared with another test.
		"MSBUILDDISABLENODEREUSE=1", "DOTNET_CLI_USE_MSBUILD_SERVER=0", "UseSharedCompilation=false",
	}, testutil.LoaderEnv()...)
	return c
}

func (c *dotnetCLI) run(dir, token string, args ...string) (string, error) {
	c.t.Helper()
	cmd := exec.CommandContext(c.t.Context(), c.bin, args...) //nolint:gosec // Test runs the client under test.
	cmd.Dir, cmd.Env = dir, slices.Concat(c.env, []string{"STOWHOUSE_TOKEN=" + token})
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (c *dotnetCLI) must(dir, token string, args ...string) string {
	c.t.Helper()
	out, err := c.run(dir, token, args...)
	if err != nil {
		c.t.Fatalf("dotnet %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// write puts files, name and content in turn, into a new directory.
func (c *dotnetCLI) write(files ...string) string {
	c.t.Helper()
	dir := c.t.TempDir()
	for i := 0; i+1 < len(files); i += 2 {
		if err := os.WriteFile(filepath.Join(dir, files[i]), []byte(files[i+1]), 0o600); err != nil {
			c.t.Fatal(err)
		}
	}
	return dir
}

// nugetSource is a nuget.config with url as its one source and the
// token in $STOWHOUSE_TOKEN, as the client setup page has it.
func nugetSource(url string) string {
	return `<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear />` +
		`<add key="stowhouse" value="` + url + `/index.json" protocolVersion="3" allowInsecureConnections="true" /></packageSources>` +
		`<packageSourceCredentials><stowhouse><add key="Username" value="token" /><add key="ClearTextPassword" value="%STOWHOUSE_TOKEN%" /></stowhouse></packageSourceCredentials></configuration>`
}

// project is a class library that references refs, "<id> <version>" each.
func project(props string, refs ...string) string {
	var b strings.Builder
	b.WriteString(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>` + props + `</PropertyGroup><ItemGroup>`)
	for _, r := range refs {
		id, v, _ := strings.Cut(r, " ")
		fmt.Fprintf(&b, `<PackageReference Include="%s" Version="%s" />`, id, v)
	}
	b.WriteString(`</ItemGroup></Project>`)
	return b.String()
}

// restored is what a restore of the project in dir resolved, as
// "<id>/<version>" keys.
func restored(t *testing.T, dir string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "obj", "project.assets.json")) //nolint:gosec // The test's own file.
	if err != nil {
		t.Fatal(err)
	}
	var assets struct{ Libraries map[string]json.RawMessage }
	if err := json.Unmarshal(b, &assets); err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for k := range assets.Libraries {
		out[k] = true
	}
	return out
}

// TestNuGet runs the real dotnet against a NuGet proxy, a hosted repository
// and a group of both: a restore through the proxy that leaves out the
// version under the minimum age and says why when asked for it, unlisted
// versions, packages that are not what the feed says; pack and push with an
// API key and with the credentials of nuget.config, unlist; and a restore
// from the group, where a hosted package's id is never the upstream's.
func TestNuGet(t *testing.T) {
	t.Parallel()
	dotnet := newDotnetCLI(t)
	up := fakeupstream.NewNuGet(t)
	month := time.Now().Add(-30 * 24 * time.Hour)
	add := func(id, version string, published time.Time, deps ...string) []byte {
		return up.Add(t, fakeupstream.NuGetPackage{ID: id, Version: version, Published: published, Dependencies: deps, License: "MIT"})
	}
	want := add("Fake.Lib", "1.1.0", month, "Fake.Dep 2.0")
	add("Fake.Lib", "1.2.0", time.Now().Add(-time.Hour))
	add("Fake.Dep", "2.0.0", month)
	up.Add(t, fakeupstream.NuGetPackage{ID: "Fake.Unlisted", Version: "1.0.0", Published: month, Unlisted: true})
	up.Add(t, fakeupstream.NuGetPackage{ID: "Fake.Tampered", Version: "1.0.0", Published: month,
		Hash: strings.Repeat("A", 86) + "=="})
	add("Fake.Secret", "1.0.0", month)
	add("Acme.Core", "99.0.0", month) // the confusion
	add("Corp.New", "1.0.0", month)
	up.SetVulnerabilities(`{"fake.dep":[{"url":"https://github.com/advisories/GHSA-fake","severity":2,"versions":"(, 2.1.0)"}]}`)
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(nugetConfig, up.URL, pushSum, readSum), 60*time.Second)
	repo := func(name string) string { return n.url + "/repository/" + name }
	restore := func(name, token string, refs ...string) (dir, out string, err error) {
		dir = dotnet.write("nuget.config", nugetSource(repo(name)), "app.csproj", project("", refs...))
		out, err = dotnet.run(dir, token, "restore")
		return dir, out, err
	}

	// The proxy: the floating version is the newest that policy allows, and
	// the upstream's vulnerability data still warns.
	dir, out, err := restore("nuget-up", readTok, "fake.lib 1.*", "Fake.Dep 2.0.0", "Fake.Unlisted 1.0")
	if err != nil {
		t.Fatalf("dotnet restore: %v\n%s", err, out)
	}
	got := restored(t, dir)
	if !got["Fake.Lib/1.1.0"] || !got["Fake.Dep/2.0.0"] || !got["Fake.Unlisted/1.0.0"] || len(got) != 3 {
		t.Errorf("restored %v", got)
	}
	if !strings.Contains(out, "GHSA-fake") {
		t.Errorf("restore does not warn of the known vulnerability:\n%s", out)
	}
	if b, err := os.ReadFile(filepath.Join(dotnet.home, "packages", "fake.lib", "1.1.0", "fake.lib.1.1.0.nupkg")); err != nil || !bytes.Equal(b, want) {
		t.Errorf("the restored package: %v, or other bytes than the upstream's", err)
	}
	if _, out, err := restore("nuget-up", readTok, "Fake.Tampered 1.0.0"); err == nil || !strings.Contains(out, "integrity") {
		t.Errorf("restore of a package that is not what the feed says: %v\n%s", err, out)
	}
	if _, out, err := restore("nuget-up", "stw_wrong", "Fake.Secret 1.0.0"); err == nil || !strings.Contains(out, "401") {
		t.Errorf("restore with a wrong token: %v\n%s", err, out)
	}
	// A package whose every version is refused fails with the reason.
	add("Fake.Young", "1.0.0", time.Now().Add(-time.Hour))
	if _, out, err := restore("nuget-up", readTok, "Fake.Young 1.0.0"); err == nil || !strings.Contains(out, "cooldown") {
		t.Errorf("restore of a refused package: %v\n%s", err, out)
	}

	// The hosted repository, written through the group. nuget.config's
	// credentials read the service index, and push too unless the key is a
	// token itself.
	pack := func(id, version string) string {
		t.Helper()
		dir := dotnet.write("nuget.config", nugetSource(repo("nuget-int")), "lib.csproj",
			project("<PackageId>"+id+"</PackageId><Version>"+version+"</Version><Authors>Acme</Authors><PackageLicenseExpression>MIT</PackageLicenseExpression><IncludeSymbols>false</IncludeSymbols>"),
			"Lib.cs", "public class Lib {}\n")
		dotnet.must(dir, readTok, "pack", "-o", dir, "-nodeReuse:false")
		return filepath.Join(dir, id+"."+version+".nupkg")
	}
	core := pack("Acme.Core", "1.0.0")
	viaGroup := dotnet.write("nuget.config", nugetSource(repo("nuget")))
	signedIn := dotnet.write("nuget.config", nugetSource(repo("nuget-int")))
	if out, err := dotnet.run(viaGroup, readTok, "nuget", "push", core, "--source", "stowhouse", "--api-key", readTok); err == nil || !strings.Contains(out, "403") {
		t.Errorf("push with a reader's key: %v\n%s", err, out)
	}
	dotnet.must(viaGroup, readTok, "nuget", "push", core, "--source", "stowhouse", "--api-key", pushTok)
	if out, err := dotnet.run(viaGroup, readTok, "nuget", "push", core, "--source", "stowhouse", "--api-key", pushTok); err == nil || !strings.Contains(out, "409") {
		t.Errorf("push of a version that exists: %v\n%s", err, out)
	}
	dotnet.must(viaGroup, readTok, "nuget", "push", core, "--source", "stowhouse", "--api-key", pushTok, "--skip-duplicate")
	dotnet.must(signedIn, pushTok, "nuget", "push", pack("Acme.Core", "1.1.0-beta.1"), "--source", "stowhouse")
	dotnet.must(signedIn, pushTok, "nuget", "push", pack("Acme.Tool", "0.1.0"), "--source", "stowhouse", "--api-key", "any")

	// The group: ours and theirs, and Acme.Core only from the hosted member.
	dir, out, err = restore("nuget", readTok, "Acme.Core *", "Fake.Lib 1.1.0")
	if err != nil {
		t.Fatalf("dotnet restore from the group: %v\n%s", err, out)
	}
	if got := restored(t, dir); !got["Acme.Core/1.0.0"] || !got["Fake.Lib/1.1.0"] || !got["Fake.Dep/2.0.0"] || len(got) != 3 {
		t.Errorf("restored %v from the group", got)
	}
	for _, ref := range []string{"Acme.Core 99.0.0", "Corp.New 1.0.0"} {
		if dir, out, err := restore("nuget", readTok, ref); err == nil {
			t.Errorf("restore of the upstream's %s through the group: %v\n%s", ref, restored(t, dir), out)
		}
	}

	// Unlisted, a version leaves the search and still restores.
	dotnet.must(signedIn, pushTok, "nuget", "delete", "Acme.Tool", "0.1.0", "--source", "stowhouse", "--non-interactive", "--api-key", pushTok)
	if _, out, err := restore("nuget", readTok, "Acme.Tool 0.1.0"); err != nil {
		t.Errorf("restore of an unlisted version: %v\n%s", err, out)
	}
	httpGetAs(t, repo("nuget")+"/v3/search?q=acme", readTok)

	var served, refused, tampered, published, unlisted int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "nuget:fake.lib@1.1.0" && l.Principal == "reader":
			served++
		case l.Decision == "deny" && l.Coords == "nuget:fake.lib@1.2.0" && l.Rule == "cooldown":
			refused++
		case l.Decision == "deny" && l.Coords == "nuget:fake.tampered@1.0.0" && l.Rule == "nuget:integrity":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "nuget:acme.core@1.0.0" && l.Principal == "publisher":
			published++
		case l.Action == "hosted_deprecate" && l.Coords == "nuget:acme.tool@0.1.0" && l.Principal == "publisher":
			unlisted++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 || unlisted == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d integrity refusals, %d publishes, %d unlists; want each", served, refused, tampered, published, unlisted)
	}
}
