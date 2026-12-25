// Package sandboxsetup writes the client configuration of a profile into a
// home directory (ADR 0135), for `stowhouse sandbox setup`.
//
// What a user has is never lost. A file that is there and that no earlier run
// wrote is a conflict, and with one nothing at all is written, unless the
// caller asks to move such files aside. What an earlier run wrote is known by
// its digest, kept in a file beside it, so a run with a new token replaces the
// files of the last one, but not one that was edited since.
package sandboxsetup

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/clientconfig"
	"github.com/stowhouse/stowhouse/internal/profile"
)

const (
	// EnvFile holds the server's URL and the token as shell assignments, for
	// what no client reads from a file of its own.
	EnvFile = ".config/stowhouse/env"
	// stateFile holds the digests of what was written.
	stateFile = ".config/stowhouse/sandbox.json"
	// BackupSuffix is added to the name of a file moved aside.
	BackupSuffix = ".before-stowhouse"

	maxFileBytes = 1 << 20
)

// Action is what is to happen to a file.
type Action string

// The actions.
const (
	Create    Action = "create"
	Replace   Action = "replace"   // Written by an earlier run.
	Unchanged Action = "unchanged" // Has the content already.
	MoveAside Action = "move aside and create"
	Conflict  Action = "conflict"
)

// Step is one file of a plan.
type Step struct {
	// Path is below the home directory.
	Path   string
	Action Action
	// Why explains a Conflict.
	Why string

	content []byte
}

// Options say what to write.
type Options struct {
	Config profile.ClientConfig
	Token  string
	// EnvOnly leaves the clients' own files out.
	EnvOnly bool
	// MoveAside renames files that are in the way instead of refusing.
	MoveAside bool
}

// Plan is what Apply does.
type Plan struct {
	Steps []Step
	root  *os.Root
	state state
}

type state struct {
	Version int `json:"version"`
	// Files are the SHA-256 digests of what was written, by path: two while
	// a file is being replaced.
	Files map[string][]string `json:"files"`
}

// Conflicts are the steps that keep the plan from being applied.
func (p *Plan) Conflicts() []Step {
	return slices.DeleteFunc(slices.Clone(p.Steps), func(s Step) bool { return s.Action != Conflict })
}

// CheckToken reports whether token can be written into every client's file as
// it is. Tokens and workload tokens of stowhouse, and JWTs, can; an imported
// one may hold characters each file would need written another way.
func CheckToken(token string) error {
	if token == "" {
		return errors.New("no token")
	}
	for i := range len(token) {
		c := token[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && strings.IndexByte("._~-", c) < 0 {
			return errors.New("the token has a character other than letters, digits, \".\", \"_\", \"~\" and \"-\", which not every client's file can hold as it is; use one stowhouse generated")
		}
	}
	return nil
}

// New compares what is to be written with what is below root, a home
// directory, and changes nothing.
func New(root *os.Root, o Options) (*Plan, error) {
	if err := CheckToken(o.Token); err != nil {
		return nil, err
	}
	p := &Plan{root: root}
	if err := p.readState(); err != nil {
		return nil, err
	}
	files := []clientconfig.File{}
	if !o.EnvOnly {
		files = append(files, o.Config.Files...)
	}
	// The answer is the server's. It may fill the files this program knows
	// and no others, such as a shell's startup file.
	for i, f := range files {
		if !slices.Contains(clientconfig.Paths, f.Path) {
			return nil, fmt.Errorf("the server names a file this version of stowhouse does not know, %q: use the server's version", f.Path)
		}
		if slices.IndexFunc(files, func(g clientconfig.File) bool { return g.Path == f.Path }) < i {
			return nil, fmt.Errorf("the server names the file %q twice", f.Path)
		}
	}
	basic := base64.StdEncoding.EncodeToString([]byte("token:" + o.Token))
	fill := strings.NewReplacer(clientconfig.TokenPlaceholder, o.Token, clientconfig.BasicPlaceholder, basic)
	add := func(name, text string) error {
		if len(text) > maxFileBytes {
			return fmt.Errorf("%s would be larger than %d bytes", name, maxFileBytes)
		}
		s := Step{Path: name, content: []byte(text)}
		if err := p.compare(&s, o.MoveAside); err != nil {
			return err
		}
		p.Steps = append(p.Steps, s)
		return nil
	}
	for _, f := range files {
		if err := add(f.Path, fill.Replace(f.Text)); err != nil {
			return nil, err
		}
	}
	quoted := "'" + strings.ReplaceAll(o.Config.URL, "'", `'\''`) + "'"
	if err := add(EnvFile, "export STOWHOUSE_URL="+quoted+"\nexport "+clientconfig.TokenEnv+"="+o.Token+"\n"); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Plan) readState() error {
	p.state = state{Version: 1, Files: map[string][]string{}}
	b, err := p.root.ReadFile(stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if json.Unmarshal(b, &p.state) != nil || p.state.Version != 1 {
		return fmt.Errorf("%s is not one this version of stowhouse wrote; remove it, and the files it stands for count as yours", stateFile)
	}
	if p.state.Files == nil {
		p.state.Files = map[string][]string{}
	}
	return nil
}

// compare decides s.Action.
func (p *Plan) compare(s *Step, moveAside bool) error {
	info, err := p.root.Lstat(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		s.Action = Create
		return nil
	}
	if err != nil {
		return err
	}
	why := "is there and was not written by this command, or was changed since"
	if info.Mode().IsRegular() {
		f, err := p.root.Open(s.Path)
		if err != nil {
			return err
		}
		have, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
		_ = f.Close()
		if err != nil {
			return err
		}
		same := bytes.Equal(have, s.content)
		switch {
		case same && ownerOnly(info.Mode(), runtime.GOOS):
			s.Action = Unchanged
			return nil
		case same || slices.Contains(p.state.Files[s.Path], digest(have)):
			s.Action = Replace
			return nil
		}
	} else {
		why = "is there and is not a regular file"
	}
	if !moveAside || info.IsDir() {
		s.Action, s.Why = Conflict, why
		return nil
	}
	if _, err := p.root.Lstat(s.Path + BackupSuffix); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return err
		}
		s.Action, s.Why = Conflict, why+", and so is "+path.Base(s.Path)+BackupSuffix+", an earlier one moved aside"
		return nil
	}
	s.Action = MoveAside
	return nil
}

// ownerOnly reports whether a file of mode is readable by its owner only,
// as far as the mode can say on goos. On Windows it cannot: Go reports
// 0666 or 0444 there whatever the file's access control list holds, and
// the list of a file below the user's profile is the profile's.
func ownerOnly(mode fs.FileMode, goos string) bool {
	return goos == "windows" || mode.Perm()&0o077 == 0
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Apply writes the files, readable by their owner only. It writes nothing
// when there is a conflict. Each file appears whole or not at all; after an
// error those before it in Steps are written, and Apply can be repeated.
func (p *Plan) Apply() error {
	if len(p.Conflicts()) > 0 {
		return errors.New("a file is in the way")
	}
	// The digests go first: a run that is stopped has then left no file that
	// the next one takes for the user's.
	for _, s := range p.Steps {
		want := digest(s.content)
		if have := p.state.Files[s.Path]; !slices.Contains(have, want) {
			p.state.Files[s.Path] = append(have[max(0, len(have)-1):], want)
		}
	}
	if err := p.writeState(); err != nil {
		return err
	}
	for _, s := range p.Steps {
		if s.Action == MoveAside {
			if err := p.root.Rename(s.Path, s.Path+BackupSuffix); err != nil {
				return err
			}
		}
		if s.Action != Unchanged {
			if err := p.write(s.Path, s.content); err != nil {
				return err
			}
		}
		p.state.Files[s.Path] = []string{digest(s.content)}
	}
	return p.writeState()
}

func (p *Plan) writeState() error {
	b, err := json.MarshalIndent(p.state, "", "  ")
	if err != nil {
		return err
	}
	return p.write(stateFile, append(b, '\n'))
}

// write puts content in name through a file of its own beside it.
func (p *Plan) write(name string, content []byte) (err error) {
	if err := p.root.MkdirAll(path.Dir(name), 0o700); err != nil {
		return err
	}
	tmp := path.Join(path.Dir(name), ".stowhouse-"+rand.Text()+".part")
	f, err := p.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = p.root.Remove(tmp)
		}
	}()
	_, err = f.Write(content)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return p.root.Rename(tmp, name)
}

// overrides are the environment variables with which a client leaves the file
// aside, or reads another.
var overrides = map[string][]string{
	".bundle/config":                  {"BUNDLE_USER_CONFIG", "BUNDLE_USER_HOME"},
	".cargo/config.toml":              {"CARGO_HOME"},
	".composer/config.json":           {"COMPOSER_HOME"},
	".condarc":                        {"CONDARC"},
	".config/go/env":                  {"GOENV", "GOPROXY", "GOSUMDB", "GOPRIVATE", "GONOPROXY", "GONOSUMDB", "XDG_CONFIG_HOME"},
	".config/helm/repositories.yaml":  {"HELM_CONFIG_HOME", "HELM_REPOSITORY_CONFIG", "XDG_CONFIG_HOME"},
	".config/pip/pip.conf":            {"PIP_CONFIG_FILE", "PIP_EXTRA_INDEX_URL", "PIP_INDEX_URL", "XDG_CONFIG_HOME"},
	".config/uv/uv.toml":              {"UV_CONFIG_FILE", "UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL", "UV_INDEX", "UV_INDEX_URL", "UV_NO_CONFIG", "XDG_CONFIG_HOME"},
	".docker/config.json":             {"DOCKER_CONFIG"},
	".gradle/init.d/stowhouse.gradle": {"GRADLE_USER_HOME"},
	".netrc":                          {"NETRC"},
	".npmrc":                          {"NPM_CONFIG_REGISTRY", "NPM_CONFIG_USERCONFIG", "npm_config_registry", "npm_config_userconfig"},
	".terraformrc":                    {"TF_CLI_CONFIG_FILE"},
}

// windowsElsewhere says, for the files a client reads from another place on
// Windows than below the home directory, where that is.
var windowsElsewhere = map[string]string{
	".config/go/env":                 `Go reads %AppData%\go\env`,
	".config/helm/repositories.yaml": `Helm reads %APPDATA%\helm\repositories.yaml`,
	".config/pip/pip.conf":           `pip reads %APPDATA%\pip\pip.ini`,
	".config/uv/uv.toml":             `uv reads %APPDATA%\uv\uv.toml`,
	".composer/config.json":          `Composer reads %APPDATA%\Composer\config.json`,
	".netrc":                         `Go and other clients read _netrc in the home directory`,
	".terraformrc":                   `Terraform reads %APPDATA%\terraform.rc`,
	EnvFile:                          `it holds assignments for a POSIX shell, which cmd.exe and PowerShell do not read`,
}

// PlatformWarnings name the files of p that do nothing for a client run
// natively on goos. The layout written is the POSIX one whatever the
// system: on Windows it serves a home directory used from WSL, Git Bash or
// a container, and the clients named here do not read it otherwise.
func (p *Plan) PlatformWarnings(goos string) []string {
	if goos != "windows" {
		return nil
	}
	var out []string
	for _, s := range p.Steps {
		if why, ok := windowsElsewhere[s.Path]; ok {
			out = append(out, "~/"+s.Path+" is written as on Linux, and on Windows "+why+": it configures only clients run in a POSIX environment (WSL, Git Bash, a container) with this home directory")
		}
	}
	return out
}

// Warnings name what keeps a client from the files of p: a variable set in
// the environment, as lookup finds it, or another directory. They tell no
// variable's value.
func (p *Plan) Warnings(lookup func(string) (string, bool)) []string {
	var out []string
	for _, s := range p.Steps {
		for _, name := range overrides[s.Path] {
			if v, ok := lookup(name); ok && v != "" {
				out = append(out, "the environment variable "+name+" is set, and its client then uses it instead of ~/"+s.Path+", or beside it")
			}
		}
		if s.Path == ".composer/config.json" {
			if _, err := p.root.Stat(".config/composer"); err == nil {
				out = append(out, "~/.config/composer is there, and Composer may use it instead of ~/.composer")
			}
		}
	}
	return out
}
