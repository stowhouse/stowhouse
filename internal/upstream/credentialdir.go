package upstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/config"
)

// The directory of upstream credentials (ADR 0088).
//
// upstream_credentials.dir holds one file NAME.yaml per credential, which a
// repository uses with upstream.credentials.name. The file says what the
// secret is and, in hosts, where it may be sent. That binding is what makes
// a credential safe to offer to runtime repositories: whoever creates one
// chooses its upstream URL, but not the hosts a credential goes to. It is
// checked when a repository is written, and again for every request that
// would carry the credential, against the file as it is then.
//
// The directory is read again every upstream_credentials.check_interval.
// Files are opened through an os.Root, which follows symbolic links inside
// the directory (a Kubernetes Secret mount is made of them) and none that
// leaves it.

const (
	credentialSuffix = ".yaml"
	// maxCredentialFile bounds one credential file.
	maxCredentialFile = 64 << 10
	// maxHeaderName bounds the name of a header credential's header.
	maxHeaderName = 64
)

// Kinds of a credential in the directory.
const (
	// CredentialBasic is a username and password, sent as HTTP Basic and
	// to the token realm of a bearer challenge.
	CredentialBasic = "basic"
	// CredentialBearer is a token sent as Authorization: Bearer.
	CredentialBearer = "bearer"
	// CredentialHeader is a value sent in a header the file names.
	CredentialHeader = "header"
)

// ErrCredential is wrapped, together with ErrUnavailable, by errors for a
// request that was not sent because the credential its repository names in
// upstream_credentials.dir is missing, unusable or not allowed for the
// upstream. The request is never sent without it instead.
var ErrCredential = errors.New("upstream: the credential cannot be used")

// dirCredential is one usable credential of the directory. It is immutable,
// and a file that changes gets a new one, so comparing pointers tells
// whether a credential changed. It never prints its secret.
type dirCredential struct {
	name  string
	kind  string
	creds credentials
	// hosts are the hosts it may be sent to, as host:port.
	hosts []string
	// shown are the entries of hosts as the file has them.
	shown []string
	// repositories are the repositories that may use it; empty: all.
	repositories []string
	raw          []byte
	loaded       time.Time
}

// String keeps the secret out of anything that formats a dirCredential.
func (c *dirCredential) String() string { return "credential " + c.name }

// GoString is String, for %#v.
func (c *dirCredential) GoString() string { return c.String() }

// allows reports whether c may be sent to u: https to a listed host and
// port, or plain http to a listed loopback one.
func (c *dirCredential) allows(u *url.URL) bool {
	hp, ok := urlHostPort(u)
	return ok && secureFor(u) && slices.Contains(c.hosts, hp)
}

// usableBy says why the repository repo may not use c, or "".
func (c *dirCredential) usableBy(repo string) string {
	if len(c.repositories) > 0 && !slices.Contains(c.repositories, repo) {
		return fmt.Sprintf("credential %q is not for repository %q: its file lists the repositories that may use it", c.name, repo)
	}
	return ""
}

// urlHostPort returns u's host and port (its scheme's by default) in the
// form of dirCredential.hosts.
func urlHostPort(u *url.URL) (string, bool) {
	host, port := u.Hostname(), u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			// net/http would spell it differently from what is compared.
			return "", false
		}
	}
	return joinHostPort(strings.ToLower(host), port)
}

// parseHostEntry returns an entry of a credential's hosts as host:port: a
// host name or IP address, for https on port 443, or one with a port.
func parseHostEntry(s string) (string, bool) {
	if hp, ok := joinHostPort(s, "443"); ok {
		return hp, true
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", false
	}
	return joinHostPort(host, port)
}

func joinHostPort(host, port string) (string, bool) {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		host = ip.String()
	} else if !config.IsHostname(host) {
		return "", false
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return "", false
	}
	return net.JoinHostPort(host, port), true
}

// credentialEntry is one file of the directory: its last good content, and
// what is wrong with the present one.
type credentialEntry struct {
	cred    *dirCredential // nil: never usable
	problem string
}

// credentialSet is one reading of the directory.
type credentialSet struct {
	entries map[string]credentialEntry
	// problem is why the directory could not be read; entries are then
	// those of the last reading that could.
	problem string
}

// CredentialInfo describes a credential of the directory without its
// secret: what the API and check-config show.
type CredentialInfo struct {
	Name string
	// Kind is CredentialBasic, CredentialBearer or CredentialHeader, or
	// "" for a file that never was usable.
	Kind string
	// Hosts are the hosts the file allows, as it has them.
	Hosts []string
	// Repositories are the repositories that may use it; empty: all.
	Repositories []string
	// LoadedAt is when this process first read the content in use.
	LoadedAt time.Time
	// Problem is why the present file cannot be used. With a Kind, the
	// content before it is still in use.
	Problem string
}

// CredentialDirOptions configure a CredentialDir.
type CredentialDirOptions struct {
	Config config.CredentialsDir
	// Logger receives what changes and what cannot be used, by name.
	// Nil discards.
	Logger *slog.Logger
	// Observe, when set, is told of each reading: whether it changed
	// anything, whether it left something unusable, and how many files are
	// usable and unusable.
	Observe func(changed, failed bool, usable, invalid int)
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// CredentialDir is the directory of upstream credentials,
// upstream_credentials.dir. A nil one holds none. It is safe for concurrent
// use.
type CredentialDir struct {
	o   CredentialDirOptions
	set atomic.Pointer[credentialSet]
	mu  sync.Mutex // held to reload
}

// NewCredentialDir reads the directory o.Config names, and returns nil when
// it names none. A file in it that cannot be used is no error: it is logged,
// and repositories that name it do not reach their upstream. A directory
// that cannot be read is one; the CredentialDir returned with it holds
// nothing until a Reload can.
func NewCredentialDir(ctx context.Context, o CredentialDirOptions) (*CredentialDir, error) {
	if o.Config.Dir == "" {
		return nil, nil
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	d := &CredentialDir{o: o}
	d.set.Store(&credentialSet{})
	return d, d.Reload(ctx)
}

// Run reads the directory again every check_interval until ctx ends.
func (d *CredentialDir) Run(ctx context.Context) {
	if d == nil {
		return
	}
	t := time.NewTicker(d.o.Config.CheckInterval.Std())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = d.Reload(ctx)
		}
	}
}

// Reload reads the directory again. The error is that of a directory that
// cannot be read, which leaves everything as it was. A file that became
// unusable leaves the credential its last good content; one that is gone
// takes the credential with it.
func (d *CredentialDir) Reload(ctx context.Context) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	old := d.set.Load()
	files, err := readCredentialFiles(d.o.Config.Dir)
	if err != nil {
		err = fmt.Errorf("upstream_credentials.dir: %w", err)
		next := *old
		next.problem = err.Error()
		if next.problem != old.problem {
			d.o.Logger.ErrorContext(ctx, "upstream credentials: the directory cannot be read; keeping the credentials loaded before", "error", next.problem)
		}
		d.set.Store(&next)
		d.observe(&next, false)
		return err
	}
	next := &credentialSet{entries: make(map[string]credentialEntry, len(files))}
	var added, changed, removed []string
	for _, name := range slices.Sorted(maps.Keys(files)) {
		f, was := files[name], old.entries[name]
		e := was
		e.problem = ""
		if f.err != nil {
			e.problem = f.err.Error()
		} else if was.cred == nil || !bytes.Equal(was.cred.raw, f.raw) {
			if c, err := parseCredential(name, f.raw); err != nil {
				e.problem = err.Error()
			} else {
				c.loaded = d.o.Now()
				e.cred = c
				if was.cred == nil {
					added = append(added, name)
				} else {
					changed = append(changed, name)
				}
			}
		}
		if e.problem != "" && e.problem != was.problem {
			d.o.Logger.ErrorContext(ctx, "upstream credentials: a file cannot be used",
				"credential", name, "error", e.problem, "previous_in_use", e.cred != nil)
		}
		next.entries[name] = e
	}
	for name, was := range old.entries {
		if _, ok := next.entries[name]; !ok && was.cred != nil {
			removed = append(removed, name)
		}
	}
	d.set.Store(next)
	differs := len(added)+len(changed)+len(removed) > 0
	if differs {
		slices.Sort(removed)
		d.o.Logger.InfoContext(ctx, "upstream credentials loaded", "added", added, "changed", changed, "removed", removed)
	}
	d.observe(next, differs)
	return nil
}

func (d *CredentialDir) observe(s *credentialSet, changed bool) {
	if d.o.Observe == nil {
		return
	}
	usable, invalid := 0, 0
	for _, e := range s.entries {
		if e.cred != nil {
			usable++
		}
		if e.problem != "" {
			invalid++
		}
	}
	d.o.Observe(changed, invalid > 0 || s.problem != "", usable, invalid)
}

// get returns the credential name for repository repo, whose upstream URL is
// base, or why it cannot be used.
func (d *CredentialDir) get(name, repo string, base *url.URL) (*dirCredential, error) {
	if d == nil {
		return nil, errors.New("upstream_credentials.dir is not set")
	}
	s := d.set.Load()
	e, ok := s.entries[name]
	switch {
	case !ok && s.problem != "":
		return nil, fmt.Errorf("credential %q is not loaded: %s", name, s.problem)
	case !ok:
		return nil, fmt.Errorf("there is no credential %q in upstream_credentials.dir (a file %s%s)", name, name, credentialSuffix)
	case e.cred == nil:
		return nil, fmt.Errorf("credential %q cannot be used: %s", name, e.problem)
	}
	if msg := e.cred.usableBy(repo); msg != "" {
		return nil, errors.New(msg)
	}
	if !e.cred.allows(base) {
		return nil, notAllowed(name, base)
	}
	return e.cred, nil
}

func notAllowed(name string, u *url.URL) error {
	return fmt.Errorf("credential %q may not be sent to %s://%s: the hosts in its file do not include it", name, u.Scheme, u.Host)
}

// Check reports whether repository r can use the credential it names in
// upstream.credentials.name, and nil for one that names none: it is there,
// usable, for r, and may be sent to r's upstream and, being a username and
// password, to each of its token_realm_hosts. The error joins one
// *config.FieldError per problem, with paths relative to the repository.
func (d *CredentialDir) Check(r config.Repository) error {
	name := r.Upstream.CredentialName()
	if name == "" {
		return nil
	}
	u, err := url.Parse(r.Upstream.URL)
	if err != nil {
		return &config.FieldError{Path: "upstream.url", Msg: "is not a valid URL"}
	}
	c, err := d.get(name, r.Name, u)
	if err != nil {
		return &config.FieldError{Path: "upstream.credentials.name", Msg: err.Error()}
	}
	if c.kind != CredentialBasic {
		// Only a username and password goes to a token realm.
		return nil
	}
	var errs []error
	for i, h := range r.Upstream.TokenRealmHosts {
		if u := (&url.URL{Scheme: "https", Host: h}); !c.allows(u) {
			errs = append(errs, &config.FieldError{Path: fmt.Sprintf("upstream.token_realm_hosts[%d]", i), Msg: notAllowed(name, u).Error()})
		}
	}
	return errors.Join(errs...)
}

// List describes the files of the directory by name, and says why the
// directory itself cannot be read, or "".
func (d *CredentialDir) List() (infos []CredentialInfo, problem string) {
	infos = []CredentialInfo{}
	if d == nil {
		return infos, ""
	}
	s := d.set.Load()
	for _, name := range slices.Sorted(maps.Keys(s.entries)) {
		e := s.entries[name]
		info := CredentialInfo{Name: name, Hosts: []string{}, Repositories: []string{}, Problem: e.problem}
		if c := e.cred; c != nil {
			info.Kind, info.LoadedAt = c.kind, c.loaded
			info.Hosts = append(info.Hosts, c.shown...)
			info.Repositories = append(info.Repositories, c.repositories...)
		}
		infos = append(infos, info)
	}
	return infos, s.problem
}

type credentialFile struct {
	raw []byte
	err error
}

// readCredentialFiles reads the *.yaml files of dir by credential name.
// Other files are not looked at: a directory such as /run/secrets may hold
// secrets of others.
func readCredentialFiles(dir string) (map[string]credentialFile, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	list, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, err
	}
	out := map[string]credentialFile{}
	for _, de := range list {
		name, ok := strings.CutSuffix(de.Name(), credentialSuffix)
		if !ok || strings.HasPrefix(name, ".") {
			continue
		}
		if !config.IsCredentialName(name) {
			out[name] = credentialFile{err: errors.New("the file's name is not a credential name: lowercase letters, digits, '.', '_' and '-', starting with a letter or digit, at most 64 characters")}
			continue
		}
		raw, err := readCredentialFile(root, de.Name())
		if errors.Is(err, fs.ErrNotExist) {
			// A Secret update may have replaced the directory the link was
			// being followed through: once more, through the new one.
			raw, err = readCredentialFile(root, de.Name())
		}
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed
		}
		out[name] = credentialFile{raw: raw, err: err}
	}
	return out, nil
}

func readCredentialFile(root *os.Root, file string) ([]byte, error) {
	// Not blocking, so that a named pipe cannot hold up the reload.
	f, err := root.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, errors.New("is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCredentialFile+1))
	switch {
	case err != nil:
		return nil, err
	case len(b) > maxCredentialFile:
		return nil, fmt.Errorf("is larger than %d bytes", maxCredentialFile)
	}
	return b, nil
}

// parseCredential parses the content of a credential's file. Its errors
// name keys and lines, and never repeat what the file holds: a file that is
// not what it should be may well be a bare secret.
func parseCredential(name string, raw []byte) (*dirCredential, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, errors.New("the file is not valid YAML")
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file holds more than one YAML document")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the file is not a YAML mapping with hosts and a credential")
	}
	secrets := map[string]string{}
	var hosts, repositories []string
	seen := map[string]bool{}
	m := doc.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if seen[k.Value] {
			return nil, fmt.Errorf("line %d: a key is given twice", k.Line)
		}
		seen[k.Value] = true
		var err error
		switch k.Value {
		case "hosts":
			hosts, err = stringList(k.Value, v)
		case "repositories":
			repositories, err = stringList(k.Value, v)
		case "username", "password", "token", "header", "value":
			if v.Kind != yaml.ScalarNode || v.Tag == "!!binary" || v.Tag == "!!null" || v.Value == "" {
				err = fmt.Errorf("line %d: %s must be a string that is not empty", v.Line, k.Value)
			}
			// A block scalar ends in the line break of its last line.
			secrets[k.Value] = strings.TrimSuffix(strings.TrimSuffix(v.Value, "\n"), "\r")
		default:
			err = fmt.Errorf("line %d: unknown key; the keys are hosts, repositories, username, password, token, header and value", k.Line)
		}
		if err != nil {
			return nil, err
		}
	}
	c := &dirCredential{name: name, shown: hosts, repositories: repositories, raw: raw}
	if len(hosts) == 0 {
		return nil, errors.New("hosts is required: the hosts the credential may be sent to")
	}
	for i, h := range hosts {
		hp, ok := parseHostEntry(h)
		if !ok {
			return nil, fmt.Errorf("hosts[%d] must be a lowercase host name or IP address, with a port when it is not 443; no scheme, path or wildcard", i)
		}
		c.hosts = append(c.hosts, hp)
	}
	if seen["repositories"] && len(repositories) == 0 {
		return nil, errors.New("repositories is empty: omit it to let every repository use the credential")
	}
	for i, r := range repositories {
		if !config.IsCredentialName(r) { // the same syntax
			return nil, fmt.Errorf("repositories[%d] is not a repository name", i)
		}
	}
	return c, c.setSecret(secrets)
}

// setSecret sets c's kind and secret from the scalars of its file.
func (c *dirCredential) setSecret(s map[string]string) error {
	has := func(keys ...string) bool {
		for _, k := range keys {
			if _, ok := s[k]; !ok {
				return false
			}
		}
		return len(s) == len(keys)
	}
	switch {
	case has("username", "password"):
		c.kind, c.creds = CredentialBasic, credentials{username: s["username"], password: s["password"]}
		if strings.ContainsRune(s["username"], ':') || hasControl(s["username"]) || s["username"] == "" {
			return errors.New("username is empty or holds ':' or a control character")
		}
		if hasControl(s["password"]) || s["password"] == "" {
			return errors.New("password is empty or holds a control character")
		}
	case has("token"):
		c.kind, c.creds = CredentialBearer, credentials{token: s["token"]}
		if !validToken(s["token"]) {
			return fmt.Errorf("token is no valid bearer token (visible ASCII without spaces, at most %d bytes)", maxTokenLen)
		}
	case has("header", "value"):
		c.kind, c.creds = CredentialHeader, credentials{header: s["header"], value: s["value"]}
		if !headerAllowed(s["header"]) {
			return errors.New("header is not the name of a header that can carry a credential")
		}
		if !validHeaderValue(s["value"]) {
			return fmt.Errorf("value is no valid header value (printable ASCII, no space at either end, at most %d bytes)", maxTokenLen)
		}
	default:
		return errors.New("set username and password, or token, or header and value, and only those")
	}
	return nil
}

func stringList(key string, n *yaml.Node) ([]string, error) {
	bad := fmt.Errorf("line %d: %s must be a list of strings", n.Line, key)
	if n.Kind != yaml.SequenceNode {
		return nil, bad
	}
	out := make([]string, 0, len(n.Content))
	for _, e := range n.Content {
		if e.Kind != yaml.ScalarNode || e.Tag == "!!null" {
			return nil, bad
		}
		out = append(out, e.Value)
	}
	return out, nil
}

// reservedHeaders are the headers a credential cannot be sent in: those the
// Client or net/http sets, and those that say how a message is framed or
// which response is wanted.
var reservedHeaders = []string{"accept", "connection", "cookie", "expect", "forwarded", "host", "keep-alive", "origin", "range", "referer",
	"te", "trailer", "transfer-encoding", "upgrade", "user-agent", "via"}

// headerAllowed reports whether a credential may be sent in the header h.
func headerAllowed(h string) bool {
	if h == "" || len(h) > maxHeaderName {
		return false
	}
	for i := 0; i < len(h); i++ {
		b := h[i]
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '-' && b != '_' {
			return false
		}
	}
	l := strings.ToLower(h)
	for _, p := range []string{"accept-", "content-", "if-", "proxy-", "sec-", "x-forwarded-"} {
		if strings.HasPrefix(l, p) {
			return false
		}
	}
	return !slices.Contains(reservedHeaders, l)
}

func validHeaderValue(s string) bool {
	if s == "" || len(s) > maxTokenLen || strings.TrimSpace(s) != s {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}
