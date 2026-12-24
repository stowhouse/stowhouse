package supportbundle

import (
	"archive/zip"
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const marker = "s3cr3tMARKER"

// fill sets every field below v: each string to what value returns for its
// key path, each number and boolean to non-zero, pointers, lists and maps to
// one with an element.
func fill(t *testing.T, path string, v reflect.Value, value func(path string) string) {
	t.Helper()
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, path, v.Elem(), value)
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			key, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if key == "" || key == "-" {
				key = strings.ToLower(f.Name)
			}
			p := key
			if path != "" {
				p = path + "." + key
			}
			fill(t, p, v.Field(i), value)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(t, path+"[]", v.Index(0), value)
	case reflect.Map:
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(t, path+"{}", k, value)
		fill(t, path+"{}", e, value)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(k, e)
	case reflect.Interface: // A rule's Params.
		v.Set(reflect.ValueOf(&struct {
			Text string `yaml:"text"`
		}{value(path)}))
	case reflect.String:
		v.SetString(value(path))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Float64:
		v.SetFloat(0.5)
	default:
		t.Fatalf("%s: the configuration has a %s, which this test cannot fill", path, v.Kind())
	}
}

// TestConfigurationWithholdsSecrets puts a marker in every string of the
// configuration that is not on the allow-list as shown whole, whatever its
// key, and in every part but the host of those shown as an origin, and
// checks that no marker is in the bundle's configuration.
func TestConfigurationWithholdsSecrets(t *testing.T) {
	t.Setenv(marker, marker) // For the "_env" keys, which name variables.
	for name, url := range map[string]string{
		"user info, path, query and fragment": "https://" + marker + ":" + marker + "@host.example:8443/" + marker + "?t=" + marker + "#" + marker,
		"a DSN":                               "postgres://user:" + marker + "@host.example/db?password=" + marker,
		"no scheme":                           "user:" + marker + "@host.example/" + marker,
		"no host":                             "https:/" + marker,
		"a network path":                      "//" + marker + "@host.example",
		"opaque":                              "https:" + marker,
		"not a URL":                           marker,
		"two @":                               "https://a@" + marker + "@host.example/",
		"an encoded @":                        "https://host.example%40" + marker + "/",
	} {
		t.Run(name, func(t *testing.T) {
			var cfg config.Config
			seen, withMarker := map[string]bool{}, 0
			fill(t, "", reflect.ValueOf(&cfg).Elem(), func(path string) string {
				seen[path] = true
				switch shownStrings[path] {
				case whole:
					return "shown"
				case origin:
					withMarker++
					return url
				}
				withMarker++
				return marker
			})
			if withMarker < 100 {
				t.Fatalf("only %d strings hold the marker", withMarker)
			}
			for path := range shownStrings {
				if !seen[path] {
					t.Errorf("shownStrings lists %s, which is not a string of the configuration", path)
				}
			}
			b, err := Configuration(&cfg)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), marker) {
				t.Errorf("the marker is in the bundle:\n%s", b)
			}
			for _, w := range []string{"listen: shown", "dsn_env: (withheld; the variable is set)", "max_conns: 1"} {
				if !strings.Contains(string(b), w) {
					t.Errorf("the configuration lacks %q", w)
				}
			}
			var v any
			if err := yaml.Unmarshal(b, &v); err != nil {
				t.Errorf("not YAML: %v", err)
			}
		})
	}
}

// TestShownStringsAreNoSecrets holds the allow-list itself: no key whose
// name says secret, variable, file or token may be shown.
func TestShownStringsAreNoSecrets(t *testing.T) {
	for path, how := range shownStrings {
		last := path[strings.LastIndexByte(path, '.')+1:]
		for _, w := range []string{"_env", "_file", "secret", "password", "sha256", "args", "_dn", "key"} {
			if strings.Contains(last, w) {
				t.Errorf("%s is shown", path)
			}
		}
		if how == whole && (strings.Contains(last, "url") || strings.Contains(last, "endpoint") || strings.Contains(last, "issuer")) {
			t.Errorf("%s is a URL and shown whole", path)
		}
	}
}

func parse(t *testing.T, extra string) *config.Config {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data}}
  metadata: {type: postgres, postgres: {dsn_env: SUPPORT_BUNDLE_TEST_DSN}}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://npm.example/t0ken/"}}
` + extra))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestConfiguration(t *testing.T) {
	b, err := Configuration(parse(t, `webhooks: {endpoints: [{name: chat, url: "https://hooks.example/services/T0/B0", events: [package.refused], secret_env: HOOK}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"name: npm", "url: https://npm.example (the rest is withheld)", "url: https://hooks.example (the rest is withheld)",
		"metadata_ttl: 5m0s", "secret_env: (withheld; the variable is not set)", "path: (withheld)", "level: info", "s3: null"} {
		if !strings.Contains(string(b), w) {
			t.Errorf("lacks %q:\n%s", w, b)
		}
	}
}

func unzip(t *testing.T, b []byte) map[string]string {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		c, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		_ = rc.Close()
		out[f.Name] = string(c)
	}
	return out
}

// TestBuildWithoutDatabaseOrServer checks a bundle is still made when
// nothing answers, says what is missing, and does not hold the errors, which
// name the database's user.
func TestBuildWithoutDatabaseOrServer(t *testing.T) {
	t.Setenv("SUPPORT_BUNDLE_TEST_DSN", "postgres://"+marker+":"+marker+"@127.0.0.1:1/"+marker)
	var buf bytes.Buffer
	parts, err := Build(t.Context(), &buf, Options{Config: parse(t, ""), BuildInfo: "stowhouse v0", Server: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	files := unzip(t, buf.Bytes())
	for _, p := range parts {
		if want := p.Name == "config.yaml"; p.Included != want || (p.Err == nil) != want || (files[p.Name] != "") != want {
			t.Errorf("%s: included %v, %v", p.Name, p.Included, p.Err)
		}
	}
	for name, c := range files {
		if strings.Contains(c, marker) {
			t.Errorf("%s holds part of the connection string:\n%s", name, c)
		}
	}
	if m := files["manifest.json"]; !strings.Contains(m, `"build": "stowhouse v0"`) || !strings.Contains(m, `"included": false`) {
		t.Errorf("manifest %s", m)
	}
}

func TestReadMetrics(t *testing.T) {
	const own = "# HELP stowhouse_build_info Build.\n# TYPE stowhouse_build_info gauge\nstowhouse_build_info{version=\"v1\"} 1\ngo_goroutines 5\nprocess_open_fds 3\n"
	status, body := http.StatusOK, ""
	var gotAuth string
	h := func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/metrics" {
			t.Errorf("asked for %s", r.URL.Path)
		}
		w.Header().Set("Location", "http://127.0.0.1:1/")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
	srv := httptest.NewServer(http.HandlerFunc(h))
	defer srv.Close()
	o := Options{Config: parse(t, ""), Server: srv.URL, MetricsToken: "tok"}

	body = own + "other_secret{x=\"" + marker + "\"} 1\n" + marker + "\n# a comment " + marker + "\n"
	if b, err := readMetrics(t.Context(), o); err != nil || string(b) != own || gotAuth != "Bearer tok" {
		t.Errorf("%v, Authorization %q:\n%s", err, gotAuth, b)
	}
	body = "<html>" + marker
	if b, err := readMetrics(t.Context(), o); err == nil {
		t.Errorf("another server's answer is taken: %s", b)
	}
	body = own
	for code, want := range map[int]string{401: "-metrics-token-env", 302: "302", 500: "500"} {
		status = code
		if _, err := readMetrics(t.Context(), o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("a %d: %v", code, err)
		}
	}
	gotAuth = ""
	for _, u := range []string{"http://registry.example", "ftp://127.0.0.1", "http://u:p@127.0.0.1", "127.0.0.1:80"} {
		o.Server = u
		if _, err := readMetrics(t.Context(), o); err == nil {
			t.Errorf("%s is accepted with a token", u)
		}
	}
	o.Config = parse(t, "metrics: {enabled: false}")
	if _, err := readMetrics(t.Context(), o); err == nil || !strings.Contains(err.Error(), "metrics.enabled") {
		t.Errorf("metrics off: %v", err)
	}
}

// With server.tls the server is asked over https, at its own address, and
// verified by the certificate file and the name clients use.
func TestReadMetricsTLS(t *testing.T) {
	ca, dir := testutil.NewCA(t), t.TempDir()
	certPEM, keyPEM := ca.Issue(t, time.Now().Add(time.Hour), "stowhouse.example.com")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	const own = "# TYPE stowhouse_build_info gauge\nstowhouse_build_info{version=\"v1\"} 1\n"
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, own) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	crt := filepath.Join(dir, "tls.crt")
	if err := os.WriteFile(crt, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, "")
	cfg.Server.Listen, cfg.Server.BaseURL = srv.Listener.Addr().String(), "https://stowhouse.example.com"
	cfg.Server.TLS = &config.TLS{CertFile: crt}
	o := Options{Config: cfg, MetricsToken: "tok"}
	if b, err := readMetrics(t.Context(), o); err != nil || string(b) != own {
		t.Errorf("own address: %q, %v", b, err)
	}
	cfg.Server.BaseURL = "https://other.example.com"
	if _, err := readMetrics(t.Context(), o); err == nil {
		t.Error("a certificate for another name is accepted")
	}
	o.Server = srv.URL
	if _, err := readMetrics(t.Context(), o); err != nil {
		t.Errorf("-server with an address in the certificate: %v", err)
	}
	other, _ := ca.Issue(t, time.Now().Add(time.Hour))
	if err := os.WriteFile(crt, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMetrics(t.Context(), o); err == nil {
		t.Error("a certificate that is not the file's is accepted")
	}
}

func TestServerURL(t *testing.T) {
	for listen, want := range map[string]string{":8080": "http://127.0.0.1:8080", "0.0.0.0:80": "http://127.0.0.1:80", "[::]:81": "http://[::1]:81",
		"10.1.2.3:82": "http://10.1.2.3:82", "localhost:83": "http://localhost:83"} {
		cfg := &config.Config{}
		cfg.Server.Listen = listen
		if got := ServerURL(cfg); got != want {
			t.Errorf("%s: %s, want %s", listen, got, want)
		}
	}
}
