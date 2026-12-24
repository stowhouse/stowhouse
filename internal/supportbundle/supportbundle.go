// Package supportbundle builds the ZIP file of `stowhouse support-bundle`
// (ADR 0117): what someone who helps with an installation asks for first.
//
// The file leaves the installation, so every part holds only what is listed
// as fit to: the configuration's strings by an allow-list (Configuration),
// the job records by named columns (meta.ReadJobRecords), the metrics by
// stowhouse's own prefixes. An error is never written into it, as its text
// may hold what the lists keep out; the caller shows it to the operator.
package supportbundle

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	formatVersion = 1
	// maxMetrics bounds the metrics read from the server.
	maxMetrics     = 32 << 20
	metricsTimeout = 15 * time.Second
	// databaseTimeout bounds connecting and all queries of one part.
	databaseTimeout = 60 * time.Second
)

// Options configure Build.
type Options struct {
	Config *config.Config
	// BuildInfo is the version line of `stowhouse version`.
	BuildInfo string
	// Server is the base URL the running server's metrics are read from;
	// empty means ServerURL(Config).
	Server string
	// MetricsToken is sent to it when set.
	MetricsToken string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Part is one file of the bundle.
type Part struct {
	Name     string `json:"name"`
	Included bool   `json:"included"`
	// Err is why it is not included. It is for the operator, not the bundle.
	Err error `json:"-"`
}

type manifest struct {
	FormatVersion int       `json:"format_version"`
	CreatedAt     time.Time `json:"created_at"`
	Build         string    `json:"build"`
	Go            string    `json:"go"`
	Platform      string    `json:"platform"`
	Parts         []Part    `json:"parts"`
}

// Build writes the bundle to w. A part that cannot be had (the database is
// down, no server runs) does not fail it, since that is when a bundle is
// asked for: its Part has the reason.
func Build(ctx context.Context, w io.Writer, o Options) ([]Part, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	at := now().UTC().Truncate(time.Second)
	m := manifest{FormatVersion: formatVersion, CreatedAt: at, Build: o.BuildInfo, Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH}
	z := zip.NewWriter(w)
	add := func(name string, b []byte) error {
		f, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: at})
		if err == nil {
			_, err = f.Write(b)
		}
		return err
	}
	for _, p := range []struct {
		name string
		get  func() ([]byte, error)
	}{
		{"config.yaml", func() ([]byte, error) { return Configuration(o.Config) }},
		{"schema.json", func() ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, databaseTimeout)
			defer cancel()
			return asJSON(meta.ReadSchemaStatus(ctx, o.Config.Storage.Metadata))
		}},
		{"jobs.json", func() ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, databaseTimeout)
			defer cancel()
			return asJSON(meta.ReadJobRecords(ctx, o.Config.Storage.Metadata))
		}},
		{"metrics.txt", func() ([]byte, error) { return readMetrics(ctx, o) }},
	} {
		b, err := p.get()
		if err == nil {
			if err := add(p.name, b); err != nil {
				return nil, fmt.Errorf("support bundle: %w", err)
			}
		}
		m.Parts = append(m.Parts, Part{Name: p.name, Included: err == nil, Err: err})
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("support bundle: %w", err)
	}
	b, err := asJSON(m, nil)
	if err == nil {
		err = add("manifest.json", b)
	}
	if err = errors.Join(err, z.Close()); err != nil {
		return nil, fmt.Errorf("support bundle: %w", err)
	}
	return m.Parts, nil
}

func asJSON[T any](v T, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	return append(b, '\n'), err
}

// ServerURL is where a server with cfg answers on its own machine:
// server.listen, with loopback for an address that means every interface, over
// https with server.tls.
func ServerURL(cfg *config.Config) string {
	host, port, _ := net.SplitHostPort(cfg.Server.Listen)
	if ip, err := netip.ParseAddr(host); host == "" || err == nil && ip.IsUnspecified() {
		host = "127.0.0.1"
		if err == nil && ip.Is6() {
			host = "::1"
		}
	}
	scheme := "http://"
	if cfg.Server.TLS != nil {
		scheme = "https://"
	}
	return scheme + net.JoinHostPort(host, port)
}

// clientTLS is how a server with server.tls (ADR 0093) is asked. Its own
// certificate is trusted as it is, since a private CA need not be installed
// here. own says that it is asked at ServerURL, an address that is seldom in
// the certificate: the name to verify is then the one clients use.
func clientTLS(cfg *config.Config, own bool) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.Server.TLS == nil {
		return c, nil
	}
	b, err := os.ReadFile(cfg.Server.TLS.CertFile)
	if err != nil {
		return nil, fmt.Errorf("server.tls: %w", err)
	}
	if c.RootCAs, err = x509.SystemCertPool(); err != nil {
		c.RootCAs = x509.NewCertPool()
	}
	// The first is the server's own; the intermediates after it are not
	// trusted for more than they are elsewhere.
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("server.tls: cert_file holds no PEM certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("server.tls: cert_file: %w", err)
	}
	c.RootCAs.AddCert(leaf)
	if u, err := url.Parse(cfg.Server.BaseURL); own && err == nil {
		c.ServerName = u.Hostname()
	}
	return c, nil
}

// ErrInsecure reports that the metrics token would cross a network in the
// clear.
var ErrInsecure = errors.New("a token is sent only over https, or http to a loopback host")

// readMetrics reads the metrics of the running server: they are in its
// memory, not in the database.
func readMetrics(ctx context.Context, o Options) ([]byte, error) {
	if !o.Config.Metrics.Enabled {
		return nil, errors.New("metrics.enabled is false")
	}
	base := o.Server
	if base == "" {
		base = ServerURL(o.Config)
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the server's URL must be http or https, with no user info, query or fragment")
	}
	if o.MetricsToken != "" && u.Scheme != "https" && !config.IsLoopbackHost(u.Hostname()) {
		return nil, ErrInsecure
	}
	ctx, cancel := context.WithTimeout(ctx, metricsTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+o.Config.Metrics.Path, http.NoBody)
	if err != nil {
		return nil, err
	}
	if o.MetricsToken != "" {
		req.Header.Set("Authorization", "Bearer "+o.MetricsToken)
	}
	// No proxy: the server is this machine's or this network's own.
	tc, err := clientTLS(o.Config, o.Server == "")
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: tc}
	c := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req) //nolint:gosec // The operator names the server, in the configuration or a flag.
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		hint := ""
		if resp.StatusCode == http.StatusUnauthorized {
			hint = " (metrics.require_token is on: name the variable holding a token in -metrics-token-env)"
		}
		return nil, fmt.Errorf("the server answered %d%s", resp.StatusCode, hint)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMetrics+1))
	switch {
	case err != nil:
		return nil, err
	case len(b) > maxMetrics:
		return nil, fmt.Errorf("the metrics are larger than %d bytes", maxMetrics)
	}
	return filterMetrics(b)
}

// filterMetrics keeps the lines of stowhouse's own metric families, and
// fails without its build information: something else may answer at that
// address.
func filterMetrics(b []byte) ([]byte, error) {
	if !bytes.Contains(b, []byte("\nstowhouse_build_info{")) {
		return nil, errors.New("what answered is not a stowhouse server's metrics")
	}
	var out bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		name := strings.TrimPrefix(strings.TrimPrefix(sc.Text(), "# HELP "), "# TYPE ")
		for _, p := range []string{"stowhouse_", "go_", "process_"} {
			if strings.HasPrefix(name, p) {
				out.Write(sc.Bytes())
				out.WriteByte('\n')
				break
			}
		}
	}
	return out.Bytes(), sc.Err()
}
