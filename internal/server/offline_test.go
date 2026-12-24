package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestOfflineEveryFormat takes a proxy of every format offline and back
// through the admin service, as the API and the UI do (ADR 0076): cached
// content is served although it is past metadata_ttl and max_stale (both
// are 0 here), anything else is a 503 that says why, directly and through a
// group, nothing is asked of the upstream, and nothing of it is remembered
// once the proxy is online again.
func TestOfflineEveryFormat(t *testing.T) {
	w := newWorld(t)
	for _, tc := range proxyCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
			cfg.SigningKeys = apkSigningKeys
			r := start(t, fakeOptions(cfg, newFakeStore()))
			r.waitReady(t)
			ctx, svc, at := t.Context(), r.srv.Admin(), mount(tc.repo.Format, "p")
			tc.repo.Upstream.MetadataTTL, tc.repo.Upstream.MaxStale = 0, 0
			created, err := svc.Create(ctx, "alice", tc.repo)
			if err != nil {
				t.Fatal(err)
			}
			cached := slices.Concat(tc.refused[:tc.cached], tc.meta)
			for _, p := range cached {
				if code, body := r.get(t, at+p); code != http.StatusOK {
					t.Fatalf("online: GET %s = %d %.300q", p, code, body)
				}
			}
			if tc.group {
				if _, err := svc.Create(ctx, "alice", config.Repository{Name: "g", Format: tc.repo.Format, Type: config.TypeGroup,
					Group: &config.Group{Members: []string{"p"}}, APK: apkSigning(tc.repo)}); err != nil {
					t.Fatal(err)
				}
			}

			off := tc.repo.Clone()
			off.Upstream.Offline = true
			updated, err := svc.Update(ctx, "alice", "p", created.Version, off)
			if err != nil {
				t.Fatal(err)
			}
			mounts := []string{at}
			if tc.group {
				mounts = append(mounts, mount(tc.repo.Format, "g"))
			}
			before := len(tc.requests())
			for _, m := range mounts {
				for _, p := range cached {
					if code, body := r.get(t, m+p); code != http.StatusOK {
						t.Errorf("offline, cached: GET %s = %d %.300q", m+p, code, body)
					}
				}
				for _, p := range tc.allowed {
					code, body := r.get(t, m+p)
					if code != http.StatusServiceUnavailable || !strings.Contains(body, "offline") {
						t.Errorf("offline, not cached: GET %s = %d %.300q, want 503 saying so", m+p, code, body)
					}
				}
			}
			if got := tc.requests()[before:]; len(got) > 0 {
				t.Errorf("offline, yet the upstream was asked for %v", got)
			}
			if _, body := r.get(t, "/metrics"); !strings.Contains(body, `stowhouse_upstream_offline{repo="p"} 1`) {
				t.Error("stowhouse_upstream_offline is not 1")
			}
			if code, _ := r.get(t, "/readyz"); code != http.StatusOK {
				t.Errorf("readyz = %d with an offline proxy", code)
			}

			if _, err := svc.Update(ctx, "alice", "p", updated.Version, tc.repo); err != nil {
				t.Fatal(err)
			}
			for _, p := range tc.allowed {
				if code, body := r.get(t, at+p); code != http.StatusOK {
					t.Errorf("online again: GET %s = %d %.300q", p, code, body)
				}
			}
		})
	}
}

// TestOfflineGroupMember: a group asks its next proxy for what an offline
// member has not cached, and says the member is offline when none has it.
func TestOfflineGroupMember(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	ctx, svc := t.Context(), r.srv.Admin()
	var tc proxyCase
	for _, c := range proxyCases(t) {
		if c.name == "npm" {
			tc = c
		}
	}
	first, second := tc.repo.Clone(), tc.repo.Clone()
	first.Upstream.Offline, second.Name = true, "q"
	for _, repo := range []config.Repository{first, second,
		{Name: "g", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"p", "q"}}}} {
		if _, err := svc.Create(ctx, "alice", repo); err != nil {
			t.Fatal(err)
		}
	}
	if code, body := r.get(t, "/repository/g/app-lib"); code != http.StatusOK {
		t.Errorf("held by the next member: %d %.300q", code, body)
	}
	if code, body := r.get(t, "/repository/g/no-such-package"); code != http.StatusServiceUnavailable || !strings.Contains(body, "offline") {
		t.Errorf("held by none: %d %.300q, want the offline member's 503", code, body)
	}
}

// TestSumDBWithoutClientCertificate: a go proxy's client certificate is for
// its upstream's origin, so the client of a checksum database elsewhere is
// built without it. One on plain http, as here, could not be built with it.
func TestSumDBWithoutClientCertificate(t *testing.T) {
	w := newWorld(t)
	r := start(t, fakeOptions(w.config(t, "public"), newFakeStore()))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	up := config.DefaultUpstream()
	up.URL, up.ClientCertFile, up.ClientKeyFile = "https://go.example", filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	for f, b := range map[string]*pem.Block{up.ClientCertFile: {Type: "CERTIFICATE", Bytes: der}, up.ClientKeyFile: {Type: "PRIVATE KEY", Bytes: k}} {
		if err := os.WriteFile(f, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	repo := config.Repository{Name: "go", Format: config.FormatGo, Type: config.TypeProxy, Upstream: up,
		Go: &config.GoSettings{SumDB: config.GoSumDB{Name: "sum.example", URL: "http://127.0.0.1:1"}}}
	f := formats[config.FormatGo]
	if _, sumdb, err := r.srv.upstreams(f, repo, nil, nil); err != nil || sumdb == nil {
		t.Errorf("upstreams = %v, %v", sumdb, err)
	}
	// The setting itself is refused for such a host.
	repo.Upstream.URL = "http://127.0.0.1:1"
	if _, _, err := r.srv.upstreams(f, repo, nil, nil); err == nil {
		t.Error("a client certificate for a plain http upstream was accepted")
	}
}
