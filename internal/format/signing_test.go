package format

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestReadSigningKeys: the kind is the first key's, a second one is of the
// same kind, and a repository takes keys of its own format's kind only.
func TestReadSigningKeys(t *testing.T) {
	env := map[string]string{"PGP": string(testutil.NewPGPKey(t).SecretKey(t)),
		"RSA": fakeupstream.NewAPKKey(t, 0).PrivateKey(t), "RSA2": fakeupstream.NewAPKKey(t, 1).PrivateKey(t)}
	for _, tc := range []struct{ names, kind, err string }{
		{"PGP", KeyOpenPGP, ""},
		{"RSA RSA2", KeyRSA, ""},
		{"RSA PGP", "", "variable PGP"},
		{"PGP RSA", "", "variable RSA"},
		{"RSA NONE", "", `"NONE"`},
		{"NONE", "", `"NONE"`},
	} {
		names := strings.Fields(tc.names)
		keys, kind, err := ReadSigningKeys(names, func(n string) string { return env[n] }, time.Now())
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) || strings.Contains(err.Error(), "PRIVATE") {
				t.Errorf("%s: %v, want an error naming %s", tc.names, err, tc.err)
			}
			continue
		}
		if err != nil || kind != tc.kind {
			t.Errorf("%s: %q, %v", tc.names, kind, err)
			continue
		}
		if signing, expired := keys.Fingerprints(time.Now()); len(signing) != len(names) || len(expired) != 0 {
			t.Errorf("%s: fingerprints %q, %q", tc.names, signing, expired)
		}
	}
	for f, want := range map[string]string{config.FormatAPK: KeyRSA, config.FormatApt: KeyOpenPGP, config.FormatRPM: KeyOpenPGP} {
		for _, kind := range []string{KeyRSA, KeyOpenPGP} {
			if err := CheckSigningKeyKind(f, kind); (err == nil) != (kind == want) || err != nil && !errors.Is(err, ErrSigningKeyKind) {
				t.Errorf("%s with a key of kind %s: %v", f, kind, err)
			}
		}
	}
}
