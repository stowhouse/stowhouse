package inspect

import (
	"context"
	"strings"
	"testing"
)

//nolint:gosec // G101: a made-up key for the rule to find.
const pemKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxVn3vnZ0hX0jJx1c2c3dQk1m5hQ2b8z9c0v1p2q3r4s5t6u7\nAbCdEf==\n-----END RSA PRIVATE KEY-----\n"

// The sample credentials below are made up and are written in pieces, so that
// secret scanners of the hosting service do not take this file for a leak.
func TestFindSecrets(t *testing.T) {
	gh := "ghp_" + checksummed("Zx9Q")
	npm := "npm_" + checksummed("k3Lm")
	aws := "AKIA" + "Q3EGHBT2JK4WZ7YA"
	awsSecretValue := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzzzzKEYabc" //nolint:gosec // G101: made up.
	for name, tc := range map[string]struct {
		data string
		rule string // "" for none
	}{
		"pem":                {pemKey, RulePrivateKey},
		"openssh":            {"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n", RulePrivateKey},
		"encrypted pem":      {"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,ABCDEF\n\nMIIEowIBAAKCAQEAxVn3vnZ0hX0jJx1c2c3dQk1m5hQ2b8z9c0v1p2q3r4s5t6u7\n", RulePrivateKey},
		"pem header only":    {"look for -----BEGIN RSA PRIVATE KEY----- in the file\n", ""},
		"public key":         {"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxVn3vnZ0hX0jJx1c2c3d\n", ""},
		"aws pair":           {"[default]\naws_access_key_id = " + aws + "\naws_secret_access_key = " + awsSecretValue + "\n", RuleAWSAccessKey},
		"aws id alone":       {"key id " + aws + " is mentioned in a log line\n", ""},
		"aws documentation":  {"aws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n", ""},
		"github":             {"export GITHUB_TOKEN=" + gh + "\n", RuleGitHubToken},
		"github bad sum":     {"export GITHUB_TOKEN=ghp_" + strings.Repeat("a", 36) + "\n", ""},
		"github in a word":   {"x" + gh + "y\n", ""},
		"github fine":        {"github_pat_" + strings.Repeat("A1", 11) + "_" + strings.Repeat("b2C", 19) + "Zz\n", RuleGitHubPAT},
		"gitlab":             {"token: glp" + "at-AbCd1234" + "EfGh5678IjKl\n", RuleGitLabToken},
		"gitlab placeholder": {"token: glpat-xxxxxxxxxxxxxxxxxxxx\n", ""},
		"gitlab short":       {"token: glpat-abc123\n", ""},
		"slack":              {"SLACK=xo" + "xb-123456789012-" + "1234567890123-AbCdEfGh" + "IjKlMnOpQrStUvWx\n", RuleSlackToken},
		"slack placeholder":  {"SLACK=xoxb-your-token-here\n", ""},
		"slack webhook":      {"url: https://hooks.sl" + "ack.com/services/T01ABCDEF/" + "B01ABCDEF/abcdefghijkl" + "mnopqrstuvwx\n", RuleSlackWebhook},
		"npm":                {"//registry.npmjs.org/:_authToken=" + npm + "\n", RuleNPMToken},
		"npm bad sum":        {"//registry.npmjs.org/:_authToken=npm_" + strings.Repeat("b", 36) + "\n", ""},
		"npm legacy":         {"//registry.npmjs.org/:_auth" + "Token=0a1b2c3d-1111-" + "2222-3333-444455556666\n", RuleNPMLegacyToken},
		"npm env reference":  {"//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n", ""},
		"plain text":         {"nothing to see here, only AKIA and ghp_ and npm_ as words\n", ""},
	} {
		got := findSecrets([]byte(tc.data))
		switch {
		case tc.rule == "" && len(got) != 0:
			t.Errorf("%s: found %+v, want nothing", name, got)
		case tc.rule != "" && (len(got) != 1 || got[0].Rule != tc.rule):
			t.Errorf("%s: found %+v, want one of %s", name, got, tc.rule)
		}
		// Whatever is found, the excerpt holds nothing of the secret.
		for _, s := range got {
			for _, secret := range []string{gh[8:], npm[8:], awsSecretValue, aws[4:], "MIIEowIBAAKCAQEA", "AbCd1234EfGh", "AbCdEfGhIjKl", "abcdefghijkl", "0a1b2c3d", "T01ABCDEF", strings.Repeat("A1", 4)} {
				if strings.Contains(s.Excerpt, secret) {
					t.Errorf("%s: excerpt %q holds part of the secret", name, s.Excerpt)
				}
			}
		}
	}
	got := findSecrets([]byte("a\nb\n" + pemKey + "\nexport T=" + gh + "\n"))
	if len(got) != 2 || got[0].Line != 3 || got[1].Line != 8 {
		t.Errorf("lines = %+v", got)
	}
}

// TestImageSecrets holds an image to what a pull gives: a secret in a file
// that an upper layer removed is still in the lower layer, and is reported
// with that layer; a binary is not searched; without Secrets nothing is.
func TestImageSecrets(t *testing.T) {
	l1 := tarOf(t, file{name: "root/.ssh/id_rsa", data: pemKey}, file{name: "blob.bin", data: "\x00" + pemKey})
	l2 := tarOf(t, file{name: "root/.ssh/.wh.id_rsa"}, file{name: "root/.ssh/id_rsa", data: pemKey})
	layers := []Layer{layerOf("sha256:1", l1), layerOf("sha256:2", l2)}
	inv, err := Image(context.Background(), testOptions(), layers)
	if err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // G101: the excerpt, which holds no key.
	if len(inv.Secrets) != 1 || inv.Secrets[0] != (Secret{Rule: RulePrivateKey, Path: "root/.ssh/id_rsa", Layer: "sha256:1", Line: 1,
		Excerpt: "-----BEGIN RSA PRIVATE KEY----- (body not stored)"}) {
		t.Errorf("secrets = %+v", inv.Secrets)
	}
	opt := testOptions()
	opt.Secrets = false
	if inv, err = Image(context.Background(), opt, layers); err != nil || len(inv.Secrets) != 0 {
		t.Errorf("without secrets: %+v, %v", inv, err)
	}
	opt = testOptions()
	opt.Limits.MaxSecrets = 0
	if inv, err = Image(context.Background(), opt, layers); err != nil || len(inv.Secrets) != 0 {
		t.Errorf("with no room for secrets: %+v, %v", inv, err)
	}
}
