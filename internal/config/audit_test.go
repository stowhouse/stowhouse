package config

import (
	"strings"
	"testing"
	"time"
)

func TestAuditDefaults(t *testing.T) {
	c, err := parseWebhooks("")
	if err != nil || c.Audit.Retention != 0 || c.Audit.Forward != nil {
		t.Fatalf("audit = %+v, %v; want nothing deleted or sent", c.Audit, err)
	}
	c, err = parseWebhooks(`audit:
  retention: 90d
  forward:
    - {name: siem, url: "https://siem.example.com/in?token=x", authorization_env: SIEM_AUTH}
    - {name: syslog, url: "syslog+tls://log.example.com", ca_file: /etc/ca.pem, timeout: 3s}
`)
	if err != nil {
		t.Fatal(err)
	}
	a := c.Audit
	if a.Output != AuditStderr || a.Retention.Std() != 90*24*time.Hour || len(a.Forward) != 2 ||
		a.Forward[0].Timeout.Std() != 10*time.Second || a.Forward[0].AllowPrivateAddresses || a.Forward[1].Timeout.Std() != 3*time.Second {
		t.Errorf("audit = %+v", a)
	}
	if c.reservedSecretEnv()["SIEM_AUTH"] == "" {
		t.Error("the credential's variable is not reserved: an upstream could be told to send it")
	}
}

func TestAuditValidation(t *testing.T) {
	sink := func(fields string) string { return "audit:\n  forward:\n    - {name: a, " + fields + "}\n" }
	many := "audit:\n  forward:\n"
	for i := range MaxAuditSinks + 1 {
		many += "    - {name: s" + string(rune('a'+i)) + ", url: \"https://a.example\"}\n"
	}
	const private = ", allow_private_addresses: true"
	for name, tc := range map[string]struct{ block, want string }{
		"shortest retention": {"audit: {retention: 30d}\n", ""},
		"short retention":    {"audit: {retention: 29d}\n", "audit.retention: must be at least"},
		"private http":       {sink(`url: "http://10.0.0.1:8080/x"` + private), ""},
		"private syslog":     {sink(`url: "syslog+tcp://log:601"` + private), ""},
		"http":               {sink(`url: "http://a.example/T0KEN"`), "audit.forward[0].url: must be https"},
		"plain syslog":       {sink(`url: "syslog+tcp://a.example"`), "must be https or syslog+tls"},
		"udp":                {sink(`url: "syslog+udp://a.example"`), "must be an https or syslog+tls URL"},
		"no url":             {sink(`timeout: 1s`), "audit.forward[0].url: required"},
		"no host":            {sink(`url: "https:///T0KEN"`), "has no host"},
		"user info":          {sink(`url: "https://u:T0KEN@a.example"`), "user info"},
		"fragment":           {sink(`url: "https://a.example/#T0KEN"`), "fragment"},
		"not a URL":          {sink(`url: "https://a.example/ T0KEN"`), "not a valid URL"},
		"syslog path":        {sink(`url: "syslog+tls://a.example/T0KEN"`), "no path or query"},
		"port":               {sink(`url: "syslog+tls://a.example:0"`), "port"},
		"http credential":    {sink(`url: "http://a.example", authorization_env: A` + private), "only an https sink"},
		"syslog credential":  {sink(`url: "syslog+tls://a.example", authorization_env: A`), "only an https sink"},
		"credential name":    {sink(`url: "https://a.example", authorization_env: "a b"`), "not an environment variable name"},
		"relative CA":        {sink(`url: "https://a.example", ca_file: ca.pem`), "absolute path"},
		"http CA":            {sink(`url: "http://a.example", ca_file: /ca.pem` + private), "only for https"},
		"zero timeout":       {sink(`url: "https://a.example", timeout: 0s`), "timeout: must be from"},
		"long timeout":       {sink(`url: "https://a.example", timeout: 2m`), "timeout: must be from"},
		"unknown key":        {sink(`url: "https://a.example", token: x`), "token"},
		"same name":          {"audit:\n  forward:\n    - {name: a, url: \"https://a.example\"}\n    - {name: a, url: \"https://b.example\"}\n", "used twice"},
		"bad name":           {"audit:\n  forward:\n    - {name: \"A b\", url: \"https://a.example\"}\n", "audit.forward[0].name"},
		"too many":           {many, "at most 10"},
	} {
		_, err := parseWebhooks(tc.block)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want == "":
		case err == nil || !strings.Contains(err.Error(), tc.want):
			t.Errorf("%s: error %v, want %q", name, err, tc.want)
		case strings.Contains(err.Error(), "T0KEN"):
			t.Errorf("%s: the error repeats the URL: %v", name, err)
		}
	}
}
