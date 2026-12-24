package upstream

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestParseChallenges(t *testing.T) {
	type ch = challenge
	p := func(kv ...string) map[string]string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, tc := range []struct {
		in   []string
		want []challenge
	}{
		{[]string{`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull"`},
			[]ch{{"bearer", p("realm", "https://auth.docker.io/token", "service", "registry.docker.io", "scope", "repository:library/alpine:pull")}}},
		// ghcr.io sends this shape.
		{[]string{`Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:user/image:pull"`},
			[]ch{{"bearer", p("realm", "https://ghcr.io/token", "service", "ghcr.io", "scope", "repository:user/image:pull")}}},
		{[]string{`Basic realm="npm"`}, []ch{{"basic", p("realm", "npm")}}},
		{[]string{`Basic`}, []ch{{"basic", p()}}},
		{[]string{`Basic  `}, []ch{{"basic", p()}}},
		{[]string{`Negotiate abc+/=`}, []ch{{"negotiate", p()}}},
		{[]string{`Negotiate abc==, Basic realm=x`}, []ch{{"negotiate", p()}, {"basic", p("realm", "x")}}},
		{[]string{`Newauth realm="apps", type=1, title="Login to \"apps\"", Basic realm="simple"`},
			[]ch{{"newauth", p("realm", "apps", "type", "1", "title", `Login to "apps"`)}, {"basic", p("realm", "simple")}}},
		{[]string{`Basic realm="a"`, `Bearer realm="b"`}, []ch{{"basic", p("realm", "a")}, {"bearer", p("realm", "b")}}},
		{[]string{`BEARER Realm = "x" , Scope=y`}, []ch{{"bearer", p("realm", "x", "scope", "y")}}},
		{[]string{`, ,Basic realm=x,, Bearer realm=y ,`}, []ch{{"basic", p("realm", "x")}, {"bearer", p("realm", "y")}}},
		{[]string{`Basic, Bearer realm=y`}, []ch{{"basic", p()}, {"bearer", p("realm", "y")}}},
		{[]string{"Bearer realm=\"a\tb\""}, []ch{{"bearer", p("realm", "a\tb")}}},
		// Malformed: parsing stops, keeping what came before.
		{[]string{`Basic realm="x", Bearer realm="unterminated`}, []ch{{"basic", p("realm", "x")}}},
		{[]string{`Bearer realm="a", realm="b"`}, nil},
		{[]string{`Bearer realm=`}, []ch{{"bearer", p()}}},                 // a token68 "realm="
		{[]string{`Bearer realm= , x`}, []ch{{"bearer", p()}, {"x", p()}}}, // a token68, then a challenge
		{[]string{`Bearer realm="x" junk`}, nil},
		{[]string{`Bearer realm="a\`}, nil},
		{[]string{"Bearer realm=\"a\x01\""}, nil},
		{[]string{"Bearer realm=\"a\\\x01\""}, nil},
		{[]string{`Bearer =x`}, nil},
		{[]string{`Bearer realm x`}, nil},
		{[]string{`"Bearer"`}, nil},
		{[]string{`Bearer abc= def`}, []ch{{"bearer", p("abc", "def")}}}, // BWS around "="
		{[]string{""}, nil},
		{[]string{`Bearer realm="` + strings.Repeat("a", maxChallengeLen) + `"`, `Basic`}, []ch{{"basic", p()}}},
	} {
		got := parseChallenges(tc.in)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseChallenges(%q)\n got  %#v\n want %#v", tc.in, got, tc.want)
		}
	}
}

// formatChallenges writes cs back as one field value, quoting every
// parameter value.
func formatChallenges(cs []challenge) string {
	var parts []string
	for _, c := range cs {
		keys := make([]string, 0, len(c.params))
		for k := range c.params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var ps []string
		for _, k := range keys {
			v := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(c.params[k])
			ps = append(ps, k+`="`+v+`"`)
		}
		s := c.scheme
		if len(ps) > 0 {
			s += " " + strings.Join(ps, ", ")
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

// FuzzParseChallenges checks that the WWW-Authenticate parser, which reads
// upstream-controlled headers, never panics, yields only well-formed
// challenges, and reads its own canonical output back unchanged.
func FuzzParseChallenges(f *testing.F) {
	for _, s := range []string{
		`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull"`,
		`Basic realm="npm", Bearer realm="x" , error="insufficient_scope"`,
		`Negotiate abc==, Newauth realm="apps", title="Login to \"apps\""`,
		`Bearer realm="a\`,
		``,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		cs := parseChallenges([]string{s})
		for _, c := range cs {
			if c.scheme == "" || c.scheme != strings.ToLower(c.scheme) {
				t.Fatalf("bad scheme %q from %q", c.scheme, s)
			}
			for i := 0; i < len(c.scheme); i++ {
				if !isTchar(c.scheme[i]) {
					t.Fatalf("scheme %q from %q has byte %#x", c.scheme, s, c.scheme[i])
				}
			}
			for k, v := range c.params {
				if k == "" || k != strings.ToLower(k) {
					t.Fatalf("bad parameter name %q from %q", k, s)
				}
				for i := 0; i < len(v); i++ {
					if !isQuotedChar(v[i]) {
						t.Fatalf("parameter %s value %q has byte %#x", k, v, v[i])
					}
				}
			}
		}
		if again := parseChallenges([]string{formatChallenges(cs)}); len(cs) > 0 && len(formatChallenges(cs)) <= maxChallengeLen && !reflect.DeepEqual(again, cs) {
			t.Fatalf("round trip of %q:\n got  %#v\n want %#v", s, again, cs)
		}
	})
}
