package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestRateLimits(t *testing.T) {
	const ok = "{requests_per_second: 50, burst: 1000}"
	many := func(n int, f string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf(f, i)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	for _, tt := range []struct {
		name, block, want string // want "" is valid
	}{
		{"both", "{per_principal: " + ok + ", anonymous: {requests_per_second: 0.01, burst: 1}}", ""},
		{"the largest", "{per_principal: {requests_per_second: 100000, burst: 1000000}}", ""},
		{"overrides", "{per_principal: " + ok + `, overrides: [{principals: [ops], unlimited: true}, {principals: ["ci-*", "oidc:gh:repo:acme/**", "oidc:gh:repo:acme/app:ref:refs/heads/main"], requests_per_second: 200, burst: 5}]}`, ""},
		{"only one principal", "{overrides: [{principals: [batch], requests_per_second: 1, burst: 5}]}", ""},
		{"agent runs alone", "{per_agent_run: " + ok + "}", ""},
		{"agent runs without a burst", "{per_agent_run: {requests_per_second: 5}}", "server.rate_limits.per_agent_run.burst: must be"},
		{"empty", "{}", "server.rate_limits: limits nothing"},
		{"no rate", "{anonymous: {burst: 5}}", "server.rate_limits.anonymous.requests_per_second: must be from 0.01 to 100000, got 0"},
		{"no burst", "{per_principal: {requests_per_second: 5}}", "server.rate_limits.per_principal.burst: must be from 1 to 1000000, got 0"},
		{"negative rate", "{anonymous: {requests_per_second: -1, burst: 5}}", "requests_per_second: must be"},
		{"not a number", "{anonymous: {requests_per_second: .nan, burst: 5}}", "requests_per_second: must be"},
		{"infinite", "{anonymous: {requests_per_second: .inf, burst: 5}}", "requests_per_second: must be"},
		{"huge rate", "{anonymous: {requests_per_second: 100001, burst: 5}}", "requests_per_second: must be"},
		{"huge burst", "{anonymous: {requests_per_second: 1, burst: 1000001}}", "burst: must be"},
		{"unknown key", "{anonymous: {requests_per_minute: 1, burst: 1}}", "field requests_per_minute not found"},
		{"override without a limit", "{overrides: [{principals: [a]}]}", "server.rate_limits.overrides[0].requests_per_second: must be"},
		{"unlimited and limited", "{per_principal: " + ok + ", overrides: [{principals: [a], unlimited: true, burst: 4}]}", "overrides[0]: set either unlimited"},
		{"nobody", "{overrides: [{principals: [], requests_per_second: 1, burst: 5}]}", "overrides[0].principals: required"},
		{"anonymous", "{overrides: [{principals: [anonymous], requests_per_second: 1, burst: 5}]}", "set server.rate_limits.anonymous"},
		{"no such name possible", "{overrides: [{principals: [CI], requests_per_second: 1, burst: 5}]}", "overrides[0].principals[0]: \"CI\" must be lowercase"},
		{"no subject", "{overrides: [{principals: [\"oidc:gh\"], requests_per_second: 1, burst: 5}]}", "is oidc:<rule>:<subject>"},
		{"bad pattern", "{overrides: [{principals: [\"ci-**\"], requests_per_second: 1, burst: 5}]}", "must be a whole segment"},
		{"named twice", "{overrides: [{principals: [a], requests_per_second: 1, burst: 5}, {principals: [b, a], requests_per_second: 2, burst: 5}]}", "overrides[1].principals[1]: \"a\" is already in server.rate_limits.overrides[0].principals[0]"},
		{"unlimited without a limit", "{overrides: [{principals: [a], unlimited: true}]}", "unlimited changes nothing"},
		{"too many overrides", "{overrides: " + many(101, "{principals: [a%d], requests_per_second: 1, burst: 5}") + "}", "overrides: at most 100, got 101"},
		{"too many principals", "{overrides: [{requests_per_second: 1, burst: 5, principals: " + many(101, "a%d") + "}]}", "principals: at most 100, got 101"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(strings.Replace(minimal, "version: 1\n", "version: 1\nserver: {rate_limits: "+tt.block+"}\n", 1)))
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("error %v, want %q", err, tt.want)
			}
		})
	}
}

func TestRateLimitOverrideMatches(t *testing.T) {
	o := RateLimitOverride{Principals: []string{"ops", "ci-*", "oidc:gh:repo:acme/**"}}
	for name, want := range map[string]bool{"ops": true, "ops2": false, "ci-a": true, "ci": false, "anonymous": false,
		"oidc:gh:repo:acme/app:ref:refs/heads/main": true, "oidc:gh:repo:evil/app": false, "oidc:gh:repo:acme2/app": false} {
		if got := o.Matches(name); got != want {
			t.Errorf("Matches(%q) = %t", name, got)
		}
	}
	if got := o.Names(); len(got) != 1 || got[0] != "ops" || len(o.Principals) != 3 {
		t.Errorf("Names() = %q, principals %q", got, o.Principals)
	}
}
