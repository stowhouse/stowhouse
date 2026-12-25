package inspect

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"regexp"
)

// The rules of secret detection: formats that are recognisable for
// certain, by a fixed prefix and length and, where the format has one, a
// checksum. There is no rule that guesses by entropy.
const (
	RulePrivateKey     = "private-key"
	RuleAWSAccessKey   = "aws-access-key"
	RuleGitHubToken    = "github-token"
	RuleGitHubPAT      = "github-fine-grained-token"
	RuleGitLabToken    = "gitlab-token"
	RuleSlackToken     = "slack-token"
	RuleSlackWebhook   = "slack-webhook"
	RuleNPMToken       = "npm-token"
	RuleNPMLegacyToken = "npm-legacy-token" //nolint:gosec // G101: the name of a rule.
)

// Rules lists the rules, in the order they are documented.
var Rules = []string{RulePrivateKey, RuleAWSAccessKey, RuleGitHubToken, RuleGitHubPAT, RuleGitLabToken,
	RuleSlackToken, RuleSlackWebhook, RuleNPMToken, RuleNPMLegacyToken}

// secretRule is one rule: where anchors says a match may be, re finds it.
type secretRule struct {
	id string
	// anchors are literals one of which every match holds; a file without
	// any is not matched against re.
	anchors [][]byte
	re      *regexp.Regexp
	// ok, when set, confirms a match (a checksum, a pair); it gets the
	// file and the match's submatch indexes.
	ok func(data []byte, m []int) bool
	// excerpt describes a match without the secret.
	excerpt func(data []byte, m []int) string
}

func anchors(ss ...string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = []byte(s)
	}
	return out
}

// awsSecret is a secret access key assigned near an access key id: forty
// characters of base64 after a name that says secret.
var awsSecret = regexp.MustCompile(`(?i)secret[a-z_ ."'-]{0,24}[=:]\s*["']?[A-Za-z0-9/+]{40}(?:[^A-Za-z0-9/+=]|$)`)

// awsWindow is how far from an access key id its secret is looked for.
const awsWindow = 512

// awsExamples are the access key ids of AWS's own documentation.
var awsExamples = [][]byte{[]byte("AKIAIOSFODNN7EXAMPLE"), []byte("AKIAI44QH8DHBEXAMPLE")}

var secretRules = []secretRule{
	{
		id:      RulePrivateKey,
		anchors: anchors("PRIVATE KEY-----"),
		// A PEM block with a body: a header alone is documentation.
		re: regexp.MustCompile(`-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----[\r\n]+(?:[A-Za-z][A-Za-z0-9-]*: [^\r\n]*[\r\n]+)*[\r\n]*[A-Za-z0-9+/=]{40,}`),
		excerpt: func(data []byte, m []int) string {
			return "-----BEGIN " + string(data[m[2]:m[3]]) + "----- (body not stored)"
		},
	},
	{
		id:      RuleAWSAccessKey,
		anchors: anchors("AKIA", "ASIA"),
		re:      regexp.MustCompile(`(?:^|[^A-Z0-9])((?:AKIA|ASIA)[A-Z2-7]{16})(?:[^A-Z0-9]|$)`),
		ok: func(data []byte, m []int) bool {
			id := data[m[2]:m[3]]
			for _, ex := range awsExamples {
				if bytes.Equal(id, ex) {
					return false
				}
			}
			return awsSecret.Match(data[max(m[2]-awsWindow, 0):min(m[3]+awsWindow, len(data))])
		},
		excerpt: func(data []byte, m []int) string {
			return string(data[m[2]:m[2]+4]) + "... (access key id of 20 characters, with a secret access key beside it)"
		},
	},
	{
		id:      RuleGitHubToken,
		anchors: anchors("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
		re:      regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(gh[pousr]_)([A-Za-z0-9]{36})(?:[^A-Za-z0-9_]|$)`),
		ok:      func(data []byte, m []int) bool { return base62CRC(data[m[4]:m[5]]) },
		excerpt: prefixExcerpt,
	},
	{
		id:      RuleGitHubPAT,
		anchors: anchors("github_pat_"),
		re:      regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(github_pat_)([A-Za-z0-9]{22}_[A-Za-z0-9]{59})(?:[^A-Za-z0-9_]|$)`),
		excerpt: prefixExcerpt,
	},
	{
		id:      RuleGitLabToken,
		anchors: anchors("glpat-", "gldt-", "glrt-", "glptt-"),
		re:      regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(gl(?:pat|dt|rt|ptt)-)([A-Za-z0-9_-]{20,64})(?:[^A-Za-z0-9_-]|$)`),
		ok: func(data []byte, m []int) bool {
			// Twenty characters that are one word are a placeholder.
			return bytes.ContainsAny(data[m[4]:m[5]], "0123456789") && !bytes.Contains(bytes.ToLower(data[m[4]:m[5]]), []byte("xxxx"))
		},
		excerpt: prefixExcerpt,
	},
	{
		id:      RuleSlackToken,
		anchors: anchors("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"),
		re:      regexp.MustCompile(`(?:^|[^A-Za-z0-9-])(xox[bpars]-)([0-9]{8,14}-[0-9]{8,14}(?:-[0-9]{8,14})?-[A-Za-z0-9]{24,64})(?:[^A-Za-z0-9-]|$)`),
		excerpt: prefixExcerpt,
	},
	{
		id:      RuleSlackWebhook,
		anchors: anchors("hooks.slack.com/services/"),
		re:      regexp.MustCompile(`(https://hooks\.slack\.com/services/)(T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24})(?:[^A-Za-z0-9]|$)`),
		excerpt: prefixExcerpt,
	},
	{
		id:      RuleNPMToken,
		anchors: anchors("npm_"),
		re:      regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(npm_)([A-Za-z0-9]{36})(?:[^A-Za-z0-9_]|$)`),
		ok:      func(data []byte, m []int) bool { return base62CRC(data[m[4]:m[5]]) },
		excerpt: prefixExcerpt,
	},
	{
		id:      RuleNPMLegacyToken,
		anchors: anchors(":_authToken="),
		// The UUID tokens the npm registry issued before npm_ ones; a
		// reference to the environment ("${NPM_TOKEN}") is no token.
		re:      regexp.MustCompile(`(:_authToken=)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[^0-9a-f-]|$)`),
		excerpt: prefixExcerpt,
	},
}

// prefixExcerpt describes a match of a rule whose first group is the
// format's public prefix and whose second is the secret: the prefix and the
// secret's length, nothing of the secret.
func prefixExcerpt(data []byte, m []int) string {
	return fmt.Sprintf("%s... (%d more characters, not stored)", data[m[2]:m[3]], m[5]-m[4])
}

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// base62CRC reports whether the last six characters of body, the part of
// a GitHub or npm token after its prefix, are the CRC-32 of the characters
// before them in base 62, padded with zeros: the checksum both formats
// carry so that a token is told from a random string without asking the
// service.
func base62CRC(body []byte) bool {
	if len(body) <= 6 {
		return false
	}
	sum := crc32.ChecksumIEEE(body[:len(body)-6])
	var enc [6]byte
	for i := 5; i >= 0; i-- {
		enc[i] = base62[sum%62]
		sum /= 62
	}
	return sum == 0 && bytes.Equal(enc[:], body[len(body)-6:])
}

// maxFileSecrets bounds the secrets reported for one file.
const maxFileSecrets = 20

// findSecrets returns the secrets the rules recognise in data, the content
// of a text file or its start, one per rule and line. Path and Layer are
// the caller's to set.
func findSecrets(data []byte) []Secret {
	var out []Secret
	for i := range secretRules {
		r := &secretRules[i]
		found := false
		for _, a := range r.anchors {
			if bytes.Contains(data, a) {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		lastLine := 0
		for _, m := range r.re.FindAllSubmatchIndex(data, 4*maxFileSecrets) {
			if len(out) >= maxFileSecrets {
				return out
			}
			if r.ok != nil && !r.ok(data, m) {
				continue
			}
			line := 1 + bytes.Count(data[:m[2]], []byte("\n"))
			if line == lastLine {
				continue
			}
			lastLine = line
			out = append(out, Secret{Rule: r.id, Line: line, Excerpt: r.excerpt(data, m)})
		}
	}
	return out
}
