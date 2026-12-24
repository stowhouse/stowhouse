package api

import (
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Sources of a global setting. Nothing global is edited at runtime.
const (
	// SettingSourceFile: the configuration file (ADR 0007), or its
	// default.
	SettingSourceFile = "file"
	// SettingSourceFlag: a command-line flag that replaced the file's
	// value. Only server.listen has one, `stowhouse serve -listen`.
	SettingSourceFlag = "flag"
)

// settingListen is the key `serve -listen` overrides.
const settingListen = "server.listen"

// Setting is one global setting of the effective configuration: the file
// with its defaults applied.
type Setting struct {
	// Key is the setting's key in the configuration file, dotted:
	// "policy.dry_run", "scan.scanners[0].name".
	Key string `json:"key"`
	// Section is the key's first segment: "server", "auth", "gc".
	Section string `json:"section"`
	// Value is a string, boolean, number or list of them, as the file
	// would hold it; a duration or URL is a string. It is null for a
	// block that is not configured and for a redacted value. A list the
	// API serves elsewhere (auth.tokens, auth.federation, policy.rules)
	// is the number of its entries.
	Value any `json:"value"`
	// Source is SettingSourceFile, or SettingSourceFlag for a value a
	// command-line flag replaced: editing the file does not change it
	// while the flag is given.
	Source string `json:"source"`
	// Redacted is whether the value, or a part of it, is withheld: the
	// name of an environment variable that holds a secret, a scanner's
	// arguments, a URL's credentials and query.
	Redacted bool `json:"redacted"`
}

// settingsOmitted are the top-level keys that are not global settings.
var settingsOmitted = []string{"repositories"}

// settingsCounted are the lists reported as their length: each has
// endpoints and pages of its own, and a static token's entry holds the
// digest of a credential. A webhook's or an audit sink's URL may hold a
// token, and an audit sink has no page.
var settingsCounted = []string{"auth.tokens", "auth.federation", "policy.rules", "signing_keys", "profiles", "webhooks.endpoints", "audit.forward"}

// settingsPublic are the texts the web UI shows to anyone, signed in or not
// (ADR 0096): shown as they are, even where they look like a URL.
var settingsPublic = []string{"ui.title", "ui.banner.text", "ui.banner.url"}

// secretKey reports whether a key's last segment names a value that is
// never shown. Secrets are not stored in the file, but the names of the
// environment variables that hold them (the "_env" keys) tell an attacker
// where to look, a scanner's arguments and passed variables may carry a
// server's credentials, and the remaining words are here so that a key
// added later is withheld until someone decides otherwise. The check
// applies to a value of any kind, a block included. "private_key" is a
// word and "private" is not: runtime_repositories.allow_private_upstreams
// is a switch an operator needs to see, not a secret.
func secretKey(name string) bool {
	if name == "upstream_credentials" {
		// Where credentials are mounted and how often they are read, as
		// auth.tokens_file is shown; the block holds none.
		return false
	}
	if name == "bind_dn" { // Half of the directory service account's credentials.
		return true
	}
	if name == "env" || name == "args" || strings.HasSuffix(name, "_env") {
		return true
	}
	for _, w := range []string{"secret", "password", "passwd", "dsn", "credential", "private_key", "sha256", "token_hash"} {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// urlKey reports whether a key's last segment names a URL, whatever its
// value looks like.
func urlKey(name string) bool {
	for _, w := range []string{"url", "uri", "endpoint", "issuer"} {
		if name == w || strings.HasSuffix(name, "_"+w) {
			return true
		}
	}
	return false
}

// schemePrefix matches a value that starts like a URL with a scheme, also
// a malformed one ("https:/feed"). One letter is a drive, not a scheme.
var schemePrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+:/`)

// schemeOnly matches a value that starts with a scheme and no slash
// ("https:feed"), which a plain "host:9000" does too.
var schemeOnly = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// urlLike reports whether a value under a key that does not name a URL
// may be one all the same: it has a scheme, starts as a network path
// ("//host"), carries user information ("user:password@"), or has a
// scheme and a query or fragment without any slash
// ("https:feed?token=x"). A plain "host:9000" is none of these.
func urlLike(s string) bool {
	if schemeOnly.MatchString(s) && strings.ContainsAny(s, "?#") {
		return true
	}
	if strings.Contains(s, "://") || strings.HasPrefix(s, "//") || schemePrefix.MatchString(s) {
		return true
	}
	i := strings.LastIndexByte(s, '@')
	return i > 0 && strings.Contains(s[:i], ":")
}

// publicURL returns an absolute URL without its credentials, query and
// fragment. ok is false for anything else, which the caller withholds
// whole: a value that does not parse, has no scheme or no host
// ("//user:token@host/feed", "https:/feed?token=x", "host:9000"), or
// still holds an "@" afterwards. It fails closed: a URL it cannot take
// apart with confidence is not shown.
func publicURL(s string) (public string, ok bool) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
		return "", false
	}
	u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
	public = u.String()
	if strings.ContainsAny(public, "@?#") {
		return "", false
	}
	return public, true
}

// publicString returns a string setting's value as it may be shown, and
// whether any of it was withheld; withheld whole, shown is false.
func publicString(name, s string) (public string, shown, redacted bool) {
	if s == "" {
		return "", true, false
	}
	if !urlKey(name) && !urlLike(s) {
		return s, true, false
	}
	public, ok := publicURL(s)
	if !ok {
		return "", false, true
	}
	return public, true, public != s
}

var durationType = reflect.TypeFor[config.Duration]()

// EffectiveSettings lists the global settings of cfg in the order of the
// configuration schema, with everything secret withheld.
func EffectiveSettings(cfg *config.Config) []Setting {
	var out []Setting
	walkSettings(&out, "", reflect.ValueOf(cfg).Elem())
	if cfg.ListenOverridden() {
		for i := range out {
			if out[i].Key == settingListen {
				out[i].Source = SettingSourceFlag
			}
		}
	}
	return out
}

func walkSettings(out *[]Setting, key string, v reflect.Value) {
	add := func(value any, redacted bool) {
		section, _, _ := strings.Cut(key, ".")
		*out = append(*out, Setting{Key: key, Section: section, Value: value, Source: SettingSourceFile, Redacted: redacted})
	}
	name := key[strings.LastIndexByte(key, '.')+1:]
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i]
	}
	// A key that names a secret is withheld whatever its kind, before
	// any of it is read: strings and lists below, which know an unset
	// value from a set one, and everything else here.
	if key != "" && secretKey(name) && v.Kind() != reflect.String && v.Kind() != reflect.Slice {
		add(nil, !v.IsZero())
		return
	}
	if v.Type() == durationType {
		add(v.Interface().(config.Duration).String(), false)
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			add(nil, false)
			return
		}
		walkSettings(out, key, v.Elem())
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			tag, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if opts == "inline" { // Its keys are this block's.
				walkSettings(out, key, v.Field(i))
				continue
			}
			if !f.IsExported() || tag == "" || tag == "-" {
				continue
			}
			k := tag
			if key != "" {
				k = key + "." + tag
			} else if slices.Contains(settingsOmitted, tag) {
				continue
			}
			walkSettings(out, k, v.Field(i))
		}
	case reflect.Slice:
		switch {
		case slices.Contains(settingsCounted, key):
			add(v.Len(), false)
		case secretKey(name):
			add(nil, v.Len() > 0)
		case v.Type().Elem().Kind() == reflect.Struct:
			if v.Len() == 0 {
				add([]any{}, false)
			}
			for i := range v.Len() {
				walkSettings(out, key+"["+strconv.Itoa(i)+"]", v.Index(i))
			}
		case v.Type().Elem().Kind() == reflect.String:
			list, redacted := make([]string, v.Len()), false
			for i := range v.Len() {
				e, shown, r := publicString(name, v.Index(i).String())
				if !shown {
					add(nil, true)
					return
				}
				list[i], redacted = e, redacted || r
			}
			add(list, redacted)
		case v.Len() == 0:
			add([]any{}, false)
		default:
			add(v.Interface(), false)
		}
	case reflect.String:
		s := v.String()
		if slices.Contains(settingsPublic, key) {
			add(s, false)
			return
		}
		if secretKey(name) {
			if s == "" {
				add("", false)
			} else {
				add(nil, true)
			}
			return
		}
		s, shown, redacted := publicString(name, s)
		if !shown {
			add(nil, true)
			return
		}
		add(s, redacted)
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		add(v.Interface(), false)
	default:
		// A kind the schema does not use today (a map, an interface):
		// withheld rather than guessed at.
		add(nil, true)
	}
}

// Settings returns the global settings of the effective configuration
// for any signed-in identity (ADR 0015, as amended): what the file sets
// outside its repositories, with defaults applied and secrets withheld.
func (s *Service) Settings(id session.Identity) ([]Setting, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	return EffectiveSettings(s.cfg), nil
}

// settings returns {"settings": [<Setting>...]}.
func (h *Handler) settings(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ss, err := h.svc.Settings(id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Settings []Setting `json:"settings"`
	}{ss})
}
