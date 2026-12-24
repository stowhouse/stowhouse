package supportbundle

import (
	"fmt"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/config"
)

// How a string of the configuration is shown.
type shown int

const (
	whole  shown = iota + 1 // As it is.
	origin                  // A URL's scheme, host and port alone.
)

// shownStrings are the configuration's strings that a bundle shows, by the
// key path with [] for a list's element: values stowhouse defines, names of
// repositories and the like, and hosts. Every other string is withheld, so
// a key added later is until someone lists it here. A string that may hold a
// secret, in a mistaken configuration too, must not be listed as whole.
// Numbers, booleans and durations are always shown.
var shownStrings = map[string]shown{
	"server.listen":            whole,
	"server.base_url":          origin,
	"server.trusted_proxies[]": whole,

	"storage.blob.type":                    whole,
	"storage.blob.s3.endpoint":             origin,
	"storage.blob.s3.region":               whole,
	"storage.blob.s3.credentials":          whole,
	"storage.blob.s3.sse.type":             whole,
	"storage.blob.azure.endpoint":          origin,
	"storage.blob.azure.cloud":             whole,
	"storage.blob.azure.credentials":       whole,
	"storage.blob.gcs.endpoint":            origin,
	"storage.blob.gcs.credentials":         whole,
	"storage.metadata.type":                whole,
	"storage.metadata.postgres.schema":     whole,
	"repositories[].name":                  whole,
	"repositories[].format":                whole,
	"repositories[].type":                  whole,
	"repositories[].policy[]":              whole,
	"repositories[].hosted.deployment":     whole,
	"repositories[].group.members[]":       whole,
	"repositories[].group.writable_member": whole,
	"repositories[].maven.version_policy":  whole,

	"repositories[].upstream.url":                        origin,
	"repositories[].upstream.proxy_url":                  origin,
	"repositories[].upstream.artifact_hosts[]":           whole,
	"repositories[].upstream.token_realm_hosts[]":        whole,
	"repositories[].upstream.credentials.aws_ecr.source": whole,

	"repositories[].upstream.credentials.azure_acr.source": whole,

	"repositories[].go.sumdb.url":           origin,
	"repositories[].replication.source_url": origin,
	"repositories[].retention.order":        whole,
	"repositories[].retention.release_type": whole,

	"policy.rules[].name":           whole,
	"policy.rules[].type":           whole,
	"policy.rules[].on_error":       whole,
	"osv.url":                       origin,
	"osv.ecosystems[]":              whole,
	"exploit_feeds.kev.url":         origin,
	"exploit_feeds.epss.url":        origin,
	"audit.output":                  whole,
	"audit.forward[].name":          whole,
	"audit.forward[].url":           origin,
	"metrics.path":                  whole,
	"auth.tokens[].scopes[]":        whole,
	"auth.federation[].issuer":      origin,
	"auth.federation[].scopes[]":    whole,
	"ui.oidc.issuer":                origin,
	"ui.ldap.urls[]":                origin,
	"supply_chain.sigstore.tuf_url": origin,

	"gc.mode":                           whole,
	"retention.mode":                    whole,
	"scan.sandbox":                      whole,
	"scan.scanners[].name":              whole,
	"scan.scanners[].driver":            whole,
	"webhooks.endpoints[].name":         whole,
	"webhooks.endpoints[].url":          origin,
	"webhooks.endpoints[].events[]":     whole,
	"webhooks.endpoints[].min_severity": whole,
	"log.level":                         whole,
	"profiling.listen":                  whole,
}

const withheld = "(withheld)"

var durationType = reflect.TypeFor[config.Duration]()

// Configuration renders cfg, the effective configuration, as YAML with the
// file's keys, showing only the strings in shownStrings. A key that names an
// environment variable says whether this process has it set, not its name:
// a secret put there by mistake can be a valid name.
func Configuration(cfg *config.Config) ([]byte, error) {
	b, err := yaml.Marshal(render("", reflect.ValueOf(cfg)))
	if err != nil {
		return nil, fmt.Errorf("support bundle: encode the configuration: %w", err)
	}
	return b, nil
}

func scalar(tag, value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
}

func render(path string, v reflect.Value) *yaml.Node {
	if v.Type() == durationType {
		return scalar("!!str", v.Interface().(config.Duration).String())
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return scalar("!!null", "null")
		}
		return render(path, v.Elem())
	case reflect.Struct:
		return renderStruct(path, v)
	case reflect.Slice:
		return renderList(path, v)
	case reflect.Map:
		if v.Len() == 0 {
			return &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
		}
		return scalar("!!str", fmt.Sprintf("(%d entries withheld)", v.Len()))
	case reflect.String:
		return scalar("!!str", renderString(path, v.String()))
	case reflect.Bool:
		return scalar("!!bool", strconv.FormatBool(v.Bool()))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return scalar("!!int", strconv.FormatInt(v.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return scalar("!!int", strconv.FormatUint(v.Uint(), 10))
	case reflect.Float32, reflect.Float64:
		return scalar("!!float", strconv.FormatFloat(v.Float(), 'g', -1, 64))
	default:
		return scalar("!!str", withheld)
	}
}

func renderStruct(path string, v reflect.Value) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode}
	for i := range v.NumField() {
		f := v.Type().Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if !f.IsExported() || key == "" {
			continue
		}
		if key == "-" { // A rule's Params: the block of its type.
			if !v.Field(i).IsZero() {
				n.Content = append(n.Content, scalar("!!str", strings.ToLower(f.Name)), scalar("!!str", withheld))
			}
			continue
		}
		p := key
		if path != "" {
			p = path + "." + key
		}
		n.Content = append(n.Content, scalar("!!str", key), render(p, v.Field(i)))
	}
	return n
}

func renderList(path string, v reflect.Value) *yaml.Node {
	elem := v.Type().Elem()
	if v.Len() > 0 && elem.Kind() == reflect.String && shownStrings[path+"[]"] == 0 {
		return scalar("!!str", fmt.Sprintf("(%d entries withheld)", v.Len()))
	}
	n := &yaml.Node{Kind: yaml.SequenceNode}
	if elem.Kind() != reflect.Struct {
		n.Style = yaml.FlowStyle
	}
	for i := range v.Len() {
		n.Content = append(n.Content, render(path+"[]", v.Index(i)))
	}
	return n
}

func renderString(path, s string) string {
	switch {
	case s == "":
		return ""
	case strings.HasSuffix(path, "_env"):
		if os.Getenv(s) != "" {
			return "(withheld; the variable is set)"
		}
		return "(withheld; the variable is not set)"
	case shownStrings[path] == whole:
		return s
	case shownStrings[path] == origin:
		return originOf(s)
	}
	return withheld
}

// originOf returns the scheme, host and port of an absolute URL, and says
// when there was more. Anything that is not clearly one is withheld whole:
// validation does not check the URLs of a section that is off.
func originOf(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.Opaque != "" || strings.Contains(u.Host, "@") {
		return withheld
	}
	o := u.Scheme + "://" + u.Host
	if rest := strings.TrimPrefix(s, o); rest != "" && rest != "/" {
		o += " (the rest is withheld)"
	}
	return o
}
