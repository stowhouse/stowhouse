package hex

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// maxKeyFileBytes bounds a file of hex.key_files.
const maxKeyFileBytes = 1 << 20

// upstreamKeys returns the public keys the upstream of repo, a proxy, must
// have signed its registry with: those of hex.keys and hex.key_files, or
// hex.pm's for a proxy of repo.hex.pm that names none.
func upstreamKeys(repo config.Repository) (*apksign.Keyring, error) {
	var s config.HexSettings
	if repo.Hex != nil {
		s = *repo.Hex
	}
	var rings []*apksign.Keyring
	add := func(where string, pem []byte) error {
		ring, err := apksign.ParsePublicKeys(pem)
		if err != nil {
			return fmt.Errorf("hex: repository %s: %s: %w", repo.Name, where, err)
		}
		rings = append(rings, ring)
		return nil
	}
	for i, k := range s.Keys {
		if err := add(fmt.Sprintf("hex.keys[%d]", i), []byte(k)); err != nil {
			return nil, err
		}
	}
	for _, f := range s.KeyFiles {
		info, err := os.Stat(f)
		if err == nil && info.Size() > maxKeyFileBytes {
			err = fmt.Errorf("larger than %d bytes", maxKeyFileBytes)
		}
		var b []byte
		if err == nil {
			b, err = os.ReadFile(f) //nolint:gosec // A path of the configuration file.
		}
		if err != nil {
			return nil, fmt.Errorf("hex: repository %s: hex.key_files: %w", repo.Name, err)
		}
		if err := add("hex.key_files "+f, b); err != nil {
			return nil, err
		}
	}
	if len(rings) == 0 {
		if repo.Upstream.URL != config.DefaultHexURL {
			return nil, fmt.Errorf("hex: repository %s: hex.keys or hex.key_files is required for an upstream other than %s", repo.Name, config.DefaultHexURL)
		}
		if err := add("the built-in key of hex.pm", []byte(config.HexPMPublicKey)); err != nil {
			return nil, err
		}
	}
	ring, err := apksign.Merge(rings...)
	if err != nil {
		return nil, fmt.Errorf("hex: repository %s: %w", repo.Name, err)
	}
	return ring, nil
}

// signer is what a repository signs its registry with.
type signer struct {
	key *apksign.Signer
	// repository is the name the payloads state, which a client compares
	// with the name it knows the repository by: the repository's own.
	repository string
}

func newSigner(repo config.Repository, deps format.Deps) (*signer, error) {
	keys, err := deps.RSASigners(repo)
	if err != nil {
		return nil, err
	}
	all := keys.All()
	if len(all) == 0 {
		return nil, fmt.Errorf("hex: repository %s: no signing key", repo.Name)
	}
	// A client has one public key for a repository: the first signs.
	return &signer{key: all[0], repository: repo.Name}, nil
}

// resource is a registry resource as it is served.
type resource struct {
	body []byte
	etag string
}

// sign wraps payload in a Signed message with the repository's signature
// and compresses it.
func (s *signer) sign(payload []byte) (*resource, error) {
	sig, err := s.key.SignSHA512(payload)
	if err != nil {
		return nil, fmt.Errorf("hex: %w", err)
	}
	body, err := gzipBytes(encodeSigned(payload, sig))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	return &resource{body: body, etag: `"` + hex.EncodeToString(sum[:16]) + `"`}, nil
}

// dryRun makes the number of releases a dry-run rule would refuse part of
// the ETag, so that a 304 never confirms a stale header.
func (res *resource) dryRun(would int) {
	if would > 0 {
		res.etag = strings.TrimSuffix(res.etag, `"`) + "-" + strconv.Itoa(would) + `"`
	}
}

func (res *resource) serve(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", RegistryContentType)
	hdr.Set("ETag", res.etag)
	if hosted.ETagMatches(r.Header.Get("If-None-Match"), res.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(len(res.body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write(res.body); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func (s *signer) servePublicKey(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("Content-Type", KeyContentType)
	hdr.Set("Cache-Control", "no-cache")
	pem := s.key.PublicKey()
	hdr.Set("Content-Length", strconv.Itoa(len(pem)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(pem)
	}
}

// unsigned reads a registry resource a member of a group, or this server,
// signed: its payload, without a look at the signature.
func unsigned(body []byte, limit int64) ([]byte, error) {
	plain, err := gunzip(body, limit)
	if err != nil {
		return nil, err
	}
	s, err := decodeSigned(plain)
	return s.payload, err
}

const (
	// viewTTL is how long a judged resource is served before it is judged
	// again: a release a rule holds back for its age appears that long
	// after it is old enough, at the latest.
	viewTTL = 10 * time.Minute
	// judgeChunk is how many versions are judged in one call.
	judgeChunk = 5000
)

// judge evaluates the releases of a registry resource.
type judge struct {
	repo    string
	deps    format.Deps
	log     *slog.Logger
	now     func() time.Time
	audited format.AuditMemory
}

func newJudge(repo string, deps format.Deps) *judge {
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &judge{repo: repo, deps: deps, log: log, now: time.Now}
}

// rules changes when the rules or the approvals that decide a resource do.
func (j *judge) rules() string {
	return j.deps.Policy.RuleSetHash() + "\x00" + j.deps.Policy.ApprovalState(ecosystem, "")
}

func (j *judge) period() int64 { return j.now().Unix() / int64(viewTTL/time.Second) }

type facts map[coord.Coordinates]policy.VersionInfo

func (f facts) VersionInfo(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
	return f[c], nil
}

// firstSeenFacts are facts of versions that all count from their first
// sight.
type firstSeenFacts struct{ facts }

func (firstSeenFacts) CountsFromFirstSeen() {}

// evaluate judges infos at the metadata stage, audits the refusals and
// returns which are allowed and how many a dry-run rule would refuse.
func (j *judge) evaluate(ctx context.Context, req audit.Request, infos []policy.VersionInfo) (allowed []bool, would int, err error) {
	allowed = make([]bool, len(infos))
	if !j.deps.Policy.JudgesMetadata() {
		for i := range allowed {
			allowed[i] = true
		}
		return allowed, 0, nil
	}
	for start := 0; start < len(infos); start += judgeChunk {
		chunk := infos[start:min(start+judgeChunk, len(infos))]
		cs := make([]coord.Coordinates, len(chunk))
		f := facts{}
		allFirstSeen := true
		for i, info := range chunk {
			cs[i], f[info.Coordinates] = info.Coordinates, info
			allFirstSeen = allFirstSeen && info.CountFromFirstSeen
		}
		var p policy.Provider = f
		if allFirstSeen {
			p = firstSeenFacts{f}
		}
		results, err := j.deps.Policy.EvaluateMany(ctx, cs, p)
		if err != nil {
			return nil, 0, fmt.Errorf("hex: judging releases: %w", err)
		}
		for i, res := range results {
			allowed[start+i] = !res.Refused()
			if j.deps.Policy.DryRun() && res.WouldRefuse() {
				would++
			}
			if (res.Refused() || format.DryRunWouldRefuse(res)) && j.audited.First(res, j.deps.Policy.RuleSetHash(), j.now()) {
				j.decision(ctx, req, res)
			}
		}
	}
	return allowed, would, nil
}

func (j *judge) decision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := j.deps.Audit.Decision(ctx, req, res); err != nil {
		j.log.ErrorContext(ctx, "hex: audit decision", "repo", j.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

func refusedMessage(name, vers string, res policy.Result) string {
	return fmt.Sprintf("%s %s is refused by policy rule %s: %s", name, vers, res.Rule, res.Reason)
}

// setGroupHeaders tells a group which names an index left out on purpose,
// so that it does not take them from a later member: a proxy's upstream
// patterns. It returns what the answer's ETag depends on besides the body.
func setGroupHeaders(hdr http.Header, up *config.Upstream) {
	var patterns []string
	if up != nil {
		for _, p := range up.Include {
			patterns = append(patterns, "+"+p)
		}
		for _, p := range up.Exclude {
			patterns = append(patterns, "-"+p)
		}
	}
	format.SetList(hdr, format.HeaderUpstreamPatterns, patterns)
}

// groupPatterns reads what setGroupHeaders wrote.
func groupPatterns(hdr http.Header) format.UpstreamFilter {
	var up config.Upstream
	list := format.List(hdr, format.HeaderUpstreamPatterns)
	keys := make([]string, 0, len(list))
	for p := range list {
		keys = append(keys, p)
	}
	slices.Sort(keys)
	for _, p := range keys {
		if s, ok := strings.CutPrefix(p, "+"); ok {
			up.Include = append(up.Include, s)
		} else if s, ok := strings.CutPrefix(p, "-"); ok {
			up.Exclude = append(up.Exclude, s)
		}
	}
	return format.NewUpstreamFilter(config.Repository{Format: config.FormatHex, Upstream: up})
}
