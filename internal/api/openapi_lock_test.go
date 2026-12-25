package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
)

var updateLock = flag.Bool("update-lock", false, "rewrite openapi.lock after info.version was raised")

const lockFile = "openapi.lock"

// devSuffix marks info.version of a contract no release has published.
const devSuffix = "-dev"

// contractHash is the hash of what a client depends on: the paths and the
// components of the document. The marshalled form sorts map keys, so it
// does not depend on the order of the YAML.
func contractHash(t *testing.T, s *Spec) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"paths": s.doc["paths"], "components": s.doc["components"]})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// readLock parses the lock file: "version <semver>" and "sha256 <hex>".
func readLock(t *testing.T) (version, hash string) {
	t.Helper()
	b, err := os.ReadFile(lockFile)
	if err != nil && !*updateLock {
		t.Fatalf("%s: %v (create it with -update-lock)", lockFile, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, _ := strings.Cut(line, " ")
		switch k {
		case "version":
			version = v
		case "sha256":
			hash = v
		}
	}
	return version, hash
}

// TestOpenAPILock holds the contract's version to its content (ADR 0046):
// the lock file records info.version with a hash of the paths and
// components, so a change to the contract that does not raise the version
// fails here, with no git history to compare against.
func TestOpenAPILock(t *testing.T) {
	s := loadSpec(t)
	version, _ := mapOf(s.doc["info"])["version"].(string)
	hash := contractHash(t, s)
	lockVersion, lockHash := readLock(t)
	if strings.HasSuffix(version, devSuffix) {
		// An unreleased contract (ADR 0046, amendment "the development
		// version"): the lock names the version alone, so a change to the
		// contract does not touch it and open pull requests do not
		// conflict on it.
		if *updateLock {
			if err := os.WriteFile(lockFile, []byte("version "+version+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return
		}
		if lockVersion != version || lockHash != "" {
			t.Errorf("info.version is %s, a development version: %s must hold only \"version %s\" "+
				"(run: go test ./internal/api -run TestOpenAPILock -update-lock)", version, lockFile, version)
		}
		return
	}
	if *updateLock {
		if lockHash != "" && lockHash != hash && lockVersion == version {
			t.Fatalf("the contract changed but info.version is still %s: raise it, then update the lock", version)
		}
		if err := os.WriteFile(lockFile, []byte("version "+version+"\nsha256 "+hash+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	switch {
	case lockVersion == version && lockHash == hash:
	case lockVersion == version:
		t.Errorf("the paths or components of openapi.yaml changed but info.version is still %s: raise it "+
			"(the minor number for an addition), then run: go test ./internal/api -run TestOpenAPILock -update-lock", version)
	default:
		t.Errorf("info.version is %s but %s records %s: run: go test ./internal/api -run TestOpenAPILock -update-lock",
			version, lockFile, lockVersion)
	}
}

// TestOpenAPILockOfAReleasedVersion checks that a released version (no
// development suffix) is held to a hash: the committed lock of one has
// both lines, so TestOpenAPILock compares the contract once the suffix is
// dropped at a release.
func TestOpenAPILockOfAReleasedVersion(t *testing.T) {
	version, hash := readLock(t)
	if strings.HasSuffix(version, devSuffix) {
		if hash != "" {
			t.Errorf("a development lock holds a hash: %q", hash)
		}
		return
	}
	if hash == "" {
		t.Errorf("the lock of released version %s holds no hash", version)
	}
}

// TestOpenAPILockCatchesAnAddition checks the hash moves with an added
// path and with an added schema property, so TestOpenAPILock would fail
// an addition that leaves the version alone.
func TestOpenAPILockCatchesAnAddition(t *testing.T) {
	base := contractHash(t, loadSpec(t))
	s := loadSpec(t)
	mapOf(s.doc["paths"])["/api/v1/added"] = map[string]any{"get": map[string]any{"operationId": "added"}}
	if contractHash(t, s) == base {
		t.Error("an added path left the hash as it was")
	}
	s = loadSpec(t)
	mapOf(mapOf(mapOf(mapOf(s.doc["components"])["schemas"])["PlainError"])["properties"])["added"] = map[string]any{"type": "string"}
	if contractHash(t, s) == base {
		t.Error("an added schema property left the hash as it was")
	}
}

// TestOpenAPICodedErrors checks every documented error of the promotions
// routes, build records, releases, the policy evaluation, the latest version routes, the custom
// properties, the attestation upload and the SBOM upload names a schema with
// a required code (text/plain, a refusal by repository authentication, is
// the one alternative).
func TestOpenAPICodedErrors(t *testing.T) {
	s := loadSpec(t)
	for _, key := range []string{"GET /api/v1/promotions", "POST /api/v1/promotions", "POST /api/v1/policy/evaluate", "POST /api/v1/policy/nearest", "GET /api/v1/profiles/{name}/client-config",
		"POST /api/v1/query", "GET /api/v1/query/fields", "POST /api/v1/query/properties",
		"GET /api/v1/builds", "GET /api/v1/builds/{name}/{number}", "PUT /api/v1/builds/{name}/{number}", "DELETE /api/v1/builds/{name}/{number}",
		"GET /api/v1/builds/{name}/{number}/diff", "POST /api/v1/builds/{name}/{number}/promotions",
		"GET /api/v1/releases", "GET /api/v1/releases/{name}/{version}", "PUT /api/v1/releases/{name}/{version}",
		"GET /api/v1/releases/{name}/{version}/manifest", "GET /api/v1/releases/{name}/{version}/signature", "POST /api/v1/releases/{name}/{version}/promotions",
		"GET /api/v1/hosted/{repo}/packages/{name}/latest", "GET /api/v1/hosted/{repo}/packages/{name}/latest/download",
		"GET /api/v1/hosted/{repo}/packages/{name}/versions/{version}/properties", "PATCH /api/v1/hosted/{repo}/packages/{name}/versions/{version}/properties",
		"GET /api/v1/hosted/{repo}/properties/{path}", "PATCH /api/v1/hosted/{repo}/properties/{path}",
		"PUT /api/v1/hosted/{repo}/attestations/{name}/{version}", "PUT /api/v1/hosted/{repo}/sboms/{name}/{version}",
		"PUT /api/v1/hosted/{repo}/vex/{name}/{version}"} {
		op, ok := s.Operation(key)
		if !ok {
			t.Errorf("%s is not documented", key)
			continue
		}
		for status, resp := range mapOf(op["responses"]) {
			if n, _ := strconv.Atoi(status); n < 400 {
				continue
			}
			content := mapOf(s.Resolve(resp)["content"])
			if len(content) == 0 {
				t.Errorf("%s %s: no body documented", key, status)
			}
			for mt, c := range content {
				if mt == "text/plain" {
					continue
				}
				sc := s.Resolve(mapOf(c)["schema"])
				if req, _ := sc["required"].([]any); !slices.Contains(req, any("code")) {
					t.Errorf("%s %s %s: schema does not require code", key, status, mt)
				}
			}
		}
	}
}

// TestErrorCodeVocabulary checks the codes of format.ErrorCode agree with
// the admin API's where the meaning is the same, and that a status with no
// code of its own answers "internal".
func TestErrorCodeVocabulary(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound,
		http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusTooManyRequests,
		http.StatusInternalServerError} {
		if got, want := format.ErrorCode(status), DefaultCode(status); got != want {
			t.Errorf("format.ErrorCode(%d) = %q, DefaultCode = %q", status, got, want)
		}
	}
	s := loadSpec(t)
	sc, _ := s.Schema("CodedError")
	desc, _ := mapOf(mapOf(sc["properties"])["code"])["description"].(string)
	listed := strings.FieldsFunc(desc, func(r rune) bool { return r == ',' || r == '.' || r == ':' || r == ' ' || r == '\n' })
	for _, status := range []int{400, 401, 403, 404, 405, 406, 409, 413, 415, 422, 429, 500, 503} {
		if c := format.ErrorCode(status); !slices.Contains(listed, c) {
			t.Errorf("code %q of status %d is not listed in the CodedError schema", c, status)
		}
	}
	if !slices.Contains(listed, "refused") {
		t.Error("code refused is not listed in the CodedError schema")
	}
}
