//go:build e2e

package chart_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The Azure and Google Cloud blob stores (docs/helm.md, "Azure Blob Storage
// and Google Cloud Storage"): these tests pin which Secret reaches the pod
// and how for each source of credentials, and what the chart refuses.

// blobPod is what the tests read from a render.
type blobPod struct {
	// env maps a variable to "secret/key", mounts a path to the Secret's
	// "secret/key/file" mounted there.
	env, mounts map[string]string
	secret      map[string]string // The chart's own Secret.
}

func blobValues(t *testing.T, blob string) []string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "values.yaml")
	values := "image: {tag: 0.12.0}\nconfig:\n  storage:\n    blob:\n      s3: null\n      " + blob + "\n"
	if err := os.WriteFile(p, []byte(values), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"-f", p}
}

func renderBlobChart(t *testing.T, values ...string) (string, string, error) {
	t.Helper()
	return renderChart(t, append([]string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse"}, values...)...)
}

func renderBlobPod(t *testing.T, values ...string) blobPod {
	t.Helper()
	out, stderr, err := renderBlobChart(t, values...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr)
	}
	got := blobPod{env: map[string]string{}, mounts: map[string]string{}}
	dec := yaml.NewDecoder(strings.NewReader(out))
	for {
		var o struct {
			Kind       string            `yaml:"kind"`
			StringData map[string]string `yaml:"stringData"`
			Spec       struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Env []struct {
								Name      string `yaml:"name"`
								ValueFrom struct {
									SecretKeyRef struct{ Name, Key string } `yaml:"secretKeyRef"`
								} `yaml:"valueFrom"`
							} `yaml:"env"`
							VolumeMounts []struct {
								Name      string `yaml:"name"`
								MountPath string `yaml:"mountPath"`
								ReadOnly  bool   `yaml:"readOnly"`
							} `yaml:"volumeMounts"`
						} `yaml:"containers"`
						Volumes []struct {
							Name   string `yaml:"name"`
							Secret *struct {
								SecretName string `yaml:"secretName"`
								Items      []struct{ Key, Path string }
							} `yaml:"secret"`
						} `yaml:"volumes"`
					} `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&o); err != nil {
			if errors.Is(err, io.EOF) {
				return got
			}
			t.Fatalf("decode helm output: %v", err)
		}
		if o.Kind == "Secret" {
			got.secret = o.StringData
		}
		if o.Kind != "Deployment" {
			continue
		}
		pod := o.Spec.Template.Spec
		for _, e := range pod.Containers[0].Env {
			if r := e.ValueFrom.SecretKeyRef; r.Name != "" {
				got.env[e.Name] = r.Name + "/" + r.Key
			}
		}
		for _, m := range pod.Containers[0].VolumeMounts {
			for _, v := range pod.Volumes {
				if v.Name == m.Name && v.Secret != nil {
					if !m.ReadOnly {
						t.Errorf("volume %s is mounted writable", m.Name)
					}
					got.mounts[m.MountPath] = v.Secret.SecretName + "/" + v.Secret.Items[0].Key + "/" + v.Secret.Items[0].Path
				}
			}
		}
	}
}

func TestCloudBlobStoreCredentials(t *testing.T) {
	const (
		azure = "type: azure\n      azure: {account: stowblobs, container: blobs, credentials: "
		gcs   = "type: gcs\n      gcs: {bucket: blobs, credentials: "
	)
	for _, tt := range []struct {
		name, blob string
		set        []string
		env        map[string]string
		mounts     map[string]string
	}{
		{"azure workload identity", azure + "workload-identity}", nil, nil, nil},
		{"azure managed identity", azure + "managed-identity}", nil, nil, nil},
		{"azure key", azure + "shared-key}", nil, map[string]string{"AZURE_STORAGE_KEY": "stowhouse-azure/account-key"}, nil},
		{"azure key with own names", azure + "shared-key, account_key_env: BLOB_KEY}", []string{"--set", "azure.existingSecret=mine,azure.accountKeyKey=k"},
			map[string]string{"BLOB_KEY": "mine/k"}, nil},
		{"gcs metadata server", gcs + "metadata-server}", nil, nil, nil},
		{"gcs key", gcs + "service-account-key, key_file: /etc/stowhouse/gcs/sa.json}", nil, nil,
			map[string]string{"/etc/stowhouse/gcs": "stowhouse-gcs/key.json/sa.json"}},
		{"gcs key with own names", gcs + "service-account-key, key_file: /etc/gcs/k}", []string{"--set", "gcs.existingSecret=mine,gcs.keyFileKey=x"}, nil,
			map[string]string{"/etc/gcs": "mine/x/k"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := renderBlobPod(t, append(blobValues(t, tt.blob), tt.set...)...)
			delete(got.env, "STOWHOUSE_POSTGRES_DSN")
			delete(got.mounts, "/etc/stowhouse/tokens")
			if len(got.env) != len(tt.env) || len(got.mounts) != len(tt.mounts) {
				t.Errorf("secrets in the pod: env %v, mounts %v; want %v and %v", got.env, got.mounts, tt.env, tt.mounts)
			}
			for k, v := range tt.env {
				if got.env[k] != v {
					t.Errorf("env %s from %q, want %q", k, got.env[k], v)
				}
			}
			for k, v := range tt.mounts {
				if got.mounts[k] != v {
					t.Errorf("%s holds %q, want %q", k, got.mounts[k], v)
				}
			}
		})
	}
	t.Run("development secrets", func(t *testing.T) {
		dev := []string{"--set", "secrets.create=true,secrets.postgresDSN=d", "--set-string", "secrets.tokensFile=tokens: []"}
		got := renderBlobPod(t, append(append(blobValues(t, azure+"shared-key}"), dev...), "--set", "secrets.azureAccountKey=a2V5")...)
		if got.secret["account-key"] != "a2V5" || got.env["AZURE_STORAGE_KEY"] != "stowhouse-dev/account-key" {
			t.Errorf("azure: secret %v, env %v", got.secret, got.env)
		}
		got = renderBlobPod(t, append(append(blobValues(t, gcs+"service-account-key, key_file: /etc/gcs/k}"), dev...), "--set-json", `secrets.gcsKeyFile="{\"type\":\"service_account\"}"`)...)
		if got.secret["key.json"] != `{"type":"service_account"}` || got.mounts["/etc/gcs"] != "stowhouse-dev/key.json/k" {
			t.Errorf("gcs: secret %v, mounts %v", got.secret, got.mounts)
		}
		for _, blob := range []string{azure + "shared-key}", gcs + "service-account-key, key_file: /etc/gcs/k}"} {
			if _, stderr, err := renderBlobChart(t, append(blobValues(t, blob), dev...)...); err == nil || !strings.Contains(stderr, "secrets.create with config.storage.blob") {
				t.Errorf("secrets.create without the key: %v\n%s", err, stderr)
			}
		}
	})
}

func TestCloudBlobStoreRefused(t *testing.T) {
	const azure, gcs = "type: azure\n      azure: {account: a, container: c, credentials: workload-identity", "type: gcs\n      gcs: {bucket: b, credentials: service-account-key"
	for _, tt := range []struct {
		name, blob string
		set        []string
		want       string
	}{
		{"older image", azure + "}", []string{"--set", "image.tag=v0.11.0"}, "needs a Stowhouse image newer than 0.11.0"},
		{"older GCS image", gcs + ", key_file: /k/k}", []string{"--set", "image.tag=0.11.0"}, "needs a Stowhouse image newer than 0.11.0"},
		{"azure temp dir", azure + ", temp_dir: /var/tmp}", nil, "config.storage.blob.azure.temp_dir"},
		{"gcs temp dir", gcs + ", key_file: /k/k, temp_dir: /var/tmp}", nil, "config.storage.blob.gcs.temp_dir"},
		{"persistence", azure + "}", []string{"--set", "persistence.enabled=true"}, "only for config.storage.blob.type fs"},
		{"no key file path", gcs + "}", nil, "config.storage.blob.gcs.key_file"},
		{"key file beside the tokens", gcs + ", key_file: /etc/stowhouse/tokens/k}", nil, "a directory of its own"},
		{"key file beside the config", gcs + ", key_file: /etc/stowhouse/config/k}", nil, "a directory of its own"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, stderr, err := renderBlobChart(t, append(blobValues(t, tt.blob), tt.set...)...)
			if err == nil || !strings.Contains(stderr, tt.want) {
				t.Errorf("render: %v, want %q\n%s", err, tt.want, stderr)
			}
		})
	}
	for _, set := range [][]string{{"image.tag=v0.11.0", "image.configSchema=current"}, {"image.tag=", "image.digest=" + digestA}, {"image.tag=main"}} {
		args := blobValues(t, azure+"}")
		for _, s := range set {
			args = append(args, "--set", s)
		}
		if _, stderr, err := renderBlobChart(t, args...); err != nil {
			t.Errorf("%v refused: %v\n%s", set, err, stderr)
		}
	}
}

// TestS3SSEImage: storage.blob.s3.sse is refused with an image that does not
// know the key, and reaches the configuration file with one that does.
func TestS3SSEImage(t *testing.T) {
	sse := []string{"--set", "config.storage.blob.s3.sse.type=sse-kms,config.storage.blob.s3.sse.kms_key_id=alias/stowhouse"}
	if _, stderr, err := renderBlobChart(t, append(sse, "--set", "image.tag=0.11.0")...); err == nil || !strings.Contains(stderr, "config.storage.blob.s3.sse needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, append(sse, "--set", "image.tag=0.12.0")...)
	if err != nil || !strings.Contains(out, "kms_key_id: alias/stowhouse") {
		t.Errorf("newer image: %v\n%s", err, stderr)
	}
	if _, stderr, err := renderBlobChart(t, "--set", "image.tag=0.11.0"); err != nil {
		t.Errorf("older image without sse: %v\n%s", err, stderr)
	}
}

// TestSignedURLsImage: storage.blob.signed_urls is refused with an image that
// does not know the key, and reaches the configuration file with one that
// does.
func TestSignedURLsImage(t *testing.T) {
	signed := []string{"--set", "config.storage.blob.signed_urls.endpoint=https://s3.eu-west-1.amazonaws.com"}
	if _, stderr, err := renderBlobChart(t, append(signed, "--set", "image.tag=0.11.0")...); err == nil || !strings.Contains(stderr, "config.storage.blob.signed_urls needs a Stowhouse image newer than 0.11.0") {
		t.Errorf("older image: %v\n%s", err, stderr)
	}
	out, stderr, err := renderBlobChart(t, append(signed, "--set", "image.tag=0.12.0")...)
	if err != nil || !strings.Contains(out, "endpoint: https://s3.eu-west-1.amazonaws.com") {
		t.Errorf("newer image: %v\n%s", err, stderr)
	}
}

// TestCloudBlobStoreEgress checks the object store's egress rule is there
// for each type of it, and not for the filesystem.
func TestCloudBlobStoreEgress(t *testing.T) {
	for blob, want := range map[string]bool{
		"type: azure\n      azure: {account: a, container: c, credentials: workload-identity}":                true,
		"type: gcs\n      gcs: {bucket: b, credentials: metadata-server}":                                     true,
		"type: fs\n      fs: {path: /var/lib/stowhouse/blobs}\nreplicaCount: 1\npersistence: {enabled: true}": false,
	} {
		np := onePolicy(t, append(blobValues(t, blob), "--set", "networkPolicy.egress.s3.cidrs={10.10.80.0/24}")...)
		found := false
		for _, s := range summarize(np.Spec.Egress, false) {
			for _, p := range s.peers {
				found = found || p == s3Peer
			}
		}
		if found != want {
			t.Errorf("%q: rule for the object store = %v, want %v", blob, found, want)
		}
	}
}

// TestBlobMoveChart renders each step of a move from a volume to S3, and
// one between two stores of a type: the volume, the Secret, the strategy
// and the egress rule are there for both stores.
func TestBlobMoveChart(t *testing.T) {
	const (
		fs     = "{type: fs, fs: {path: /var/lib/stowhouse/blobs}}"
		s3     = "{type: s3, s3: {region: eu-west-1, bucket: new, access_key_id_env: NEW_ID, secret_access_key_env: NEW_SECRET}}"
		volume = "\nreplicaCount: 1\npersistence: {enabled: true}\nnetworkPolicy: {egress: {s3: {cidrs: [10.10.80.0/24]}}}\n"
	)
	values := func(blob, move, rest string) []string {
		p := filepath.Join(t.TempDir(), "values.yaml")
		v := "image: {tag: 0.12.0}\nconfig:\n  storage:\n    blob: " + blob + "\n    blob_move: " + move + rest
		// The chart's default is an s3 block.
		v = strings.Replace(v, "blob: {type: fs,", "blob: {s3: null, type: fs,", 1)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return []string{"-f", p}
	}
	for name, v := range map[string][]string{
		"before": values(fs, "{to: "+s3+"}", volume),
		"after":  values(s3, "{from: "+fs+"}", volume),
	} {
		t.Run(name, func(t *testing.T) {
			got := renderBlobPod(t, v...)
			if got.env["NEW_ID"] != "stowhouse-s3/access-key-id" || got.env["NEW_SECRET"] != "stowhouse-s3/secret-access-key" {
				t.Errorf("env = %v", got.env)
			}
			out, _, err := renderBlobChart(t, v...)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"claimName: stowhouse", "mountPath: /var/lib/stowhouse", "type: Recreate", "kind: PersistentVolumeClaim", "10.10.80.0/24"} {
				if !strings.Contains(out, want) {
					t.Errorf("the render has no %q", want)
				}
			}
		})
	}
	// The Secret is the first store's when both are of one type.
	got := renderBlobPod(t, values("{type: s3, s3: {region: r, bucket: old, access_key_id_env: OLD_ID}}", "{to: "+s3+"}", "")...)
	if got.env["OLD_ID"] == "" || got.env["NEW_ID"] != "" {
		t.Errorf("env with two S3 stores = %v", got.env)
	}
	for _, tt := range []struct {
		name, want string
		values     []string
	}{
		{"no volume", "config.storage.blob_move.from.type fs needs persistence.enabled", values(s3, "{from: "+fs+"}", "")},
		{"two replicas", "config.storage.blob_move.from.type fs on a volume", append(values(s3, "{from: "+fs+"}", volume), "--set", "replicaCount=2")},
		{"temp dir", "config.storage.blob_move.to.gcs.temp_dir", values(fs, "{to: {type: gcs, gcs: {bucket: b, credentials: metadata-server, temp_dir: /var/tmp}}}", volume)},
		{"old image", "config.storage.blob_move needs a Stowhouse image newer", append(values(fs, "{to: "+s3+"}", volume), "--set", "image.tag=0.11.0")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, stderr, err := renderBlobChart(t, tt.values...); err == nil || !strings.Contains(stderr, tt.want) {
				t.Errorf("render = %v, want %q\n%s", err, tt.want, stderr)
			}
		})
	}
}
