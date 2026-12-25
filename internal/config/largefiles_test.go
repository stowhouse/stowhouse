package config

import (
	"slices"
	"strings"
	"testing"
)

func TestHuggingFaceSettings(t *testing.T) {
	cfg := mustParse(t, hostedBase+`  - {name: hf, format: huggingface, type: proxy, policy: [age], huggingface: {refuse_files: ['**/*.bin', 'unsafe/**']}}
  - {name: hf-other, format: huggingface, type: proxy, upstream: {url: 'https://hub.corp.example'}}
  - {name: hf-int, format: huggingface, type: hosted, huggingface: {refuse_files: []}}
  - {name: hf-all, format: huggingface, type: group, group: {members: [hf-int, hf], writable_member: hf-int}}
`)
	r, _ := cfg.Repository("hf")
	if r.Upstream.URL != DefaultHuggingFaceURL || !slices.Equal(r.Upstream.ArtifactHosts, DefaultHuggingFaceArtifactHosts) ||
		r.Upstream.MaxArtifactBytes != DefaultHuggingFaceMaxArtifactBytes {
		t.Errorf("hf upstream = %+v", r.Upstream)
	}
	// Another upstream gets none of the Hub's hosts.
	if o, _ := cfg.Repository("hf-other"); len(o.Upstream.ArtifactHosts) != 0 {
		t.Errorf("hf-other artifact hosts = %v", o.Upstream.ArtifactHosts)
	}
	if h, _ := cfg.Repository("hf-int"); h.Hosted.MaxUploadBytes != DefaultLargeFileMaxUploadBytes {
		t.Errorf("hf-int max upload = %d", h.Hosted.MaxUploadBytes)
	}
	for file, want := range map[string]string{
		"pytorch_model.bin": "**/*.bin", "a/b/weights.bin": "**/*.bin", "unsafe/model.safetensors": "unsafe/**",
		"model.safetensors": "", "model.bin.json": "", "bin": "", "safe/unsafe/x": "",
	} {
		if pat, refused := r.HuggingFace.RefusesFile(file); pat != want || refused != (want != "") {
			t.Errorf("RefusesFile(%q) = %q, %v; want %q", file, pat, refused, want)
		}
	}
	var none *HuggingFaceSettings
	if _, refused := none.RefusesFile("pytorch_model.bin"); refused {
		t.Error("a repository without the block refuses a file")
	}
	c := r.Clone()
	c.HuggingFace.RefuseFiles[0] = "changed"
	if r.HuggingFace.RefuseFiles[0] != "**/*.bin" {
		t.Error("Clone shares the huggingface block")
	}

	for name, tt := range map[string]struct {
		repo string
		want []string
	}{
		"bad patterns":   {`{name: x, format: huggingface, type: proxy, huggingface: {refuse_files: ['/x', '*.bin', '*.bin', '[']}}`, []string{".huggingface.refuse_files[0]", ".huggingface.refuse_files[2]", ".huggingface.refuse_files[3]"}},
		"another format": {`{name: x, format: generic, type: hosted, huggingface: {refuse_files: ['*.bin']}}`, []string{".huggingface"}},
		"a group":        {`{name: x, format: huggingface, type: group, group: {members: [npm-hosted]}, huggingface: {refuse_files: ['*.bin']}}`, []string{".huggingface", ".group.members[0]"}},
		"an osv rule":    {`{name: x, format: huggingface, type: proxy, policy: [mal]}`, []string{".policy[0]"}},
		"unknown key":    {`{name: x, format: huggingface, type: proxy, huggingface: {refuse: ['*.bin']}}`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(hostedBase + "  - " + tt.repo + "\n"))
			if err == nil {
				t.Fatal("accepted")
			}
			if tt.want == nil {
				return // A decoding error, without field paths.
			}
			var want []string
			for _, w := range tt.want {
				want = append(want, "repositories[7]"+w)
			}
			if got := fieldPaths(err); !slices.Equal(got, want) {
				t.Errorf("paths = %q, want %q\n%v", got, want, err)
			}
		})
	}
}

func TestGitLFSRepository(t *testing.T) {
	cfg := mustParse(t, hostedBase+`  - {name: lfs, format: gitlfs, type: hosted, retention: {unused_for: 720h}, quota: {max_bytes: 1000000}}
`)
	r, _ := cfg.Repository("lfs")
	if r.Hosted == nil || r.Hosted.MaxUploadBytes != DefaultLargeFileMaxUploadBytes || r.Hosted.Deployment != DeployDisableRedeploy {
		t.Errorf("lfs hosted = %+v", r.Hosted)
	}
	for name, tt := range map[string]struct {
		repo string
		want []string
	}{
		"a proxy":      {`{name: x, format: gitlfs, type: proxy, upstream: {url: 'https://lfs.example'}}`, []string{".type"}},
		"a group":      {`{name: x, format: gitlfs, type: group, group: {members: [npm-hosted]}}`, []string{".type"}},
		"policy rules": {`{name: x, format: gitlfs, type: hosted, policy: [age]}`, []string{".policy"}},
		// No count and no age says that an object is done with.
		"keep_last":  {`{name: x, format: gitlfs, type: hosted, retention: {keep_last: 5}}`, []string{".retention.keep_last"}},
		"older_than": {`{name: x, format: gitlfs, type: hosted, retention: {older_than: 720h}}`, []string{".retention.older_than"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(hostedBase + "  - " + tt.repo + "\n"))
			var want []string
			for _, w := range tt.want {
				want = append(want, "repositories[7]"+w)
			}
			got := fieldPaths(err)
			for _, w := range want {
				if !slices.Contains(got, w) {
					t.Errorf("paths = %q, want %q among them\n%v", got, w, err)
				}
			}
		})
	}
}
