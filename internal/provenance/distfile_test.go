package provenance

import (
	"testing"
)

func TestDistFilename(t *testing.T) {
	for in, want := range map[string]string{
		"acme_lib-1.0.0-py3-none-any.whl":                       "acme_lib-1.0.0-py3-none-any.whl",
		"Acme.Lib-1.0.0-PY3-none-any.whl":                       "acme_lib-1.0.0-py3-none-any.whl",
		"acme__lib-01.0.0-py3-none-any.whl":                     "acme_lib-1.0.0-py3-none-any.whl",
		"acme_lib-1.0.0-1-py3-none-any.whl":                     "acme_lib-1.0.0-1-py3-none-any.whl",
		"acme_lib-1.0-py3.py2-none-any.whl":                     "acme_lib-1.0-py2.py3-none-any.whl",
		"acme_lib-1.0rc1-cp312-cp312-manylinux_2_17_x86_64.whl": "acme_lib-1.0rc1-cp312-cp312-manylinux_2_17_x86_64.whl",
		"acme-lib-1.0.0.tar.gz":                                 "acme_lib-1.0.0.tar.gz",
		"Acme_Lib-1.0.0.TAR.GZ":                                 "acme_lib-1.0.0.tar.gz",
		"acme_lib-1.0-1.zip":                                    "acme_lib_1_0-1.zip",
		"acme_lib-1.0.zip":                                      "acme_lib-1.0.zip",
		"acme_lib-1.0.0-x-py3-none-any.whl":                     "",
		"acme_lib-1.0.0-py3-none.whl":                           "",
		"acme_lib-1.0.0-py3..x-none-any.whl":                    "",
		"acme_lib-nope-py3-none-any.whl":                        "",
		"-1.0.0-py3-none-any.whl":                               "",
		"acme_-1.0.0.tar.gz":                                    "",
		"acmé-1.0.tar.gz":                                       "",
		"acme.tar.gz":                                           "",
		"acme-1.0.egg":                                          "",
		"":                                                      "",
	} {
		got, ok := distFilename(in)
		if got != want || ok != (want != "") {
			t.Errorf("distFilename(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func FuzzDistFilename(f *testing.F) {
	for _, s := range []string{"acme_lib-1.0.0-py3-none-any.whl", "acme-lib-1.0.0.tar.gz", "a-1-2-p-a-p.whl", "x.zip"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, ok := distFilename(s)
		if !ok {
			return
		}
		// Normalising is idempotent.
		if again, ok := distFilename(n); !ok || again != n {
			t.Errorf("distFilename(%q) = %q, but distFilename(%q) = %q, %v", s, n, n, again, ok)
		}
	})
}
