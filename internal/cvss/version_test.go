package cvss

import "testing"

func TestVersion(t *testing.T) {
	for vector, want := range map[string]string{
		"CVSS:3.0/AV:N": "3.0", "CVSS:3.1/AV:N": "3.1", "CVSS:4.0/AV:N": "4.0", "AV:N/AC:L/Au:N/C:P/I:N/A:N": "2.0",
		"CVSS:5.0/AV:N": "", "CVSS:": "",
	} {
		if got := Version(vector); got != want {
			t.Errorf("Version(%q) = %q, want %q", vector, got, want)
		}
	}
}
