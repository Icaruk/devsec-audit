package osdistro

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIDFrom(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]struct {
		content, want string
		ok            bool
	}{
		"ubuntu": {`PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
ID=ubuntu
ID_LIKE=debian
VERSION_ID="24.04"`, "ubuntu", true},
		"debian": {`ID=debian
VERSION_ID="12"`, "debian", true},
		"quoted":  {`ID="Alpine"`, "alpine", true},
		"missing": {`NAME="Whatever"`, "", false},
	}
	for name, tc := range cases {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		got, ok := idFrom(p)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %q %v, want %q %v", name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestIDFromMissingFile(t *testing.T) {
	if _, ok := idFrom(filepath.Join(t.TempDir(), "nope")); ok {
		t.Error("missing file should not report a distro")
	}
}
