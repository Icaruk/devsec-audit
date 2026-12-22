package rpm

import (
	"testing"
)

// The output format is ours (rpm --queryformat): NAME\tEVR per line.
func TestParse(t *testing.T) {
	pkgs := Parse([]byte("tar\t1.34.0-9.el9\nglibc\t2.39-9.rocky\n\nbroken\nx\n"))
	if len(pkgs) != 2 {
		t.Fatalf("parsed %d, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "tar" || pkgs[0].Version != "1.34.0-9.el9" || pkgs[0].Ecosystem != "rpm" {
		t.Errorf("tar wrong: %+v", pkgs[0])
	}
}

func TestOSVNamespace(t *testing.T) {
	cases := map[string]string{
		"rocky": "rocky-linux", "almalinux": "almalinux", "rhel": "redhat",
		"sles": "suse", "opensuse-leap": "opensuse",
	}
	for id, want := range cases {
		if got := osvNamespace[id]; got != want {
			t.Errorf("osvNamespace[%q] = %q, want %q", id, got, want)
		}
	}
	if _, ok := osvNamespace["fedora"]; ok {
		t.Error("fedora has no OSV feed: it must not map to a namespace")
	}
}
