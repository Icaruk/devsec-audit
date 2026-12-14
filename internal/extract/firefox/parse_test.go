package firefox

import "testing"

// Fixture shape per XPIDatabase.sys.mjs (id, version, type, visible,
// location). No Firefox install was available on the dev machine to
// capture a real file, so this is written from the schema, not captured;
// if it ever disagrees with a real profile, recapture here.
const extensionsJSON = `{"addons":[
 {"id":"uBlock0@raymondhill.net","version":"1.63.2","type":"extension","visible":true,"location":"app-profile"},
 {"id":"{d10d0bf8-f5b5-c8b4-a8b2-899c9613f9f4}","version":"5.0.0","type":"extension","visible":false,"location":"app-profile"},
 {"id":"system-addon@example.mozilla.org","version":"1.0","type":"extension","visible":true,"location":"app-system-defaults"},
 {"id":"builtin@example.mozilla.org","version":"1.0","type":"extension","visible":true,"location":"app-builtin"},
 {"id":"dictionary@example.org","version":"2.0","type":"locale","visible":true,"location":"app-profile"},
 {"id":"noscript@noscript.net","version":"13.0","type":"extension","visible":true,"location":"app-profile"}
]}`

func TestParse(t *testing.T) {
	pkgs := Parse([]byte(extensionsJSON), "Mozilla/Firefox/Profiles/abc.default")
	// uBlock (visible) + NoScript (visible); the hidden, system, built-in
	// and non-extension entries are skipped.
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "uBlock0@raymondhill.net" || pkgs[0].Version != "1.63.2" || pkgs[0].Ecosystem != "browsers" {
		t.Errorf("got %+v", pkgs[0])
	}
	if pkgs[0].Source != "Mozilla/Firefox/Profiles/abc.default" {
		t.Errorf("source should be the profile dir, got %q", pkgs[0].Source)
	}
	if pkgs[1].Name != "noscript@noscript.net" {
		t.Errorf("got %+v", pkgs[1])
	}
}

func TestParseGarbage(t *testing.T) {
	if got := Parse([]byte("not json"), "x"); got != nil {
		t.Errorf("garbage must yield no packages, got %+v", got)
	}
}
