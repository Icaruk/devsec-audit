package apps

import (
	"os"
	"path/filepath"
	"testing"
)

// The REAL Info.plist of Chromium's app bundle (the file Chrome/Brave
// ship is this one with the ${...} placeholders substituted). It carries
// every parsing trap: <true/> elements between string pairs, nested
// dicts and arrays full of keys that must NOT be mistaken for top-level
// keys. CFBundleIdentifier is the build placeholder; the shipped plist
// has no CFBundleShortVersionString key at all (the build injects it).
func TestParsePlistReal(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "app-Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	id, ver := ParsePlist(b)
	if id != "${CHROMIUM_BUNDLE_ID}" {
		t.Errorf("bundle id = %q, want the placeholder the real file carries", id)
	}
	if ver != "" {
		t.Errorf("version = %q, the real file carries none", ver)
	}
}

// A shipped plist with the two keys we need, with traps around them: a
// bool before CFBundleIdentifier, a nested dict whose keys must not leak
// into the top level, and the version AFTER those.
func TestParsePlistKeys(t *testing.T) {
	doc := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>CFBundleIdentifier</key>
	<string>com.google.Chrome</string>
	<key>LSEnvironment</key>
	<dict>
		<key>MallocNanoZone</key>
		<string>0</string>
	</dict>
	<key>CFBundleShortVersionString</key>
	<string>131.0.6778.85</string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>
</dict>
</plist>`)
	id, ver := ParsePlist(doc)
	if id != "com.google.Chrome" || ver != "131.0.6778.85" {
		t.Errorf("got %q %q, want com.google.Chrome 131.0.6778.85", id, ver)
	}
}

func TestParsePlistBinaryFails(t *testing.T) {
	if id, ver := ParsePlist([]byte("bplist00\x00binary junk")); id != "" || ver != "" {
		t.Errorf("binary plist must fail clean, got %q %q", id, ver)
	}
}

// The catalog is the contract between collector and audit source: every
// entry needs at least one identity per supported OS, names are stable
// lowercase ids, and macOS bundle ids are exact.
func TestCatalog(t *testing.T) {
	byName := map[string]App{}
	for _, app := range Catalog {
		if app.Name == "" || byName[app.Name].Name != "" {
			t.Fatalf("catalog has a missing or duplicate name: %q", app.Name)
		}
		byName[app.Name] = app
		if len(app.WindowsNames) == 0 || len(app.BundleIDs) == 0 {
			t.Errorf("%s: missing identities: %+v", app.Name, app)
		}
	}
	for _, want := range []string{"chrome", "firefox", "brave", "obs"} {
		if _, ok := byName[want]; !ok {
			t.Errorf("catalog lost %s", want)
		}
	}
}
