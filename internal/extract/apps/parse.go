package apps

import (
	"bytes"
	"encoding/xml"
	"strings"
)

// ParsePlist reads the two keys an installed app is identified and
// versioned by: CFBundleIdentifier and CFBundleShortVersionString. Token-
// based, because plist dicts interleave keys and values of many types (a
// <true/> between two <string> pairs would misalign two separate
// key/value slices). Only XML plists: the catalog apps ship XML; a
// binary plist fails cleanly and the app is skipped.
func ParsePlist(b []byte) (bundleID, version string) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	values := map[string]string{}
	key := ""
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		t, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch t.Name.Local {
		case "key":
			var s string
			if dec.DecodeElement(&s, &t) == nil {
				key = strings.TrimSpace(s)
			}
		case "dict", "array":
			key = "" // a nested container: its keys are not top-level keys
		default:
			if key != "" {
				var s string
				if dec.DecodeElement(&s, &t) == nil {
					values[key] = strings.TrimSpace(s)
				}
				key = ""
			}
		}
	}
	return values["CFBundleIdentifier"], values["CFBundleShortVersionString"]
}
